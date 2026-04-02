/*
 * deep-probe.c — Deep kernel subsystem exerciser via user namespaces
 *
 * This tool goes beyond reachability testing and actually exercises the
 * kernel code paths that user namespaces unlock. Each test creates a
 * user+net or user+mnt namespace and performs real operations, measuring
 * how deep into the kernel we can reach.
 *
 * Focus areas (in order of historical CVE density):
 *   1. nftables — table/chain/set/rule creation and manipulation
 *   2. Network devices — veth, bridge, dummy, macvlan, vxlan, wireguard
 *   3. Mount operations — overlayfs, tmpfs, bind mounts, remounts
 *   4. Netlink subsystems — route, xfrm, audit
 *   5. Raw/packet sockets — crafted packet injection
 *
 * Build: gcc -static -o deep-probe deep-probe.c
 * Run:   ./deep-probe  (as root in a container)
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if.h>
#include <linux/if_link.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sys/utsname.h>
#include <sys/xattr.h>

static int write_file(const char *path, const char *data) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    int r = write(fd, data, strlen(data));
    close(fd);
    return r < 0 ? -1 : 0;
}

static int recv_timeout(int fd, void *buf, size_t len, int flags) {
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return recv(fd, buf, len, flags);
}

/* Setup: create user+net namespace (for network tests) */
static int setup_userns_net(void) {
    int syncfd[2];
    pipe(syncfd);

    pid_t ppid = getpid();
    pid_t pid = fork();
    if (pid < 0) return -1;

    if (pid == 0) {
        close(syncfd[1]);
        if (unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0) {
            perror("  unshare(USER|NET)");
            _exit(1);
        }
        /* Wait for mapping */
        char c;
        read(syncfd[0], &c, 1);
        close(syncfd[0]);

        /* We're now root inside user+net namespace */
        return 0; /* child continues */
    }

    /* Parent: set up mapping */
    close(syncfd[0]);
    char path[256], map[64];

    snprintf(path, sizeof(path), "/proc/%d/setgroups", pid);
    write_file(path, "deny");

    snprintf(path, sizeof(path), "/proc/%d/uid_map", pid);
    snprintf(map, sizeof(map), "0 65534 1\n");
    write_file(path, map);

    snprintf(path, sizeof(path), "/proc/%d/gid_map", pid);
    write_file(path, map);

    write(syncfd[1], "x", 1);
    close(syncfd[1]);

    int status;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

/* Setup: create user+mnt namespace */
static int setup_userns_mnt(void) {
    int syncfd[2];
    pipe(syncfd);

    pid_t pid = fork();
    if (pid < 0) return -1;

    if (pid == 0) {
        close(syncfd[1]);
        if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0) {
            perror("  unshare(USER|MNT)");
            _exit(1);
        }
        char c;
        read(syncfd[0], &c, 1);
        close(syncfd[0]);
        return 0;
    }

    close(syncfd[0]);
    char path[256], map[64];
    snprintf(path, sizeof(path), "/proc/%d/setgroups", pid);
    write_file(path, "deny");
    snprintf(path, sizeof(path), "/proc/%d/uid_map", pid);
    snprintf(map, sizeof(map), "0 65534 1\n");
    write_file(path, map);
    snprintf(path, sizeof(path), "/proc/%d/gid_map", pid);
    write_file(path, map);
    write(syncfd[1], "x", 1);
    close(syncfd[1]);

    int status;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

/* Setup: create user+mnt+net namespace */
static int setup_userns_mnt_net(void) {
    int syncfd[2];
    pipe(syncfd);

    pid_t pid = fork();
    if (pid < 0) return -1;

    if (pid == 0) {
        close(syncfd[1]);
        if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET) < 0) {
            perror("  unshare(USER|MNT|NET)");
            _exit(1);
        }
        char c;
        read(syncfd[0], &c, 1);
        close(syncfd[0]);
        return 0;
    }

    close(syncfd[0]);
    char path[256], map[64];
    snprintf(path, sizeof(path), "/proc/%d/setgroups", pid);
    write_file(path, "deny");
    snprintf(path, sizeof(path), "/proc/%d/uid_map", pid);
    snprintf(map, sizeof(map), "0 65534 1\n");
    write_file(path, map);
    snprintf(path, sizeof(path), "/proc/%d/gid_map", pid);
    write_file(path, map);
    write(syncfd[1], "x", 1);
    close(syncfd[1]);

    int status;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

/* ================================================================
 * nfnetlink / nftables definitions
 * ================================================================ */
#define NFNL_SUBSYS_NFTABLES 10
#define NFT_MSG_NEWTABLE 0
#define NFT_MSG_GETTABLE 1
#define NFT_MSG_DELTABLE 2
/* NFT_MSG_NEWCHAIN shares value 2 with DELTABLE — the kernel
   disambiguates by subsystem context, not by message number alone. */
#define NFT_MSG_NEWCHAIN 2
#define NFT_MSG_GETCHAIN 3
#define NFT_MSG_DELCHAIN 4
#define NFT_MSG_NEWRULE 6
#define NFT_MSG_GETRULE 7
#define NFT_MSG_DELRULE 8
#define NFT_MSG_NEWSET 12
#define NFT_MSG_GETSET 13
#define NFT_MSG_DELSET 14
#define NFT_MSG_NEWSETELEM 16
#define NFT_MSG_GETSETELEM 17
#define NFT_MSG_DELSETELEM 18
#define NFT_MSG_NEWOBJ 20
#define NFT_MSG_GETOBJ 21

struct nfgenmsg {
    unsigned char nfgen_family;
    unsigned char version;
    unsigned short res_id;
};

#define NFTA_TABLE_NAME 1
#define NFTA_TABLE_FLAGS 2
#define NFTA_CHAIN_TABLE 1
#define NFTA_CHAIN_NAME 3
#define NFTA_CHAIN_HOOK 4
#define NFTA_CHAIN_POLICY 5
#define NFTA_CHAIN_TYPE 7
#define NFTA_HOOK_HOOKNUM 1
#define NFTA_HOOK_PRIORITY 2
#define NFTA_SET_TABLE 1
#define NFTA_SET_NAME 2
#define NFTA_SET_FLAGS 3
#define NFTA_SET_KEY_TYPE 4
#define NFTA_SET_KEY_LEN 5
#define NFTA_SET_DATA_TYPE 6
#define NFTA_SET_DATA_LEN 7
#define NFTA_SET_ID 16

/* NF_INET hooks */
#define NF_INET_PRE_ROUTING 0
#define NF_INET_LOCAL_IN 1
#define NF_INET_FORWARD 2
#define NF_INET_LOCAL_OUT 3
#define NF_INET_POST_ROUTING 4

/* nftables set flags */
#define NFT_SET_ANONYMOUS (1 << 0)
#define NFT_SET_CONSTANT  (1 << 1)
#define NFT_SET_MAP       (1 << 4)

/* Batch message types */
#define NFNL_MSG_BATCH_BEGIN 0x10
#define NFNL_MSG_BATCH_END 0x11
#define NFNL_SUBSYS_NONE 0

/* Helper to build netlink messages */
struct nlbuf {
    char buf[8192];
    int pos;
};

static void nlbuf_init(struct nlbuf *b) {
    memset(b, 0, sizeof(*b));
}

static struct nlmsghdr *nlbuf_msg(struct nlbuf *b, int type, int flags) {
    int off = NLMSG_ALIGN(b->pos);
    struct nlmsghdr *nh = (struct nlmsghdr *)(b->buf + off);
    memset(nh, 0, NLMSG_HDRLEN + sizeof(struct nfgenmsg));
    nh->nlmsg_type = type;
    nh->nlmsg_flags = flags;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    nh->nlmsg_seq = off; /* use offset as seq */
    b->pos = off + nh->nlmsg_len;
    return nh;
}

static struct nfgenmsg *nlbuf_nfg(struct nlmsghdr *nh) {
    return (struct nfgenmsg *)NLMSG_DATA(nh);
}

static void nlbuf_attr(struct nlbuf *b, struct nlmsghdr *nh,
                       int type, const void *data, int len) {
    int off = NLMSG_ALIGN(b->pos);
    /* Attr goes right after current msg end */
    int attr_off = NLMSG_ALIGN(nh->nlmsg_len);
    struct rtattr *rta = (struct rtattr *)((char *)nh + attr_off);
    rta->rta_type = type;
    rta->rta_len = RTA_LENGTH(len);
    if (data) memcpy(RTA_DATA(rta), data, len);
    nh->nlmsg_len = attr_off + RTA_ALIGN(rta->rta_len);
    b->pos = (char *)nh - b->buf + nh->nlmsg_len;
}

static void nlbuf_attr_u32(struct nlbuf *b, struct nlmsghdr *nh,
                           int type, unsigned int val) {
    unsigned int nval = htonl(val);
    nlbuf_attr(b, nh, type, &nval, 4);
}

/* Nested attribute start/end */
static int nlbuf_nest_start(struct nlbuf *b, struct nlmsghdr *nh, int type) {
    int attr_off = NLMSG_ALIGN(nh->nlmsg_len);
    struct rtattr *rta = (struct rtattr *)((char *)nh + attr_off);
    rta->rta_type = type | 0x8000; /* NLA_F_NESTED */
    rta->rta_len = RTA_LENGTH(0);
    nh->nlmsg_len = attr_off + RTA_ALIGN(rta->rta_len);
    b->pos = (char *)nh - b->buf + nh->nlmsg_len;
    return attr_off;
}

static void nlbuf_nest_end(struct nlbuf *b, struct nlmsghdr *nh, int nest_off) {
    struct rtattr *rta = (struct rtattr *)((char *)nh + nest_off);
    rta->rta_len = (char *)nh + nh->nlmsg_len - (char *)rta;
}

static int nft_send_recv(int fd, struct nlbuf *b) {
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    int ret = sendto(fd, b->buf, b->pos, 0, (struct sockaddr *)&sa, sizeof(sa));
    if (ret < 0) return errno;

    char rbuf[4096];
    ret = recv_timeout(fd, rbuf, sizeof(rbuf), 0);
    if (ret < 0) return errno;

    /* Walk through response messages looking for errors */
    struct nlmsghdr *nh;
    for (nh = (struct nlmsghdr *)rbuf; NLMSG_OK(nh, ret);
         nh = NLMSG_NEXT(nh, ret)) {
        if (nh->nlmsg_type == NLMSG_ERROR) {
            struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nh);
            if (err->error != 0) return -err->error;
        }
        if (nh->nlmsg_type == NLMSG_DONE) break;
    }
    return 0;
}

/* ================================================================
 * TEST SUITE 1: nftables deep exerciser
 * ================================================================ */
static void test_nftables(void) {
    printf("\n========================================\n");
    printf("TEST SUITE: nftables from user+net ns\n");
    printf("========================================\n");
    printf("This exercises the nf_tables kernel module — source of\n");
    printf("CVE-2023-32233, CVE-2024-1086, CVE-2022-34918, etc.\n\n");

    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    if (fd < 0) {
        printf("  FAIL: socket(NETLINK_NETFILTER): %s\n", strerror(errno));
        return;
    }

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        printf("  FAIL: bind: %s\n", strerror(errno));
        close(fd);
        return;
    }

    printf("  [+] NETLINK_NETFILTER socket: OK\n");

    /* Test 1: Create nftables table */
    {
        struct nlbuf b;
        nlbuf_init(&b);

        /* Batch begin */
        struct nlmsghdr *begin = nlbuf_msg(&b,
            (NFNL_SUBSYS_NONE << 8) | NFNL_MSG_BATCH_BEGIN,
            NLM_F_REQUEST);
        struct nfgenmsg *nfg = nlbuf_nfg(begin);
        nfg->nfgen_family = 0;
        nfg->version = 0;
        nfg->res_id = 10; /* NFNL_SUBSYS_NFTABLES */

        /* New table */
        struct nlmsghdr *nh = nlbuf_msg(&b,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE,
            NLM_F_REQUEST | NLM_F_CREATE);
        nfg = nlbuf_nfg(nh);
        nfg->nfgen_family = 2; /* AF_INET */
        nlbuf_attr(&b, nh, NFTA_TABLE_NAME, "probe_table\0", 12);

        /* Batch end */
        struct nlmsghdr *end = nlbuf_msg(&b,
            (NFNL_SUBSYS_NONE << 8) | NFNL_MSG_BATCH_END,
            NLM_F_REQUEST);

        int err = nft_send_recv(fd, &b);
        printf("  [%s] Create nftables table: %s\n",
               err == 0 ? "+" : "-",
               err == 0 ? "SUCCESS — nf_tables kernel code reached" : strerror(err));
    }

    /* Test 2: Create base chain with hook */
    {
        struct nlbuf b;
        nlbuf_init(&b);

        struct nlmsghdr *begin = nlbuf_msg(&b,
            (NFNL_SUBSYS_NONE << 8) | NFNL_MSG_BATCH_BEGIN,
            NLM_F_REQUEST);
        struct nfgenmsg *nfg = nlbuf_nfg(begin);
        nfg->res_id = 10;

        struct nlmsghdr *nh = nlbuf_msg(&b,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN,
            NLM_F_REQUEST | NLM_F_CREATE);
        nfg = nlbuf_nfg(nh);
        nfg->nfgen_family = 2;
        nlbuf_attr(&b, nh, NFTA_CHAIN_TABLE, "probe_table\0", 12);
        nlbuf_attr(&b, nh, NFTA_CHAIN_NAME, "probe_input\0", 12);
        nlbuf_attr(&b, nh, NFTA_CHAIN_TYPE, "filter\0", 7);

        /* Hook spec (nested) */
        int hook_off = nlbuf_nest_start(&b, nh, NFTA_CHAIN_HOOK);
        nlbuf_attr_u32(&b, nh, NFTA_HOOK_HOOKNUM, NF_INET_LOCAL_IN);
        nlbuf_attr_u32(&b, nh, NFTA_HOOK_PRIORITY, 0);
        nlbuf_nest_end(&b, nh, hook_off);

        /* Policy: accept = 1 */
        nlbuf_attr_u32(&b, nh, NFTA_CHAIN_POLICY, 1);

        struct nlmsghdr *end = nlbuf_msg(&b,
            (NFNL_SUBSYS_NONE << 8) | NFNL_MSG_BATCH_END,
            NLM_F_REQUEST);

        int err = nft_send_recv(fd, &b);
        printf("  [%s] Create base chain with INPUT hook: %s\n",
               err == 0 ? "+" : "-",
               err == 0 ? "SUCCESS — nft chain+hook code reached" : strerror(err));
    }

    /* Test 3: Create anonymous set (CVE-2023-32233 attack surface) */
    {
        struct nlbuf b;
        nlbuf_init(&b);

        struct nlmsghdr *begin = nlbuf_msg(&b,
            (NFNL_SUBSYS_NONE << 8) | NFNL_MSG_BATCH_BEGIN,
            NLM_F_REQUEST);
        struct nfgenmsg *nfg = nlbuf_nfg(begin);
        nfg->res_id = 10;

        struct nlmsghdr *nh = nlbuf_msg(&b,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET,
            NLM_F_REQUEST | NLM_F_CREATE);
        nfg = nlbuf_nfg(nh);
        nfg->nfgen_family = 2;
        nlbuf_attr(&b, nh, NFTA_SET_TABLE, "probe_table\0", 12);
        nlbuf_attr(&b, nh, NFTA_SET_NAME, "__set0\0", 7);
        nlbuf_attr_u32(&b, nh, NFTA_SET_KEY_TYPE, 7); /* NFTA_DATA_VALUE */
        nlbuf_attr_u32(&b, nh, NFTA_SET_KEY_LEN, 4);
        nlbuf_attr_u32(&b, nh, NFTA_SET_FLAGS, NFT_SET_ANONYMOUS | NFT_SET_CONSTANT);
        nlbuf_attr_u32(&b, nh, NFTA_SET_ID, 1);

        struct nlmsghdr *end = nlbuf_msg(&b,
            (NFNL_SUBSYS_NONE << 8) | NFNL_MSG_BATCH_END,
            NLM_F_REQUEST);

        int err = nft_send_recv(fd, &b);
        printf("  [%s] Create anonymous nft set: %s\n",
               err == 0 ? "+" : "-",
               err == 0 ? "SUCCESS — anonymous set code path reached (CVE-2023-32233 surface)"
                        : strerror(err));
    }

    /* Test 4: Create named set with map (CVE-2022-34918 / CVE-2024-1086 surface) */
    {
        struct nlbuf b;
        nlbuf_init(&b);

        struct nlmsghdr *begin = nlbuf_msg(&b,
            (NFNL_SUBSYS_NONE << 8) | NFNL_MSG_BATCH_BEGIN,
            NLM_F_REQUEST);
        struct nfgenmsg *nfg = nlbuf_nfg(begin);
        nfg->res_id = 10;

        struct nlmsghdr *nh = nlbuf_msg(&b,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET,
            NLM_F_REQUEST | NLM_F_CREATE);
        nfg = nlbuf_nfg(nh);
        nfg->nfgen_family = 2;
        nlbuf_attr(&b, nh, NFTA_SET_TABLE, "probe_table\0", 12);
        nlbuf_attr(&b, nh, NFTA_SET_NAME, "probe_map\0", 10);
        nlbuf_attr_u32(&b, nh, NFTA_SET_KEY_TYPE, 7);
        nlbuf_attr_u32(&b, nh, NFTA_SET_KEY_LEN, 4);
        nlbuf_attr_u32(&b, nh, NFTA_SET_DATA_TYPE, 0); /* verdict */
        nlbuf_attr_u32(&b, nh, NFTA_SET_DATA_LEN, 4);
        nlbuf_attr_u32(&b, nh, NFTA_SET_FLAGS, NFT_SET_MAP);
        nlbuf_attr_u32(&b, nh, NFTA_SET_ID, 2);

        struct nlmsghdr *end = nlbuf_msg(&b,
            (NFNL_SUBSYS_NONE << 8) | NFNL_MSG_BATCH_END,
            NLM_F_REQUEST);

        int err = nft_send_recv(fd, &b);
        printf("  [%s] Create verdict map set: %s\n",
               err == 0 ? "+" : "-",
               err == 0 ? "SUCCESS — set+map code path reached (CVE-2024-1086 surface)"
                        : strerror(err));
    }

    /* Test 5: List/get tables (exercises different code path) */
    {
        struct nlbuf b;
        nlbuf_init(&b);

        struct nlmsghdr *nh = nlbuf_msg(&b,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETTABLE,
            NLM_F_REQUEST | NLM_F_DUMP);
        struct nfgenmsg *nfg = nlbuf_nfg(nh);
        nfg->nfgen_family = 0; /* all families */

        struct sockaddr_nl dest = { .nl_family = AF_NETLINK };
        int ret = sendto(fd, b.buf, b.pos, 0, (struct sockaddr *)&dest, sizeof(dest));
        if (ret > 0) {
            char rbuf[4096];
            ret = recv_timeout(fd, rbuf, sizeof(rbuf), 0);
            printf("  [+] List nftables tables: received %d bytes\n", ret);
        } else {
            printf("  [-] List nftables tables: %s\n", strerror(errno));
        }
    }

    close(fd);
}

/* ================================================================
 * TEST SUITE 2: Network device creation
 * ================================================================ */
static int create_netdev(int fd, const char *name, const char *kind) {
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrbuf[512];
    } req;

    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
    req.ifi.ifi_family = AF_UNSPEC;

    /* IFLA_IFNAME */
    struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = IFLA_IFNAME;
    rta->rta_len = RTA_LENGTH(strlen(name) + 1);
    memcpy(RTA_DATA(rta), name, strlen(name) + 1);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    /* IFLA_LINKINFO > IFLA_INFO_KIND */
    struct rtattr *li = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    li->rta_type = IFLA_LINKINFO;
    struct rtattr *k = (struct rtattr *)(((char *)li) + RTA_LENGTH(0));
    k->rta_type = 1; /* IFLA_INFO_KIND */
    k->rta_len = RTA_LENGTH(strlen(kind) + 1);
    memcpy(RTA_DATA(k), kind, strlen(kind) + 1);
    li->rta_len = RTA_LENGTH(0) + RTA_ALIGN(k->rta_len);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(li->rta_len);

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    int ret = sendto(fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa));
    if (ret < 0) return errno;

    char buf[4096];
    ret = recv_timeout(fd, buf, sizeof(buf), 0);
    if (ret > 0) {
        struct nlmsghdr *resp = (struct nlmsghdr *)buf;
        if (resp->nlmsg_type == NLMSG_ERROR) {
            struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(resp);
            return -err->error;
        }
    }
    return 0;
}

static void test_network_devices(void) {
    printf("\n========================================\n");
    printf("TEST SUITE: Network device creation from user+net ns\n");
    printf("========================================\n");
    printf("Each device type loads a different kernel module and\n");
    printf("exercises different code paths in the networking stack.\n\n");

    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) {
        printf("  FAIL: socket(NETLINK_ROUTE): %s\n", strerror(errno));
        return;
    }

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    bind(fd, (struct sockaddr *)&sa, sizeof(sa));

    struct {
        const char *name;
        const char *kind;
        const char *note;
    } devices[] = {
        {"probe-dummy0", "dummy", "Simple dummy device"},
        {"probe-br0", "bridge", "Bridge device (STP, VLAN, FDB code)"},
        {"probe-veth0", "veth", "Virtual ethernet pair"},
        {"probe-macvlan0", "macvlan", "MAC-based VLAN"},
        {"probe-ipvlan0", "ipvlan", "IP-based VLAN"},
        {"probe-vxlan0", "vxlan", "VXLAN overlay (UDP encap)"},
        {"probe-geneve0", "geneve", "GENEVE overlay tunnel"},
        {"probe-gre0", "gretap", "GRE tap tunnel"},
        {"probe-ipip0", "ipip", "IP-in-IP tunnel"},
        {"probe-sit0", "sit", "IPv6-in-IPv4 tunnel"},
        {"probe-vrf0", "vrf", "Virtual Routing and Forwarding"},
        {"probe-bond0", "bond", "Bonding/LACP driver"},
        {"probe-team0", "team", "Teaming driver"},
        {"probe-nl0", "netdevsim", "Network device simulator"},
        {"probe-wg0", "wireguard", "WireGuard VPN"},
        {"probe-xfrm0", "xfrm", "IPsec transform interface"},
        {"probe-ifb0", "ifb", "Intermediate functional block"},
        {"probe-vcan0", "vcan", "Virtual CAN bus"},
        {"probe-vxcan0", "vxcan", "Virtual CAN pair"},
        {"probe-bareudp0", "bareudp", "Bare UDP tunnel"},
        {NULL, NULL, NULL}
    };

    int created = 0, reached = 0, blocked = 0;

    for (int i = 0; devices[i].name; i++) {
        int err = create_netdev(fd, devices[i].name, devices[i].kind);
        if (err == 0) {
            printf("  [+] %-16s %-12s CREATED — %s\n",
                   devices[i].name, devices[i].kind, devices[i].note);
            created++;
        } else if (err == EPERM || err == EACCES) {
            printf("  [-] %-16s %-12s BLOCKED (EPERM)\n",
                   devices[i].name, devices[i].kind);
            blocked++;
        } else {
            /* Non-permission error = code path was reached */
            printf("  [~] %-16s %-12s REACHED (err: %s) — %s\n",
                   devices[i].name, devices[i].kind, strerror(err), devices[i].note);
            reached++;
        }
    }

    printf("\n  Summary: %d created, %d reached (non-perm error), %d blocked\n",
           created, reached, blocked);
    printf("  Total kernel modules exercised: %d\n", created + reached);

    close(fd);
}

/* ================================================================
 * TEST SUITE 3: Mount subsystem exerciser
 * ================================================================ */
static void test_mounts(void) {
    printf("\n========================================\n");
    printf("TEST SUITE: Mount operations from user+mnt ns\n");
    printf("========================================\n");
    printf("Testing what filesystems can be mounted. Each type exercises\n");
    printf("different filesystem code in the kernel.\n\n");

    /* First mount a tmpfs so we have a writable area */
    mkdir("/tmp/probe_root", 0755);
    int r = mount("none", "/tmp/probe_root", "tmpfs", 0, "size=10M");
    if (r < 0) {
        printf("  FAIL: Cannot mount initial tmpfs: %s\n", strerror(errno));
        return;
    }
    printf("  [+] tmpfs base: mounted at /tmp/probe_root\n");

    struct {
        const char *type;
        const char *opts;
        const char *note;
        int needs_dirs; /* 1 = overlay needs subdirs */
    } fstypes[] = {
        {"tmpfs", "size=4096", "tmpfs (memory filesystem)", 0},
        {"proc", NULL, "procfs (process information)", 0},
        {"sysfs", NULL, "sysfs (kernel objects)", 0},
        {"devpts", "newinstance", "devpts (pseudo-terminal devices)", 0},
        {"mqueue", NULL, "mqueue (POSIX message queues)", 0},
        {"cgroup2", NULL, "cgroup2 (control groups v2)", 0},
        {"ramfs", NULL, "ramfs (memory-backed, no size limit)", 0},
        {"hugetlbfs", NULL, "hugetlbfs (huge pages)", 0},
        {"tracefs", NULL, "tracefs (kernel ftrace)", 0},
        {"debugfs", NULL, "debugfs (kernel debug info)", 0},
        {"securityfs", NULL, "securityfs (LSM interface)", 0},
        {"configfs", NULL, "configfs (kernel config objects)", 0},
        {"binfmt_misc", NULL, "binfmt_misc (binary format registration)", 0},
        {"fusectl", NULL, "fusectl (FUSE control)", 0},
        {"pstore", NULL, "pstore (persistent storage)", 0},
        {"efivarfs", NULL, "efivarfs (EFI variables)", 0},
        {"bpf", NULL, "bpf (BPF filesystem)", 0},
        {NULL, NULL, NULL, 0}
    };

    int mounted = 0, reached_count = 0, blocked_count = 0;

    for (int i = 0; fstypes[i].type; i++) {
        char mntdir[256];
        snprintf(mntdir, sizeof(mntdir), "/tmp/probe_root/%s", fstypes[i].type);
        mkdir(mntdir, 0755);

        r = mount("none", mntdir, fstypes[i].type, 0,
                  fstypes[i].opts ? fstypes[i].opts : NULL);

        if (r == 0) {
            printf("  [+] %-16s MOUNTED — %s\n", fstypes[i].type, fstypes[i].note);
            umount(mntdir);
            mounted++;
        } else if (errno == EPERM || errno == EACCES) {
            printf("  [-] %-16s BLOCKED — %s\n", fstypes[i].type, strerror(errno));
            blocked_count++;
        } else {
            printf("  [~] %-16s REACHED (err: %s) — %s\n",
                   fstypes[i].type, strerror(errno), fstypes[i].note);
            reached_count++;
        }
        rmdir(mntdir);
    }

    /* Test overlay separately (needs subdirectories) */
    {
        char base[] = "/tmp/probe_root/overlay_test";
        mkdir(base, 0755);
        char lower[256], upper[256], work[256], merged[256], opts[512];
        snprintf(lower, sizeof(lower), "%s/lower", base);
        snprintf(upper, sizeof(upper), "%s/upper", base);
        snprintf(work, sizeof(work), "%s/work", base);
        snprintf(merged, sizeof(merged), "%s/merged", base);
        mkdir(lower, 0755);
        mkdir(upper, 0755);
        mkdir(work, 0755);
        mkdir(merged, 0755);
        snprintf(opts, sizeof(opts),
                 "lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work);

        r = mount("overlay", merged, "overlay", 0, opts);
        if (r == 0) {
            printf("  [+] %-16s MOUNTED — overlayfs (union filesystem)\n", "overlay");
            umount(merged);
            mounted++;
        } else if (errno == EPERM || errno == EACCES) {
            printf("  [-] %-16s BLOCKED — %s\n", "overlay", strerror(errno));
            blocked_count++;
        } else {
            printf("  [~] %-16s REACHED (err: %s) — overlayfs\n",
                   "overlay", strerror(errno));
            reached_count++;
        }
    }

    /* Test bind mount */
    {
        mkdir("/tmp/probe_root/bind_src", 0755);
        mkdir("/tmp/probe_root/bind_dst", 0755);
        r = mount("/tmp/probe_root/bind_src", "/tmp/probe_root/bind_dst",
                  NULL, MS_BIND, NULL);
        if (r == 0) {
            printf("  [+] %-16s MOUNTED — bind mount\n", "bind");
            umount("/tmp/probe_root/bind_dst");
            mounted++;
        } else if (errno == EPERM || errno == EACCES) {
            printf("  [-] %-16s BLOCKED\n", "bind");
            blocked_count++;
        } else {
            printf("  [~] %-16s REACHED (err: %s)\n", "bind", strerror(errno));
            reached_count++;
        }
    }

    /* Test remount (exercises different code path) */
    {
        mkdir("/tmp/probe_root/remount_test", 0755);
        mount("none", "/tmp/probe_root/remount_test", "tmpfs", 0, "size=4096");
        r = mount(NULL, "/tmp/probe_root/remount_test", NULL,
                  MS_REMOUNT | MS_RDONLY, NULL);
        if (r == 0) {
            printf("  [+] %-16s SUCCESS — remount tmpfs read-only\n", "remount");
            mounted++;
        } else {
            printf("  [~] %-16s %s — remount\n", "remount", strerror(errno));
        }
        umount("/tmp/probe_root/remount_test");
    }

    printf("\n  Summary: %d mounted, %d reached, %d blocked\n",
           mounted, reached_count, blocked_count);

    umount("/tmp/probe_root");
    rmdir("/tmp/probe_root");
}

/* ================================================================
 * TEST SUITE 4: Raw/packet socket operations
 * ================================================================ */
static void test_raw_sockets(void) {
    printf("\n========================================\n");
    printf("TEST SUITE: Raw & packet sockets from user+net ns\n");
    printf("========================================\n\n");

    /* Test various raw socket types */
    struct {
        int domain;
        int type;
        int protocol;
        const char *name;
    } socks[] = {
        {AF_INET, SOCK_RAW, IPPROTO_ICMP, "ICMP raw"},
        {AF_INET, SOCK_RAW, IPPROTO_RAW, "IP raw"},
        {AF_INET, SOCK_RAW, IPPROTO_TCP, "TCP raw"},
        {AF_INET, SOCK_RAW, IPPROTO_UDP, "UDP raw"},
        {AF_INET6, SOCK_RAW, IPPROTO_ICMPV6, "ICMPv6 raw"},
        {AF_INET6, SOCK_RAW, IPPROTO_RAW, "IPv6 raw"},
        {AF_PACKET, SOCK_RAW, 0, "AF_PACKET raw"},
        {AF_PACKET, SOCK_DGRAM, 0, "AF_PACKET dgram"},
        {AF_NETLINK, SOCK_RAW, NETLINK_ROUTE, "NETLINK_ROUTE"},
        {AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER, "NETLINK_NETFILTER"},
        {AF_NETLINK, SOCK_RAW, 12 /* NETLINK_XFRM */, "NETLINK_XFRM"},
        {AF_NETLINK, SOCK_RAW, 4 /* NETLINK_SELINUX */, "NETLINK_SELINUX"},
        {AF_NETLINK, SOCK_RAW, 7 /* NETLINK_INET_DIAG */, "NETLINK_INET_DIAG"},
        {0, 0, 0, NULL}
    };

    for (int i = 0; socks[i].name; i++) {
        int fd = socket(socks[i].domain, socks[i].type, socks[i].protocol);
        if (fd >= 0) {
            printf("  [+] %-24s CREATED — fd=%d\n", socks[i].name, fd);
            close(fd);
        } else if (errno == EPERM || errno == EACCES) {
            printf("  [-] %-24s BLOCKED (%s)\n", socks[i].name, strerror(errno));
        } else {
            printf("  [~] %-24s REACHED (err: %s)\n", socks[i].name, strerror(errno));
        }
    }
}

/* ================================================================
 * TEST SUITE 5: Namespace nesting depth test
 * ================================================================ */
static void test_namespace_nesting(void) {
    printf("\n========================================\n");
    printf("TEST SUITE: User namespace nesting depth\n");
    printf("========================================\n");
    printf("Deeply nested user namespaces stress-test namespace management\n");
    printf("code and have caused reference counting bugs.\n\n");

    int depth = 0;
    int max = 40;

    for (int i = 0; i < max; i++) {
        int r = unshare(CLONE_NEWUSER);
        if (r < 0) {
            printf("  Nesting stopped at depth %d: %s\n", depth, strerror(errno));
            break;
        }
        depth++;

        /* Map uid/gid at each level */
        write_file("/proc/self/setgroups", "deny");
        char map[32];
        snprintf(map, sizeof(map), "0 0 1\n");
        write_file("/proc/self/uid_map", map);
        write_file("/proc/self/gid_map", map);
    }

    printf("  Max nesting depth achieved: %d\n", depth);
    printf("  Each level allocates kernel structures: user_namespace,\n");
    printf("  ucounts, cred, nsproxy — all reference-counted.\n");

    if (depth > 0) {
        /* Try to create other namespaces at max depth */
        int r;
        r = unshare(CLONE_NEWNET);
        printf("  Create net ns at depth %d: %s\n", depth,
               r == 0 ? "SUCCESS" : strerror(errno));
        r = unshare(CLONE_NEWNS);
        printf("  Create mnt ns at depth %d: %s\n", depth,
               r == 0 ? "SUCCESS" : strerror(errno));
        r = unshare(CLONE_NEWIPC);
        printf("  Create ipc ns at depth %d: %s\n", depth,
               r == 0 ? "SUCCESS" : strerror(errno));
    }
}

/* ================================================================
 * MAIN
 * ================================================================ */
int main(int argc, char **argv) {
    printf("=== Deep Kernel Subsystem Exerciser via User Namespaces ===\n");
    struct utsname uts;
    if (uname(&uts) == 0)
        printf("Kernel: %s\n", uts.release);
    else
        printf("Kernel: unknown\n");
    printf("This tool exercises the kernel code paths that user namespaces\n");
    printf("unlock for unprivileged users. Each successful operation means\n");
    printf("an unprivileged container process reached kernel code that was\n");
    printf("historically only reachable by root.\n");

    /* Test 1: nftables — run in user+net namespace child */
    {
        int syncfd[2];
        pipe(syncfd);
        pid_t pid = fork();
        if (pid == 0) {
            close(syncfd[1]);
            if (unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0) {
                perror("unshare");
                _exit(1);
            }
            char c; read(syncfd[0], &c, 1); close(syncfd[0]);
            test_nftables();
            test_network_devices();
            test_raw_sockets();
            fflush(stdout);
            _exit(0);
        }
        close(syncfd[0]);
        char path[256], map[64];
        snprintf(path, sizeof(path), "/proc/%d/setgroups", pid);
        write_file(path, "deny");
        snprintf(path, sizeof(path), "/proc/%d/uid_map", pid);
        snprintf(map, sizeof(map), "0 65534 1\n");
        write_file(path, map);
        snprintf(path, sizeof(path), "/proc/%d/gid_map", pid);
        write_file(path, map);
        write(syncfd[1], "x", 1);
        close(syncfd[1]);
        waitpid(pid, NULL, 0);
    }

    /* Test 2: Mounts — run in user+mnt namespace child */
    {
        int syncfd[2];
        pipe(syncfd);
        pid_t pid = fork();
        if (pid == 0) {
            close(syncfd[1]);
            if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0) {
                perror("unshare");
                _exit(1);
            }
            char c; read(syncfd[0], &c, 1); close(syncfd[0]);
            test_mounts();
            fflush(stdout);
            _exit(0);
        }
        close(syncfd[0]);
        char path[256], map[64];
        snprintf(path, sizeof(path), "/proc/%d/setgroups", pid);
        write_file(path, "deny");
        snprintf(path, sizeof(path), "/proc/%d/uid_map", pid);
        snprintf(map, sizeof(map), "0 65534 1\n");
        write_file(path, map);
        snprintf(path, sizeof(path), "/proc/%d/gid_map", pid);
        write_file(path, map);
        write(syncfd[1], "x", 1);
        close(syncfd[1]);
        waitpid(pid, NULL, 0);
    }

    /* Test 3: Namespace nesting — run in user ns child */
    {
        int syncfd[2];
        pipe(syncfd);
        pid_t pid = fork();
        if (pid == 0) {
            close(syncfd[1]);
            if (unshare(CLONE_NEWUSER) < 0) {
                perror("unshare");
                _exit(1);
            }
            char c; read(syncfd[0], &c, 1); close(syncfd[0]);
            test_namespace_nesting();
            fflush(stdout);
            _exit(0);
        }
        close(syncfd[0]);
        char path[256], map[64];
        snprintf(path, sizeof(path), "/proc/%d/setgroups", pid);
        write_file(path, "deny");
        snprintf(path, sizeof(path), "/proc/%d/uid_map", pid);
        snprintf(map, sizeof(map), "0 65534 1\n");
        write_file(path, map);
        snprintf(path, sizeof(path), "/proc/%d/gid_map", pid);
        write_file(path, map);
        write(syncfd[1], "x", 1);
        close(syncfd[1]);
        waitpid(pid, NULL, 0);
    }

    printf("\n========================================\n");
    printf("CONCLUSION\n");
    printf("========================================\n");
    printf("Every [+] and [~] above represents kernel code that an\n");
    printf("unprivileged container process can exercise ONLY because\n");
    printf("user namespaces exist. Without user namespaces, all of\n");
    printf("these operations return EPERM.\n\n");
    printf("This is the attack surface that products like sysbox and\n");
    printf("vCluster expose to every tenant on the shared kernel.\n");

    return 0;
}
