/*
 * userns-probe.c — User Namespace Attack Surface Measurement
 *
 * Measures the kernel attack surface delta between a regular unprivileged
 * process and the same process inside a user namespace. Probes include:
 *
 *  - Runs probes as a non-root UID (65534/nobody) for clean baseline
 *  - Tests combined namespace chains: user+mount, user+net, user+pid, etc.
 *  - Inside user+mount ns: mount tmpfs, overlay, proc, sysfs, etc.
 *  - Inside user+net ns: create devices, netfilter rules, raw sockets
 *  - Counts the full attack surface delta
 *
 * Build: gcc -static -o userns-probe userns-probe.c -lpthread
 * Run:   ./userns-probe  (must start as root to drop to nobody)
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
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

/* ================================================================
 * Result tracking
 * ================================================================ */
typedef struct {
    const char *name;
    const char *subsystem;
    const char *description;
    int baseline_errno;
    int userns_errno;
    int ambient_errno;
} probe_result_t;

#define MAX_PROBES 512
static probe_result_t results[MAX_PROBES];
static int result_count = 0;

/* Ambient mode measures the context the process was handed, rather than
 * constructing a baseline and a user namespace to compare. It exists to
 * compare container runtimes: a Sysbox container is already uid 0 inside a
 * user namespace, while a stock container is uid 0 in the init user namespace
 * behind a seccomp filter that denies creating one. The runtime sets the
 * context, so the probe must not. */
static int ambient_mode = 0;
static int json_output = 0;
static const char *run_label = "ambient";

static int is_blocked(int err) {
    return (err == EPERM || err == EACCES);
}

static int is_reached(int err) {
    return !is_blocked(err);
}

/* ================================================================
 * Helpers
 * ================================================================ */
static int write_file(const char *path, const char *data) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    int ret = write(fd, data, strlen(data));
    close(fd);
    return ret < 0 ? -1 : 0;
}

static const char *errno_name(int err) {
    switch (err) {
        case 0: return "OK";
        case EPERM: return "EPERM";
        case EACCES: return "EACCES";
        case ENOSYS: return "ENOSYS";
        case EINVAL: return "EINVAL";
        case ENOENT: return "ENOENT";
        case ENODEV: return "ENODEV";
        case EBUSY: return "EBUSY";
        case ENOMEM: return "ENOMEM";
        case EEXIST: return "EEXIST";
        case ENOTDIR: return "ENOTDIR";
        case ENOTSUP: return "ENOTSUP";
        case EPROTONOSUPPORT: return "EPROTONOSUP";
        case EAFNOSUPPORT: return "EAFNOSUP";
        case ENOPROTOOPT: return "ENOPROTOOPT";
        case ENOSPC: return "ENOSPC";
        case EMFILE: return "EMFILE";
        case ENFILE: return "ENFILE";
        default: {
            static __thread char buf[32];
            snprintf(buf, sizeof(buf), "E#%d", err);
            return buf;
        }
    }
}

/* ================================================================
 * Namespace setup helpers
 *
 * "baseline" = run as nobody (uid 65534), no user namespace
 * "userns"  = create user namespace, map uid 0 -> 65534, then optionally
 *             create additional namespaces (mnt, net, pid, etc.)
 * ================================================================ */

/* Flags for what namespace context to set up before running a probe */
#define CTX_NONE        0
#define CTX_USERNS      (1 << 0)
#define CTX_USERNS_MNT  (1 << 1)   /* user + mount ns */
#define CTX_USERNS_NET  (1 << 2)   /* user + net ns */
#define CTX_USERNS_PID  (1 << 3)   /* user + pid ns */
#define CTX_USERNS_IPC  (1 << 4)   /* user + ipc ns */
#define CTX_AMBIENT     (1 << 5)   /* run as-is: no setuid, no unshare */
#define CTX_USERNS_ALL  (CTX_USERNS | CTX_USERNS_MNT | CTX_USERNS_NET)

typedef int (*probe_fn_t)(void);

/* Run a probe as uid 65534 (nobody), optionally inside namespace(s).
 * Returns errno from the probe (0 = success). */
static int run_probe(probe_fn_t fn, int ctx) {
    int pipefd[2];
    if (pipe(pipefd) < 0) return -1;

    int syncfd[2];
    if (pipe(syncfd) < 0) { close(pipefd[0]); close(pipefd[1]); return -1; }

    pid_t pid = fork();
    if (pid < 0) return -1;

    if (pid == 0) {
        /* Child */
        close(pipefd[0]);
        close(syncfd[1]);

        if (ctx & CTX_AMBIENT) {
            /* Run exactly as the runtime handed us: no uid change, no
             * unshare. Whatever privilege the container was started with is
             * the thing under measurement. */
            close(syncfd[0]);
        } else if (ctx & CTX_USERNS) {
            /* Create user namespace */
            int flags = CLONE_NEWUSER;
            if (ctx & CTX_USERNS_MNT) flags |= CLONE_NEWNS;
            if (ctx & CTX_USERNS_NET) flags |= CLONE_NEWNET;
            if (ctx & CTX_USERNS_PID) flags |= CLONE_NEWPID;
            if (ctx & CTX_USERNS_IPC) flags |= CLONE_NEWIPC;

            if (unshare(flags) < 0) {
                int err = errno;
                write(pipefd[1], &err, sizeof(err));
                _exit(1);
            }

            /* Wait for parent to set up UID/GID mapping */
            char c;
            read(syncfd[0], &c, 1);
            close(syncfd[0]);
        } else {
            close(syncfd[0]);
            /* Drop to nobody for baseline */
            if (setgid(65534) < 0 || setuid(65534) < 0) {
                int err = errno;
                write(pipefd[1], &err, sizeof(err));
                _exit(1);
            }
        }

        int err = fn();
        write(pipefd[1], &err, sizeof(err));
        close(pipefd[1]);
        _exit(0);
    }

    /* Parent */
    close(pipefd[1]);
    close(syncfd[0]);

    if (ctx & CTX_USERNS) {
        /* Set up UID/GID mapping for the child */
        char path[256], mapping[64];

        snprintf(path, sizeof(path), "/proc/%d/setgroups", pid);
        write_file(path, "deny");

        /* Map uid 0 in child namespace to uid 65534 outside */
        snprintf(path, sizeof(path), "/proc/%d/uid_map", pid);
        snprintf(mapping, sizeof(mapping), "0 65534 1\n");
        write_file(path, mapping);

        snprintf(path, sizeof(path), "/proc/%d/gid_map", pid);
        snprintf(mapping, sizeof(mapping), "0 65534 1\n");
        write_file(path, mapping);

        /* Signal child to proceed */
        write(syncfd[1], "x", 1);
    }
    close(syncfd[1]);

    int err = -1;
    read(pipefd[0], &err, sizeof(err));
    close(pipefd[0]);
    waitpid(pid, NULL, 0);
    return err;
}

/* ================================================================
 * PROBE FUNCTIONS
 * ================================================================ */

/* --- Mount probes (test inside user+mnt ns context) --- */

static int probe_mount_tmpfs(void) {
    mkdir("/tmp/p_mnt", 0755);
    int r = mount("none", "/tmp/p_mnt", "tmpfs", 0, "size=4096");
    int e = r < 0 ? errno : 0;
    if (r == 0) umount("/tmp/p_mnt");
    rmdir("/tmp/p_mnt");
    return e;
}

static int probe_mount_proc(void) {
    mkdir("/tmp/p_proc", 0755);
    int r = mount("none", "/tmp/p_proc", "proc", 0, NULL);
    int e = r < 0 ? errno : 0;
    if (r == 0) umount("/tmp/p_proc");
    rmdir("/tmp/p_proc");
    return e;
}

static int probe_mount_sysfs(void) {
    mkdir("/tmp/p_sys", 0755);
    int r = mount("none", "/tmp/p_sys", "sysfs", 0, NULL);
    int e = r < 0 ? errno : 0;
    if (r == 0) umount("/tmp/p_sys");
    rmdir("/tmp/p_sys");
    return e;
}

static int probe_mount_devpts(void) {
    mkdir("/tmp/p_devpts", 0755);
    int r = mount("none", "/tmp/p_devpts", "devpts", 0, "newinstance");
    int e = r < 0 ? errno : 0;
    if (r == 0) umount("/tmp/p_devpts");
    rmdir("/tmp/p_devpts");
    return e;
}

static int probe_mount_overlay(void) {
    /* Need tmpfs first for writable dirs */
    mkdir("/tmp/p_ovl", 0755);
    mount("none", "/tmp/p_ovl", "tmpfs", 0, "size=1M");
    mkdir("/tmp/p_ovl/l", 0755);
    mkdir("/tmp/p_ovl/u", 0755);
    mkdir("/tmp/p_ovl/w", 0755);
    mkdir("/tmp/p_ovl/m", 0755);
    int r = mount("overlay", "/tmp/p_ovl/m", "overlay", 0,
                  "lowerdir=/tmp/p_ovl/l,upperdir=/tmp/p_ovl/u,"
                  "workdir=/tmp/p_ovl/w");
    int e = r < 0 ? errno : 0;
    if (r == 0) umount("/tmp/p_ovl/m");
    umount("/tmp/p_ovl");
    rmdir("/tmp/p_ovl");
    return e;
}

static int probe_mount_cgroup2(void) {
    mkdir("/tmp/p_cg2", 0755);
    int r = mount("none", "/tmp/p_cg2", "cgroup2", 0, NULL);
    int e = r < 0 ? errno : 0;
    if (r == 0) umount("/tmp/p_cg2");
    rmdir("/tmp/p_cg2");
    return e;
}

static int probe_mount_mqueue(void) {
    mkdir("/tmp/p_mq", 0755);
    int r = mount("none", "/tmp/p_mq", "mqueue", 0, NULL);
    int e = r < 0 ? errno : 0;
    if (r == 0) umount("/tmp/p_mq");
    rmdir("/tmp/p_mq");
    return e;
}

static int probe_mount_bind(void) {
    mkdir("/tmp/p_bs", 0755);
    mkdir("/tmp/p_bd", 0755);
    int r = mount("/tmp/p_bs", "/tmp/p_bd", NULL, MS_BIND, NULL);
    int e = r < 0 ? errno : 0;
    if (r == 0) umount("/tmp/p_bd");
    rmdir("/tmp/p_bs");
    rmdir("/tmp/p_bd");
    return e;
}

static int probe_mount_ramfs(void) {
    mkdir("/tmp/p_ramfs", 0755);
    int r = mount("none", "/tmp/p_ramfs", "ramfs", 0, NULL);
    int e = r < 0 ? errno : 0;
    if (r == 0) umount("/tmp/p_ramfs");
    rmdir("/tmp/p_ramfs");
    return e;
}

static int probe_mount_hugetlbfs(void) {
    mkdir("/tmp/p_huge", 0755);
    int r = mount("none", "/tmp/p_huge", "hugetlbfs", 0, NULL);
    int e = r < 0 ? errno : 0;
    if (r == 0) umount("/tmp/p_huge");
    rmdir("/tmp/p_huge");
    return e;
}

/* Helper: recv with a 2-second timeout to avoid hanging on netlink */
static int recv_timeout(int fd, void *buf, size_t len, int flags) {
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return recv(fd, buf, len, flags);
}

/* --- Network probes (test inside user+net ns context) --- */

static int probe_netlink_route(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    int e = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    return e;
}

static int probe_netlink_netfilter(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    int e = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    return e;
}

static int probe_raw_socket(void) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    int e = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    return e;
}

static int probe_packet_socket(void) {
    int fd = socket(AF_PACKET, SOCK_RAW, 0);
    int e = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    return e;
}

static int probe_create_veth(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) return errno;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrbuf[512];
    } req;

    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL;
    req.ifi.ifi_family = AF_UNSPEC;

    struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = IFLA_IFNAME;
    rta->rta_len = RTA_LENGTH(strlen("probe0") + 1);
    memcpy(RTA_DATA(rta), "probe0", 7);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    struct rtattr *li = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    li->rta_type = IFLA_LINKINFO;
    struct rtattr *kind = (struct rtattr *)(((char *)li) + RTA_LENGTH(0));
    kind->rta_type = 1; /* IFLA_INFO_KIND */
    kind->rta_len = RTA_LENGTH(5);
    memcpy(RTA_DATA(kind), "veth", 5);
    li->rta_len = RTA_LENGTH(0) + RTA_ALIGN(kind->rta_len);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(li->rta_len);

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    int ret = sendto(fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa));
    int e = ret < 0 ? errno : 0;

    if (ret >= 0) {
        char buf[4096];
        ret = recv_timeout(fd, buf, sizeof(buf), 0);
        if (ret > 0) {
            struct nlmsghdr *resp = (struct nlmsghdr *)buf;
            if (resp->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *nlerr = (struct nlmsgerr *)NLMSG_DATA(resp);
                e = -nlerr->error;
            }
        }
    }
    close(fd);
    return e;
}

static int probe_create_bridge(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) return errno;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrbuf[512];
    } req;

    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL;
    req.ifi.ifi_family = AF_UNSPEC;

    struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = IFLA_IFNAME;
    rta->rta_len = RTA_LENGTH(9);
    memcpy(RTA_DATA(rta), "br-probe", 9);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    struct rtattr *li = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    li->rta_type = IFLA_LINKINFO;
    struct rtattr *kind = (struct rtattr *)(((char *)li) + RTA_LENGTH(0));
    kind->rta_type = 1;
    kind->rta_len = RTA_LENGTH(7);
    memcpy(RTA_DATA(kind), "bridge", 7);
    li->rta_len = RTA_LENGTH(0) + RTA_ALIGN(kind->rta_len);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(li->rta_len);

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    int ret = sendto(fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa));
    int e = ret < 0 ? errno : 0;

    if (ret >= 0) {
        char buf[4096];
        ret = recv_timeout(fd, buf, sizeof(buf), 0);
        if (ret > 0) {
            struct nlmsghdr *resp = (struct nlmsghdr *)buf;
            if (resp->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *nlerr = (struct nlmsgerr *)NLMSG_DATA(resp);
                e = -nlerr->error;
            }
        }
    }
    close(fd);
    return e;
}

static int probe_create_dummy_dev(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) return errno;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrbuf[512];
    } req;

    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL;
    req.ifi.ifi_family = AF_UNSPEC;

    struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = IFLA_IFNAME;
    rta->rta_len = RTA_LENGTH(7);
    memcpy(RTA_DATA(rta), "dummy0", 7);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    struct rtattr *li = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    li->rta_type = IFLA_LINKINFO;
    struct rtattr *kind = (struct rtattr *)(((char *)li) + RTA_LENGTH(0));
    kind->rta_type = 1;
    kind->rta_len = RTA_LENGTH(6);
    memcpy(RTA_DATA(kind), "dummy", 6);
    li->rta_len = RTA_LENGTH(0) + RTA_ALIGN(kind->rta_len);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(li->rta_len);

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    int ret = sendto(fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa));
    int e = ret < 0 ? errno : 0;

    if (ret >= 0) {
        char buf[4096];
        ret = recv_timeout(fd, buf, sizeof(buf), 0);
        if (ret > 0) {
            struct nlmsghdr *resp = (struct nlmsghdr *)buf;
            if (resp->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *nlerr = (struct nlmsgerr *)NLMSG_DATA(resp);
                e = -nlerr->error;
            }
        }
    }
    close(fd);
    return e;
}

static int probe_create_vxlan(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) return errno;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrbuf[512];
    } req;

    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL;
    req.ifi.ifi_family = AF_UNSPEC;

    struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = IFLA_IFNAME;
    rta->rta_len = RTA_LENGTH(7);
    memcpy(RTA_DATA(rta), "vxlan0", 7);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    struct rtattr *li = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    li->rta_type = IFLA_LINKINFO;
    struct rtattr *kind = (struct rtattr *)(((char *)li) + RTA_LENGTH(0));
    kind->rta_type = 1;
    kind->rta_len = RTA_LENGTH(6);
    memcpy(RTA_DATA(kind), "vxlan", 6);
    li->rta_len = RTA_LENGTH(0) + RTA_ALIGN(kind->rta_len);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(li->rta_len);

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    int ret = sendto(fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa));
    int e = ret < 0 ? errno : 0;

    if (ret >= 0) {
        char buf[4096];
        ret = recv_timeout(fd, buf, sizeof(buf), 0);
        if (ret > 0) {
            struct nlmsghdr *resp = (struct nlmsghdr *)buf;
            if (resp->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *nlerr = (struct nlmsgerr *)NLMSG_DATA(resp);
                e = -nlerr->error;
            }
        }
    }
    close(fd);
    return e;
}

/* --- Namespace creation probes --- */

static int probe_unshare_userns(void) {
    int r = unshare(CLONE_NEWUSER);
    return r < 0 ? errno : 0;
}

static int probe_unshare_netns(void) {
    int r = unshare(CLONE_NEWNET);
    return r < 0 ? errno : 0;
}

static int probe_unshare_mntns(void) {
    int r = unshare(CLONE_NEWNS);
    return r < 0 ? errno : 0;
}

static int probe_unshare_pidns(void) {
    int r = unshare(CLONE_NEWPID);
    return r < 0 ? errno : 0;
}

static int probe_unshare_ipcns(void) {
    int r = unshare(CLONE_NEWIPC);
    return r < 0 ? errno : 0;
}

static int probe_unshare_utsns(void) {
    int r = unshare(CLONE_NEWUTS);
    return r < 0 ? errno : 0;
}

static int probe_unshare_cgroupns(void) {
    int r = unshare(CLONE_NEWCGROUP);
    return r < 0 ? errno : 0;
}

/* --- Capability-gated probes --- */

static int probe_mknod_char(void) {
    int r = mknod("/tmp/pnode", S_IFCHR | 0666, 0x0103);
    int e = r < 0 ? errno : 0;
    if (r == 0) unlink("/tmp/pnode");
    return e;
}

static int probe_mknod_block(void) {
    int r = mknod("/tmp/pblk", S_IFBLK | 0666, 0x0801);
    int e = r < 0 ? errno : 0;
    if (r == 0) unlink("/tmp/pblk");
    return e;
}

static int probe_chroot(void) {
    int r = chroot("/tmp");
    int e = r < 0 ? errno : 0;
    return e;
}

static int probe_sethostname(void) {
    int r = sethostname("probe", 5);
    return r < 0 ? errno : 0;
}

static int probe_setdomainname(void) {
    int r = setdomainname("probe.local", 11);
    return r < 0 ? errno : 0;
}

/* --- BPF probes --- */

static int probe_bpf_socket_filter(void) {
    struct {
        unsigned long long insns[2];
    } prog = {
        .insns = {
            0x00000000000000b7ULL, /* mov r0, 0 */
            0x0000000000000095ULL, /* exit */
        }
    };
    struct {
        unsigned int prog_type;
        unsigned int insn_cnt;
        unsigned long long insns;
        unsigned long long license;
        unsigned int log_level;
        unsigned int log_size;
        unsigned long long log_buf;
        unsigned int kern_version;
        unsigned int prog_flags;
    } attr = {
        .prog_type = 1, /* BPF_PROG_TYPE_SOCKET_FILTER */
        .insn_cnt = 2,
        .insns = (unsigned long long)&prog.insns,
        .license = (unsigned long long)"GPL",
    };
    int ret = syscall(SYS_bpf, 5 /* BPF_PROG_LOAD */, &attr, sizeof(attr));
    int e = ret < 0 ? errno : 0;
    if (ret >= 0) close(ret);
    return e;
}

static int probe_bpf_map_create(void) {
    struct {
        unsigned int map_type;
        unsigned int key_size;
        unsigned int value_size;
        unsigned int max_entries;
    } attr = {
        .map_type = 1, /* BPF_MAP_TYPE_HASH */
        .key_size = 4,
        .value_size = 4,
        .max_entries = 16,
    };
    int ret = syscall(SYS_bpf, 0 /* BPF_MAP_CREATE */, &attr, sizeof(attr));
    int e = ret < 0 ? errno : 0;
    if (ret >= 0) close(ret);
    return e;
}

/* --- Perf / tracing probes --- */

static int probe_perf_event(void) {
    struct {
        unsigned int type;
        unsigned int size;
        unsigned long long config;
        char padding[128];
    } attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = 1; /* PERF_TYPE_SOFTWARE */
    attr.size = sizeof(attr);
    attr.config = 0; /* PERF_COUNT_SW_CPU_CLOCK */
    int ret = syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0);
    int e = ret < 0 ? errno : 0;
    if (ret >= 0) close(ret);
    return e;
}

/* --- Keyring probes --- */

static int probe_keyctl_session(void) {
    int ret = syscall(SYS_keyctl, 1 /* KEYCTL_JOIN_SESSION_KEYRING */, NULL, 0, 0, 0);
    return ret < 0 ? errno : 0;
}

static int probe_add_key(void) {
    int ret = syscall(SYS_add_key, "user", "probe_key", "data", 4,
                      -4 /* KEY_SPEC_SESSION_KEYRING */);
    return ret < 0 ? errno : 0;
}

/* --- Nested user namespace stress --- */

static int probe_nested_userns_depth(void) {
    /* Try to create deeply nested user namespaces.
     * Returns 0 if we get to depth 5+, or EPERM if blocked. */
    int depth = 0;
    int max_depth = 32;

    for (int i = 0; i < max_depth; i++) {
        int r = unshare(CLONE_NEWUSER);
        if (r < 0) break;
        depth++;
        /* Write uid_map for this level */
        char path[64], map[64];
        snprintf(path, sizeof(path), "/proc/self/uid_map");
        snprintf(map, sizeof(map), "0 0 1\n");
        /* ignore errors here — we just care about the depth */
        write_file("/proc/self/setgroups", "deny");
        write_file(path, map);
        snprintf(path, sizeof(path), "/proc/self/gid_map");
        write_file(path, map);
    }

    /* Return depth as a "success" indicator encoded in errno space.
     * Depth 0 = EPERM (blocked), depth > 0 = reached */
    if (depth == 0) return EPERM;
    return 0; /* succeeded in creating nested namespaces */
}

/* === nftables probes (the big one for CVE surface) === */

/* NFNL protocol families and messages */
#define NFNL_SUBSYS_NFTABLES 10
#define NFT_MSG_NEWTABLE 0
/* NFT_MSG_NEWCHAIN shares value 2 with DELTABLE — the kernel
   disambiguates by subsystem context, not by message number alone. */
#define NFT_MSG_NEWCHAIN 2
#define NFT_MSG_NEWRULE 6

/* nfnetlink header */
struct nfgenmsg {
    unsigned char nfgen_family;
    unsigned char version;
    unsigned short res_id;
};

/* nftables attributes */
#define NFTA_TABLE_NAME 1
#define NFTA_TABLE_FLAGS 2
#define NFTA_CHAIN_TABLE 1
#define NFTA_CHAIN_NAME 3
#define NFTA_CHAIN_TYPE 7
#define NFTA_CHAIN_HOOK 4
#define NFTA_HOOK_HOOKNUM 1
#define NFTA_HOOK_PRIORITY 2

static int probe_nft_create_table(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    if (fd < 0) return errno;

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int e = errno;
        close(fd);
        return e;
    }

    struct {
        struct nlmsghdr nh;
        struct nfgenmsg nfg;
        char attrbuf[256];
    } req;

    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK;
    req.nfg.nfgen_family = 2; /* AF_INET */
    req.nfg.version = 0;
    req.nfg.res_id = 0;
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));

    /* NFTA_TABLE_NAME */
    struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = NFTA_TABLE_NAME;
    rta->rta_len = RTA_LENGTH(strlen("probe_tbl") + 1);
    memcpy(RTA_DATA(rta), "probe_tbl", 10);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    struct sockaddr_nl dest = { .nl_family = AF_NETLINK };
    int ret = sendto(fd, &req, req.nh.nlmsg_len, 0,
                     (struct sockaddr *)&dest, sizeof(dest));
    int e = ret < 0 ? errno : 0;

    if (ret >= 0) {
        char buf[4096];
        ret = recv_timeout(fd, buf, sizeof(buf), 0);
        if (ret > 0) {
            struct nlmsghdr *resp = (struct nlmsghdr *)buf;
            if (resp->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *nlerr = (struct nlmsgerr *)NLMSG_DATA(resp);
                e = -nlerr->error;
            }
        }
    }

    close(fd);
    return e;
}

static int probe_nft_create_chain(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    if (fd < 0) return errno;

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    bind(fd, (struct sockaddr *)&sa, sizeof(sa));

    /* First create a table */
    struct {
        struct nlmsghdr nh;
        struct nfgenmsg nfg;
        char attrbuf[256];
    } req;

    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK;
    req.nfg.nfgen_family = 2;
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));

    struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = NFTA_TABLE_NAME;
    rta->rta_len = RTA_LENGTH(strlen("chain_tbl") + 1);
    memcpy(RTA_DATA(rta), "chain_tbl", 10);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    struct sockaddr_nl dest = { .nl_family = AF_NETLINK };
    sendto(fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&dest, sizeof(dest));
    char buf[4096];
    recv_timeout(fd, buf, sizeof(buf), 0);

    /* Now create a chain */
    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK;
    req.nfg.nfgen_family = 2;
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));

    /* Table name */
    rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = NFTA_CHAIN_TABLE;
    rta->rta_len = RTA_LENGTH(10);
    memcpy(RTA_DATA(rta), "chain_tbl", 10);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    /* Chain name */
    rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = NFTA_CHAIN_NAME;
    rta->rta_len = RTA_LENGTH(strlen("probe_chain") + 1);
    memcpy(RTA_DATA(rta), "probe_chain", 12);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    int ret = sendto(fd, &req, req.nh.nlmsg_len, 0,
                     (struct sockaddr *)&dest, sizeof(dest));
    int e = ret < 0 ? errno : 0;

    if (ret >= 0) {
        ret = recv_timeout(fd, buf, sizeof(buf), 0);
        if (ret > 0) {
            struct nlmsghdr *resp = (struct nlmsghdr *)buf;
            if (resp->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *nlerr = (struct nlmsgerr *)NLMSG_DATA(resp);
                e = -nlerr->error;
            }
        }
    }

    close(fd);
    return e;
}

/* === AUDIT / TRACE probes === */
#ifndef NETLINK_AUDIT
#define NETLINK_AUDIT 9
#endif

static int probe_netlink_audit(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_AUDIT);
    int e = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    return e;
}

#ifndef NETLINK_KOBJECT_UEVENT
#define NETLINK_KOBJECT_UEVENT 15
#endif

static int probe_netlink_uevent(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
    int e = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    return e;
}

/* ================================================================
 * Test harness
 * ================================================================ */

static void run_test(const char *name, const char *subsystem,
                     const char *desc, probe_fn_t fn,
                     int baseline_ctx, int userns_ctx) {
    if (result_count >= MAX_PROBES) return;
    probe_result_t *r = &results[result_count++];
    r->name = name;
    r->subsystem = subsystem;
    r->description = desc;

    if (ambient_mode) {
        /* One column only. The comparison happens across runs, not within
         * a run, so the baseline and userns contexts are not constructed. */
        r->ambient_errno = run_probe(fn, CTX_AMBIENT);
        r->baseline_errno = -1;
        r->userns_errno = -1;
        return;
    }

    r->ambient_errno = -1;
    r->baseline_errno = run_probe(fn, baseline_ctx);
    r->userns_errno = run_probe(fn, userns_ctx);
}

/* Report the AppArmor profile confining this process, if any. Ubuntu 24.04
 * ships kernel.apparmor_restrict_unprivileged_userns=1, so a denial here can
 * come from LSM policy rather than from seccomp or the runtime. Recording it
 * keeps us from attributing an AppArmor decision to the container runtime. */
static void print_confinement(const char *prefix) {
    char buf[256] = {0};
    int fd = open("/proc/self/attr/current", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            char *nl = strchr(buf, '\n');
            if (nl) *nl = '\0';
        }
    }
    if (buf[0] == '\0') snprintf(buf, sizeof(buf), "none");
    printf("%sapparmor=%s\n", prefix, buf);
}

static void print_json(void) {
    struct utsname uts;
    if (uname(&uts) != 0) snprintf(uts.release, sizeof(uts.release), "unknown");

    int reached = 0;
    for (int i = 0; i < result_count; i++)
        if (is_reached(results[i].ambient_errno)) reached++;

    printf("{\n");
    printf("  \"label\": \"%s\",\n", run_label);
    printf("  \"kernel\": \"%s\",\n", uts.release);
    printf("  \"uid\": %d,\n", getuid());
    printf("  \"total\": %d,\n", result_count);
    printf("  \"reached\": %d,\n", reached);
    printf("  \"probes\": [\n");
    for (int i = 0; i < result_count; i++) {
        probe_result_t *r = &results[i];
        printf("    {\"name\": \"%s\", \"subsystem\": \"%s\", "
               "\"errno\": \"%s\", \"reached\": %s}%s\n",
               r->name, r->subsystem, errno_name(r->ambient_errno),
               is_reached(r->ambient_errno) ? "true" : "false",
               i + 1 < result_count ? "," : "");
    }
    printf("  ]\n");
    printf("}\n");
}

static void print_ambient_table(void) {
    printf("\n%-24s %-12s %-12s %s\n",
           "PROBE", "RESULT", "REACHED", "SUBSYSTEM");
    printf("%-24s %-12s %-12s %s\n",
           "------------------------", "------------", "------------",
           "---------");

    int reached = 0;
    for (int i = 0; i < result_count; i++) {
        probe_result_t *r = &results[i];
        int ok = is_reached(r->ambient_errno);
        if (ok) reached++;
        printf("%-24s %-12s %-12s %s\n",
               r->name, errno_name(r->ambient_errno),
               ok ? "yes" : "no", r->subsystem);
    }

    printf("\n=== SUMMARY (%s) ===\n", run_label);
    printf("Total probes:       %d\n", result_count);
    printf("Reachable as-is:    %d / %d\n", reached, result_count);
}

static void usage(const char *prog) {
    fprintf(stderr,
        "usage: %s [--ambient] [--json] [--label NAME]\n"
        "\n"
        "  (default)      compare an unprivileged baseline against a\n"
        "                 self-created user namespace on this host\n"
        "  --ambient      probe the context this process was handed, without\n"
        "                 changing uid or creating namespaces. Use this to\n"
        "                 compare container runtimes against each other.\n"
        "  --json         emit machine-readable output (implies --ambient)\n"
        "  --label NAME   tag the run so results can be joined across runs\n",
        prog);
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ambient") == 0) {
            ambient_mode = 1;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_output = 1;
            ambient_mode = 1;
        } else if (strcmp(argv[i], "--label") == 0 && i + 1 < argc) {
            run_label = argv[++i];
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    /* In JSON mode the probe sections would corrupt the document, so park
     * stdout on /dev/null for the duration and restore it to emit. */
    int saved_stdout = -1;
    if (json_output) {
        fflush(stdout);
        saved_stdout = dup(STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            close(devnull);
        }
    }

    printf("=== User Namespace Attack Surface Probe v2 ===\n");
    struct utsname uts;
    if (uname(&uts) == 0)
        printf("Kernel: %s\n", uts.release);
    else
        printf("Kernel: unknown\n");
    printf("PID: %d, UID: %d, GID: %d\n", getpid(), getuid(), getgid());
    if (ambient_mode) {
        printf("Mode: ambient (label=%s)\n", run_label);
        printf("Context: as handed to this process by the runtime\n");
        print_confinement("Confinement: ");
        printf("\n");
    } else {
        printf("Baseline context: uid 65534 (nobody), no userns\n");
        printf("Userns context:   uid 0 (mapped from 65534) inside user namespace\n\n");
    }

    /*
     * SECTION 1: Namespace creation
     * Baseline: as nobody, no userns
     * Userns: inside user namespace
     */
    printf("--- Probing namespace creation ---\n");
    run_test("unshare(NEWUSER)", "namespace", "Create user namespace",
             probe_unshare_userns, CTX_NONE, CTX_USERNS);
    run_test("unshare(NEWNET)", "namespace", "Create network namespace",
             probe_unshare_netns, CTX_NONE, CTX_USERNS);
    run_test("unshare(NEWNS)", "namespace", "Create mount namespace",
             probe_unshare_mntns, CTX_NONE, CTX_USERNS);
    run_test("unshare(NEWPID)", "namespace", "Create PID namespace",
             probe_unshare_pidns, CTX_NONE, CTX_USERNS);
    run_test("unshare(NEWIPC)", "namespace", "Create IPC namespace",
             probe_unshare_ipcns, CTX_NONE, CTX_USERNS);
    run_test("unshare(NEWUTS)", "namespace", "Create UTS namespace",
             probe_unshare_utsns, CTX_NONE, CTX_USERNS);
    run_test("unshare(NEWCGROUP)", "namespace", "Create cgroup namespace",
             probe_unshare_cgroupns, CTX_NONE, CTX_USERNS);

    /*
     * SECTION 2: Mount operations
     * Baseline: nobody, no userns
     * Userns: inside user+mount namespace (this is the realistic attack)
     */
    printf("--- Probing mount operations ---\n");
    run_test("mount(tmpfs)", "mount", "Mount tmpfs",
             probe_mount_tmpfs, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("mount(proc)", "mount", "Mount procfs",
             probe_mount_proc, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("mount(sysfs)", "mount", "Mount sysfs",
             probe_mount_sysfs, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("mount(devpts)", "mount", "Mount devpts",
             probe_mount_devpts, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("mount(overlay)", "mount", "Mount overlayfs",
             probe_mount_overlay, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("mount(cgroup2)", "mount", "Mount cgroup2",
             probe_mount_cgroup2, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("mount(mqueue)", "mount", "Mount mqueue",
             probe_mount_mqueue, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("mount(bind)", "mount", "Bind mount",
             probe_mount_bind, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("mount(ramfs)", "mount", "Mount ramfs",
             probe_mount_ramfs, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("mount(hugetlbfs)", "mount", "Mount hugetlbfs",
             probe_mount_hugetlbfs, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);

    /*
     * SECTION 3: Network operations
     * Baseline: nobody, no userns
     * Userns: inside user+net namespace
     */
    printf("--- Probing network operations ---\n");
    run_test("netlink(ROUTE)", "network", "Open NETLINK_ROUTE socket",
             probe_netlink_route, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);
    run_test("netlink(NETFILTER)", "network", "Open NETLINK_NETFILTER socket",
             probe_netlink_netfilter, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);
    run_test("netlink(AUDIT)", "network", "Open NETLINK_AUDIT socket",
             probe_netlink_audit, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);
    run_test("netlink(UEVENT)", "network", "Open NETLINK_KOBJECT_UEVENT socket",
             probe_netlink_uevent, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);
    run_test("socket(RAW)", "network", "Create raw IP socket",
             probe_raw_socket, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);
    run_test("socket(PACKET)", "network", "Create AF_PACKET socket",
             probe_packet_socket, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);
    run_test("create_veth", "network", "Create veth pair",
             probe_create_veth, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);
    run_test("create_bridge", "network", "Create bridge device",
             probe_create_bridge, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);
    run_test("create_dummy", "network", "Create dummy device",
             probe_create_dummy_dev, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);
    run_test("create_vxlan", "network", "Create VXLAN device",
             probe_create_vxlan, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);

    /*
     * SECTION 4: Netfilter/nftables
     * Baseline: nobody, no userns
     * Userns: inside user+net namespace
     */
    printf("--- Probing nftables operations ---\n");
    run_test("nft_new_table", "nftables", "Create nftables table",
             probe_nft_create_table, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);
    run_test("nft_new_chain", "nftables", "Create nftables chain",
             probe_nft_create_chain, CTX_NONE, CTX_USERNS | CTX_USERNS_NET);

    /*
     * SECTION 5: Capabilities-gated operations
     * Baseline: nobody, no userns
     * Userns: inside user namespace only
     */
    printf("--- Probing capability-gated operations ---\n");
    run_test("mknod(char)", "caps", "Create char device node",
             probe_mknod_char, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("mknod(block)", "caps", "Create block device node",
             probe_mknod_block, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("chroot()", "caps", "Change root directory",
             probe_chroot, CTX_NONE, CTX_USERNS | CTX_USERNS_MNT);
    run_test("sethostname()", "caps", "Set hostname",
             probe_sethostname, CTX_NONE, CTX_USERNS);
    run_test("setdomainname()", "caps", "Set NIS domain name",
             probe_setdomainname, CTX_NONE, CTX_USERNS);

    /*
     * SECTION 6: BPF/perf
     * Baseline: nobody, no userns
     * Userns: inside user namespace
     */
    printf("--- Probing BPF/perf operations ---\n");
    run_test("bpf(PROG_LOAD)", "bpf", "Load BPF socket filter program",
             probe_bpf_socket_filter, CTX_NONE, CTX_USERNS);
    run_test("bpf(MAP_CREATE)", "bpf", "Create BPF hash map",
             probe_bpf_map_create, CTX_NONE, CTX_USERNS);
    run_test("perf_event_open()", "perf", "Open perf event",
             probe_perf_event, CTX_NONE, CTX_USERNS);

    /*
     * SECTION 7: Keyrings
     */
    printf("--- Probing keyring operations ---\n");
    run_test("keyctl(SESSION)", "keyring", "Join session keyring",
             probe_keyctl_session, CTX_NONE, CTX_USERNS);
    run_test("add_key()", "keyring", "Add key to session keyring",
             probe_add_key, CTX_NONE, CTX_USERNS);

    /*
     * SECTION 8: Namespace nesting stress
     */
    printf("--- Probing namespace nesting ---\n");
    run_test("nested_userns(32)", "namespace", "Create deeply nested user namespaces",
             probe_nested_userns_depth, CTX_NONE, CTX_USERNS);

    /* ================================================================
     * Print results
     * ================================================================ */
    if (json_output) {
        fflush(stdout);
        if (saved_stdout >= 0) {
            dup2(saved_stdout, STDOUT_FILENO);
            close(saved_stdout);
        }
        print_json();
        return 0;
    }

    if (ambient_mode) {
        print_ambient_table();
        return 0;
    }

    printf("\n");
    printf("%-24s %-12s %-12s %-12s %s\n",
           "PROBE", "BASELINE", "USERNS", "DELTA", "SUBSYSTEM");
    printf("%-24s %-12s %-12s %-12s %s\n",
           "------------------------", "------------", "------------",
           "------------", "---------");

    int baseline_reached = 0, userns_reached = 0, newly_reachable = 0;

    for (int i = 0; i < result_count; i++) {
        probe_result_t *r = &results[i];
        int b = is_reached(r->baseline_errno);
        int u = is_reached(r->userns_errno);
        const char *delta;

        if (!b && u) {
            delta = "** NEW **";
            newly_reachable++;
        } else if (b && u) {
            delta = "both";
        } else if (!b && !u) {
            delta = "neither";
        } else {
            delta = "LOST";
        }

        if (b) baseline_reached++;
        if (u) userns_reached++;

        printf("%-24s %-12s %-12s %-12s %s\n",
               r->name,
               errno_name(r->baseline_errno),
               errno_name(r->userns_errno),
               delta,
               r->subsystem);
    }

    printf("\n=== SUMMARY ===\n");
    printf("Total probes:            %d\n", result_count);
    printf("Baseline reachable:      %d / %d\n", baseline_reached, result_count);
    printf("Userns reachable:        %d / %d\n", userns_reached, result_count);
    printf("Newly reachable (delta): %d\n", newly_reachable);
    if (baseline_reached > 0) {
        printf("Attack surface increase: %.0f%%\n",
               100.0 * newly_reachable / baseline_reached);
    } else {
        printf("Attack surface increase: inf%% (baseline had 0 reachable)\n");
    }

    printf("\n=== NEWLY REACHABLE KERNEL CODE PATHS ===\n");
    printf("These operations are BLOCKED for unprivileged users but ALLOWED\n");
    printf("when the same user creates a user namespace first:\n\n");

    const char *last_subsys = "";
    for (int i = 0; i < result_count; i++) {
        probe_result_t *r = &results[i];
        if (!is_reached(r->baseline_errno) && is_reached(r->userns_errno)) {
            if (strcmp(r->subsystem, last_subsys) != 0) {
                printf("\n  [%s]\n", r->subsystem);
                last_subsys = r->subsystem;
            }
            printf("    %-24s %s\n", r->name, r->description);
            printf("      baseline: %-8s -> userns: %s\n",
                   errno_name(r->baseline_errno),
                   errno_name(r->userns_errno));
        }
    }

    printf("\n=== OPERATIONS BLOCKED EVEN WITH USER NAMESPACES ===\n");
    for (int i = 0; i < result_count; i++) {
        probe_result_t *r = &results[i];
        if (is_blocked(r->baseline_errno) && is_blocked(r->userns_errno)) {
            printf("  %-24s %-8s -> %-8s  %s\n",
                   r->name,
                   errno_name(r->baseline_errno),
                   errno_name(r->userns_errno),
                   r->subsystem);
        }
    }

    return 0;
}
