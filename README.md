# namespace-research

Tools for measuring Linux user namespace kernel attack surface.

These tools were used to produce the findings in [User Namespaces Trade UID
Isolation for Kernel Attack Surface](https://edera.dev/stories/user-namespaces).

## Warning

These tools deliberately exercise bug-prone kernel code paths, including
nftables subsystems responsible for dozens of CVEs since 2020. **They can
crash, hang, or destabilize unpatched kernels.** `nft-stress` in particular
targets historical vulnerability patterns (GC races, batch transaction
commit/abort, verdict map double-free classes) with concurrent threads.

**Always run in a disposable VM or container.** Never run against a
production kernel or a system you cannot afford to lose.

## Disclaimer

These tools are provided strictly for **defensive security research,
authorized testing, and academic purposes**. They measure kernel attack
surface — they are not exploits, and they are not intended to be used to
attack, disrupt, or gain unauthorized access to any system.

By using these tools you accept full responsibility for how and where you
run them. The authors and Edera, Inc. disclaim all liability for any damage,
data loss, service disruption, or other consequences arising from use or
misuse of this software. See [LICENSE](LICENSE) for the full terms, which
include a "no warranty" provision.

## Tools

### userns-probe

Measures the kernel attack surface delta between a regular unprivileged
process and the same process inside a user namespace. Runs 40+ probes
across namespace creation, mount operations, network device creation,
netfilter/nftables, raw sockets, and filesystem operations.

```bash
gcc -static -o userns-probe userns-probe.c -lpthread
./userns-probe  # must start as root (drops to nobody for baseline)
```

#### Ambient mode

The default mode constructs both sides of the comparison itself: it drops to
`nobody` for the baseline, then calls `unshare(CLONE_NEWUSER)` for the second
column. That answers "what does creating a user namespace buy an attacker on
this host."

Ambient mode answers a different question: what can this container reach *as
the runtime handed it to me*. It runs each probe once, in whatever context it
was given, with no uid change and no self-created namespaces.

Use it to compare container runtimes against each other. A Sysbox container
is already uid 0 inside a user namespace; a stock container is uid 0 in the
init user namespace behind a seccomp filter that denies creating one. The
runtime sets the context, so the probe must not.

```bash
./userns-probe --ambient --label docker-runc          # human-readable table
./userns-probe --json --label docker-sysbox-runc      # machine-readable
```

`--json` implies `--ambient` and emits one document per run, keyed by probe
name so multiple runs can be joined into a comparison table. `--label` tags
the run. The output also records the kernel release and the AppArmor profile
in effect, so an LSM denial is not mistaken for a runtime decision.

A probe counts as reachable if it returns anything other than `EPERM` or
`EACCES`. `EINVAL` counts as reachable by design: it means the syscall
entered the subsystem, parsed its arguments, and rejected them on the merits.
The code path was reached.

### deep-probe

Goes beyond reachability testing and exercises the kernel code paths that
user namespaces unlock. Creates real network devices, mounts real
filesystems, opens real sockets, and interacts with real netfilter
subsystems — all from an unprivileged user namespace.

```bash
gcc -static -o deep-probe deep-probe.c
./deep-probe  # as root in a container
```

### nft-stress

Stress tests the nftables subsystem from a user+net namespace. Targets
the code paths that have historically produced the most CVEs: table/chain
lifecycle, anonymous set handling, set element GC races, batch transaction
commit/abort, and verdict map operations.

**Not an exploit.** This is an attack surface exerciser. If the kernel has
a bug in these paths, this tool may trigger it.

```bash
gcc -static -o nft-stress nft-stress.c -lpthread
./nft-stress  # as root in a container
```

### nft-stress.sh

Shell-based nftables stress test using the `nft` CLI. Requires `nft` to
be installed. Runs inside a user+net namespace via `unshare`.

```bash
unshare -Urn bash nft-stress.sh
```

## Building

Requires a Linux system with kernel headers (glibc or musl).

```bash
make        # builds all tools as static binaries
make clean  # removes binaries
```

These are Linux-only tools. They will not build on macOS.

## Running

All tools require Linux with user namespaces enabled
(`/proc/sys/user/max_user_namespaces` > 0). Run in a container or VM for
safety — the nft-stress tools deliberately exercise bug-prone kernel code
paths.

```bash
# Quick test in a container
docker run --rm -v $(pwd):/tools -w /tools gcc:latest make
docker run --rm -v $(pwd):/tools -w /tools ubuntu:22.04 ./userns-probe
```

## Key Findings

From an unprivileged container on EKS (kernel 6.18):

- **262% increase** in reachable kernel operations with user namespaces
- **21 newly reachable** kernel code paths (namespace creation, mounts,
  network devices, nftables, raw sockets)
- **20 network device types** reachable from user+net namespace
- **40+ CVEs** from 2020-2025 required user namespaces for exploitation
- **18 of 40 CVEs** (43%) were in nftables alone

### Container runtime comparison

Measured with ambient mode on one EKS node, Ubuntu 24.04, kernel
`6.17.0-1019-aws`. Same image, same kernel, only the runtime varies. Raw
output in [`results/`](results/), manifests in [`k8s/`](k8s/).

| Runtime | Reachable |
| --- | --- |
| Docker, default seccomp + AppArmor | 9 / 40 |
| Kubernetes, `seccompProfile: RuntimeDefault` | 9 / 40 |
| Kubernetes, no `securityContext` | 13 / 40 |
| Sysbox (`sysbox-runc` 0.7.0) | 33 / 40 |
| Privileged | 40 / 40 |

Stock Docker to Sysbox is **24 newly reachable operations, a 267% increase**,
on an identical kernel. The user namespace primitive alone measured 262%.
Sysbox gives every container a user namespace by construction, so it inherits
that surface almost exactly.

Sysbox blocks 7 operations that a privileged container reaches:
`bpf(PROG_LOAD)`, `bpf(MAP_CREATE)`, `perf_event_open()`, `mknod(char)`,
`mknod(block)`, `setdomainname()`, and `mount(hugetlbfs)`.

Note that reachability is counted against whichever kernel the workload is
running on. For runtimes that share the host kernel, that is the host's
kernel and every other tenant's. For runtimes that boot a kernel per
workload, it is not.

## License

Apache-2.0
