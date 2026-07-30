# Kubernetes comparison manifests

Manifests for running `userns-probe` in ambient mode across container
runtimes, to compare how much kernel surface each one leaves reachable.

Every pod compiles the probe from a ConfigMap and runs it with `--json`, so
runs can be joined into a single table.

## Usage

Create the source ConfigMap from the repository root:

```bash
kubectl create configmap probe-src --from-file=userns-probe.c
```

Then apply whichever comparison you want and read the logs:

```bash
kubectl apply -f k8s/probe-runtimedefault.yaml
kubectl wait --for=jsonpath='{.status.phase}'=Succeeded pod/probe-runtimedefault
kubectl logs probe-runtimedefault
```

## Holding the comparison honest

Run every runtime you are comparing on the **same node**, so kernel version,
distribution, and LSM policy are held constant and only the runtime varies.
Pin them with a `nodeSelector`.

The probe records the AppArmor profile in effect for each run. Check it
before attributing a denial to the container runtime: Ubuntu 24.04 ships
`kernel.apparmor_restrict_unprivileged_userns=1`, and an LSM decision is not
a runtime decision.

Runtimes that boot a kernel per workload will report high reachability
against *that* kernel. Reachability is only comparable between runtimes that
share the same kernel.
