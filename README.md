# AutoGuard-Loop

**An Autonomous Zero-Trust GitOps Framework for Kubernetes Security and Infrastructure Self-Healing**

Final year project, Sathyabama Institute of Science and Technology.
Authors: Don Cornelius B (43110222) and Sushma Sharona J (43110900). Guide: Dr. V. Saranya.

## What it does

Git is the single source of truth for the cluster, and two controls protect it:

- **Argo CD (self-heal + prune)** reverts any out-of-band change to a managed resource, so hand-edited pods go back to the version in Git.
- **Kyverno (admission webhook, Enforce)** rejects non-compliant pods at the API server before they are stored, so a bad commit pushed to Git cannot reach the cluster. The `disallow-root-user` policy requires `runAsNonRoot: true` on every container.

## Repository layout

| Path | Purpose |
|---|---|
| `apps/` | Manifests Argo CD syncs to the cluster (`safe-pod.yaml`) |
| `argocd-apps/` | The Argo CD Application (`root-application.yaml`) |
| `policies/` | Kyverno ClusterPolicy (`disallow-root-user.yaml`) |
| `malicious-exploit.yaml` | Non-compliant root pod used for the attack demo |
| `docs/attack-replay.html` | Interactive replay of the recorded demo (open in a browser) |
| `docs/evidence/` | Logs and results from the recorded run (see `RESULTS.md`) |

## Run the demo

Environment: Minikube (docker driver) on WSL2, with Argo CD and Kyverno installed.

```bash
minikube start --cpus=3 --memory=4096 --driver=docker
```

**Scenario A: hand-tampering (drift).** Change the live pod, then watch Argo CD restore the Git image:

```bash
kubectl set image pod/compliant-safe-pod safe-nginx=nginx:latest
```

**Scenario B: root pod pushed through Git.** Copy `malicious-exploit.yaml` to `apps/root-pod.yaml`, commit and push. Kyverno denies it at admission and the cluster is unchanged. Remove the file and push again to restore Synced/Healthy.

## Recorded results (8 Dec 2026)

- Self-heal after hand-tampering: mean 2.38 s over 3 runs (2.435, 2.323, 2.384 s).
- Root pod pushed via Git: denied by Kyverno; Argo CD retried 5 times over 5 m 11 s and stopped; the cluster was never changed.
- Availability of the running pod during the block: 240 of 240 probes answered.

Details and raw logs: `docs/evidence/`.
