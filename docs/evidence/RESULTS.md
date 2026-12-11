# AutoGuard-Loop: Demo Evidence (run of 2026-12-08)

Environment: Minikube v1.38.1 (docker driver, 3 CPUs, 4096 MB) on WSL2 Ubuntu 24.04, Kubernetes v1.35.1.
Argo CD app `core-application-pipeline` (automated sync, prune: true, selfHeal: true, retry limit 5). Kyverno policy `disallow-root-user` (Enforce).
Starting state: repo at 0edd387, app Synced/Healthy.

## Scenario A: out-of-band drift (`kubectl set image pod/compliant-safe-pod safe-nginx=nginx:latest`)

No manual refresh was used; Argo detected and reverted the drift on its own.

| Run | MTTR (spec restored to Git image) | First OutOfSync / Degraded seen | First Healthy | Time to Healthy |
|---|---|---|---|---|
| 1 | 2.435 s | 15:28:03.186 | 15:28:17.383 | 14.2 s |
| 2 | 2.323 s | Degraded seen 15:32:22.542 (OutOfSync blip fell between polls) | 15:32:47.277 | 24.7 - 26.3 s |
| 3 | 2.384 s | 15:36:03.918 | 15:36:50.063 | 46.1 s |
| **Mean** | **2.381 s** (range 2.32 - 2.44) | | | |

How MTTR was measured: a timer started just before `kubectl set image` and stopped when `kubectl get pod` showed the Git-declared image again (polled every 0.5 s). The figure therefore includes `kubectl` call overhead.

Notes:
- MTTR is the time for the configuration to be restored. Time to fully Healthy is longer because the container restarts, and it grew across runs. `kubectl describe pod` shows kubelet `BackOff` warnings and 65 restarts, so repeated restarts of the same container are being slowed by Kubernetes' restart backoff. This is not caused by Argo CD.
- The drift log samples about every 2.5 s (each `kubectl` call takes about 2 s here), so times in the log are accurate to roughly +/- 2.5 s.

## Scenario B: malicious manifest pushed through Git

Commit 7a9d9da added `apps/root-pod.yaml` (privileged container, no `runAsNonRoot`).

| Item | Result |
|---|---|
| Admission result | Denied by Kyverno `disallow-root-user` (validating webhook `validate.kyverno.svc-fail`) |
| Sync operation | startedAt 15:42:19Z, finishedAt 15:47:30Z = **5m11s (311 s)**, retried 5 times |
| App state after retries | OutOfSync / Healthy (the cluster was never changed) |
| Cleanup | Malicious file removed from Git; Synced / Healthy at 15:51:06 |

## Co-tenant availability during Scenario B

`samples=240 ok=240 availability=100.00%` (HTTP probe to `compliant-safe-pod` every 0.5 s, 240 probes, during the retry window). See `availability-probe.txt`.

## Files in this folder

- `drift-log-full-session.txt`: full 0.5 s-interval status log of the whole session (15:27:38 onward)
- `scenario-a-log-excerpts.txt`: the three drift runs
- `scenario-b-log-timeline.txt`: Scenario B and the cleanup
- `scenario-b-operation-state.txt`: Argo operation state and Kyverno denial message
- `availability-probe.txt`: probe script and result

Copy these from WSL into this folder when available: `/tmp/b_start.txt`, `/tmp/b_t0.txt`, `/tmp/b_t5m12.txt` (full `describe` output at start and end of the window).

## Re-run 11 Dec 2026: availability across the full retry window
Probe (scripts/availability-probe.sh, 0.5 s interval) ran 16:36:04Z-16:44:04Z during Scenario B from the dashboard.
Argo retry window 16:37:05Z-16:42:18Z (5m13s). Probe covered the whole window: samples=862 ok=862 fail=0 availability=100.00%.
Details: availability-probe-full-*.txt
