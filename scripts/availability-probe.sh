#!/usr/bin/env bash
# Co-tenant availability probe for Scenario B (Test 3).
# Probes pod/compliant-safe-pod every 0.5 s for DURATION seconds and logs
# exact start/end times so the window can be compared with Argo CD's
# operation startedAt / finishedAt.
# Usage: bash scripts/availability-probe.sh [DURATION_SECONDS]   (default 360)
DUR=${1:-360}
OUT=docs/evidence/availability-probe-full-$(date -u +%Y%m%dT%H%M%SZ).txt
if command -v kubectl >/dev/null 2>&1; then K="kubectl"; else K="minikube kubectl --"; fi
$K port-forward pod/compliant-safe-pod 8080:8080 >/dev/null 2>&1 &
PF=$!
trap 'kill $PF 2>/dev/null' EXIT
sleep 3
ok=0; total=0; fail=0
T0=$(date +%s.%N); START=$(date -u +%H:%M:%S)
{
echo "Co-tenant availability probe (full retry window)"
echo "Target: pod/compliant-safe-pod via port-forward, GET localhost:8080, 0.5 s sleep, curl --max-time 0.4"
echo "Planned duration: ${DUR}s"
echo "START (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} | tee "$OUT"
echo "Probing... leave this running. Prints a line every 30 s."
while :; do
  now=$(date +%s.%N)
  el=$(echo "$now - $T0" | bc)
  [ "$(echo "$el >= $DUR" | bc)" = 1 ] && break
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 0.4 localhost:8080)
  total=$((total+1))
  if [ "$code" = "200" ]; then ok=$((ok+1)); else fail=$((fail+1)); echo "FAIL code=$code at $(date -u +%H:%M:%S.%3N) (probe $total)" | tee -a "$OUT"; fi
  [ $((total % 60)) -eq 0 ] && echo "$(date -u +%H:%M:%S) probes=$total ok=$ok fail=$fail"
  sleep 0.5
done
{
echo "END (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "elapsed=$(echo "$(date +%s.%N) - $T0" | bc | cut -c1-6)s"
echo "samples=$total ok=$ok fail=$fail availability=$(echo "scale=2; 100*$ok/$total" | bc)%"
} | tee -a "$OUT"
echo "Saved: $OUT"
