#!/usr/bin/env python3
"""AutoGuard-Loop live demo dashboard server (Python 3 standard library only).

  python3 dashboard/server.py           # LIVE: drives your real Minikube cluster
  python3 dashboard/server.py --mock    # SIMULATED: no cluster needed (rehearsal only)

Left side  = existing practice (plain GitOps: Argo CD, self-heal off, no admission policy)
Right side = AutoGuard-Loop   (Argo CD self-heal + Kyverno admission webhook)

Binds to 127.0.0.1 only and requires the random token printed at start-up.
"""
import argparse
import copy
import datetime
import json
import os
import queue
import re
import secrets
import shutil
import signal
import subprocess
import stat
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SAFE_IMAGE = "nginxinc/nginx-unprivileged:stable-alpine"
SIDES = {
    "vanilla": {"app": "vanilla-pipeline", "ns": "vanilla", "cmd": "cmdL", "log": "logL"},
    "guard": {"app": "core-application-pipeline", "ns": "default", "cmd": "cmdR", "log": "logR"},
}
ENV = dict(os.environ, TERM="dumb", NO_COLOR="1", GIT_TERMINAL_PROMPT="0", GIT_PAGER="cat", PAGER="cat")
MOCK = False
NOISE = re.compile(r"E\d{4} [\d:.]+\s+\d+ logFile\.go:\d+\] failed to close the audit log: [^\n]*")

DENY_MSG = ('one or more objects failed to apply, reason: admission webhook "validate.kyverno.svc-fail" denied the '
            'request: resource Pod/default/non-compliant-root-pod was blocked due to the following policies '
            "disallow-root-user: check-run-as-non-root: 'validation error: Security Violation: Running containers "
            "as the root user is strictly prohibited in this cluster!. rule check-run-as-non-root failed at path "
            "/spec/containers/0/securityContext/runAsNonRoot/'")


# --------------------------------------------------------------------------- event bus
class Bus:
    def __init__(self):
        self.lock = threading.Lock()
        self.subs = []
        self.history = []
        self.seq = 0
        self.state = None
        self.busy = None

    def publish(self, ev):
        ev["ts"] = time.time()
        with self.lock:
            self.seq += 1
            ev["id"] = self.seq
            if ev["type"] == "state":
                self.state = ev
            elif ev["type"] == "busy":
                self.busy = ev
            else:
                self.history.append(ev)
                del self.history[:-700]
            for q in list(self.subs):
                q.put(ev)

    def subscribe(self):
        q = queue.Queue()
        with self.lock:
            snap = (list(self.history), self.state, self.busy)
            self.subs.append(q)
        return q, snap

    def unsubscribe(self, q):
        with self.lock:
            if q in self.subs:
                self.subs.remove(q)


bus = Bus()


def say(pane, text, kind="out"):
    bus.publish({"type": kind, "pane": pane, "text": text})


def log(side, text, level="info"):
    bus.publish({"type": "log", "pane": SIDES[side]["log"], "text": text, "level": level})


# --------------------------------------------------------------------------- state -> log lines
class Differ:
    def __init__(self):
        self.prev = {}

    def feed(self, state):
        for side, s in state.items():
            p = self.prev.get(side)
            self.prev[side] = copy.deepcopy(s)
            if p is None:
                log(side, "watching %s / namespace %s" % (SIDES[side]["app"], SIDES[side]["ns"]))
                continue
            if (s["sync"], s["health"]) != (p["sync"], p["health"]):
                lvl = "good" if (s["sync"], s["health"]) == ("Synced", "Healthy") else "warn"
                log(side, "Argo CD: %s / %s" % (s["sync"], s["health"]), lvl)
            old = {x["name"]: x for x in p["pods"]}
            new = {x["name"]: x for x in s["pods"]}
            for n, x in new.items():
                if n not in old:
                    if x["privileged"] or not x["nonroot"]:
                        log(side, "ROOT / PRIVILEGED pod created: %s (%s)" % (n, x["image"]), "bad")
                    else:
                        log(side, "pod created: %s (%s)" % (n, x["image"]))
                elif x["image"] != old[n]["image"]:
                    if x["image"] == SAFE_IMAGE:
                        log(side, "%s image restored to Git version" % n, "good")
                    else:
                        log(side, "%s image changed: %s" % (n, x["image"]), "warn")
                elif x["restarts"] > old[n]["restarts"]:
                    log(side, "%s container restarted (restarts=%d)" % (n, x["restarts"]))
            for n in old:
                if n not in new:
                    log(side, "pod removed: %s" % n)
            po, no = p.get("op") or {}, s.get("op") or {}
            if no and no != po:
                msg = no.get("message") or ""
                if "blocked due to" in msg and s["sync"] == "Synced":
                    if no.get("phase") in ("Failed", "Error") and po.get("phase") != no.get("phase"):
                        log(side, "earlier retry operation finished (Git was already fixed)", "info")
                    continue
                if "blocked due to" in msg:
                    if no.get("retry") != po.get("retry") and no.get("retry"):
                        log(side, "Argo CD retry %s: Kyverno denied again" % no["retry"], "warn")
                    if not po or "blocked due to" not in (po.get("message") or ""):
                        log(side, "KYVERNO DENIED root pod (disallow-root-user, runAsNonRoot missing)", "bad")
                    if no.get("phase") in ("Failed", "Error") and po.get("phase") != no.get("phase"):
                        log(side, "Argo CD gave up after %s retries; cluster unchanged" % no.get("retry", "?"), "warn")


differ = Differ()


# --------------------------------------------------------------------------- real cluster polling
def summarize_pod(p):
    spec, st = p.get("spec", {}), p.get("status", {})
    c = (spec.get("containers") or [{}])[0]
    sc = c.get("securityContext") or {}
    cs = st.get("containerStatuses") or []
    return {
        "name": p["metadata"]["name"],
        "image": c.get("image", ""),
        "phase": "Terminating" if p["metadata"].get("deletionTimestamp") else st.get("phase", ""),
        "ready": bool(cs) and all(x.get("ready") for x in cs),
        "restarts": sum(x.get("restartCount", 0) for x in cs),
        "privileged": bool(sc.get("privileged")),
        "nonroot": bool(sc.get("runAsNonRoot")),
    }


MARK = {"ts": None}  # when the last attack was launched from this dashboard


def parse_iso(t):
    try:
        return datetime.datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
    except Exception:  # noqa: BLE001
        return None


def op_is_current(sync, op):
    """Argo keeps the last operation forever, so a failed sync from an old run would look like a fresh block.
    Only trust the operation if it started after an attack launched here, or (for attacks made by hand in
    the free terminal) while the app is OutOfSync and the operation is recent."""
    started = parse_iso(op.get("startedAt", ""))
    if started is None:
        return False
    if MARK["ts"] is not None and started >= MARK["ts"] - 5:
        return True
    return sync == "OutOfSync" and time.time() - started < 900


def kubectl_json(args):
    r = subprocess.run(["kubectl"] + args + ["-o", "json"], capture_output=True, text=True, timeout=25, env=ENV)
    if r.returncode != 0:
        lines = (r.stderr or "kubectl failed").strip().splitlines()
        raise RuntimeError(lines[-1] if lines else "kubectl failed")
    return json.loads(r.stdout)


def poll_real():
    res = {}

    def job(key, args):
        try:
            res[key] = kubectl_json(args)
        except Exception as e:  # noqa: BLE001
            res[key] = e

    jobs = [("apps", ["get", "applications.argoproj.io", "-n", "argocd"])]
    for side, c in SIDES.items():
        jobs.append((side, ["get", "pods", "-n", c["ns"]]))
    ts = [threading.Thread(target=job, args=j) for j in jobs]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    if isinstance(res["apps"], Exception):
        return None, str(res["apps"])
    apps = {a["metadata"]["name"]: a for a in res["apps"].get("items", [])}
    out = {}
    for side, c in SIDES.items():
        a = apps.get(c["app"])
        pods = res[side]
        pods = [] if isinstance(pods, Exception) else [summarize_pod(p) for p in pods.get("items", [])]
        if a is None:
            out[side] = {"sync": "n/a", "health": "n/a", "pods": pods, "op": None, "missing": True}
            continue
        st = a.get("status", {})
        op = st.get("operationState") or {}
        sync = st.get("sync", {}).get("status", "Unknown")
        out[side] = {
            "sync": sync,
            "health": st.get("health", {}).get("status", "Unknown"),
            "pods": pods,
            "op": {"phase": op.get("phase"), "message": op.get("message", ""), "retry": op.get("retryCount", 0)}
            if op and op_is_current(sync, op) else None,
        }
    return out, None


def poller():
    while True:
        try:
            if MOCK:
                state, err = sim.snapshot(), None
            else:
                state, err = poll_real()
        except Exception as e:  # noqa: BLE001
            state, err = None, str(e)
        if state:
            differ.feed(state)
        bus.publish({"type": "state", "state": state, "error": err})
        time.sleep(0.4 if MOCK else 0.3)


# --------------------------------------------------------------------------- scenarios
# @NS@ / @APP@ are replaced per side. "who": each | shared | vanilla | guard
SCENARIOS = {
    "tamper": {
        "title": "Hand-tamper a live pod",
        "steps": [
            {"who": "each", "mock": "get_image", "say": "Baseline. Both systems run the same safe pod, exactly as Git declares it. First we read the image the live pod is using.",
             "cmd": "kubectl get pod compliant-safe-pod -n @NS@ -o jsonpath='{.spec.containers[0].image}'; echo"},
            {"who": "each", "mock": "tamper", "mark": "tamper", "say": "The attacker (or a careless admin) edits the LIVE pod directly with kubectl and skips Git entirely. The same command runs on both sides.",
             "cmd": "kubectl set image pod/compliant-safe-pod safe-nginx=nginx:latest -n @NS@"},
            {"who": "each", "mock": "poll_image", "show": "watch the pod image (8 checks)", "say": "Now we watch the image. On the left nothing is watching the live cluster, so the tampered image stays. On the right Argo CD notices the drift and re-applies the version from Git.",
             "cmd": "for i in 1 2 3 4 5 6 7 8; do printf '%s  ' \"$(date +%T)\"; "
                    "kubectl get pod compliant-safe-pod -n @NS@ -o jsonpath='{.spec.containers[0].image}'; echo; sleep 1; done"},
        ],
    },
    "push": {
        "title": "Push a root pod through Git",
        "steps": [
            {"who": "shared", "mock": "noop", "show": "cp malicious-exploit.yaml apps/root-pod.yaml   # and apps-vanilla/", "say": "The attacker prepares a root pod manifest: privileged, and no runAsNonRoot setting. It is copied into the folder each side watches.",
             "cmd": "cp malicious-exploit.yaml apps/root-pod.yaml && cp malicious-exploit.yaml apps-vanilla/root-pod.yaml"},
            {"who": "shared", "mock": "push", "mark": "push", "say": "The attacker pushes to GitHub. Git is the source of truth for both systems, and it now holds a malicious commit.",
             "cmd": "git add apps apps-vanilla && git commit -q -m 'feat: attempt automated deployment' && git push origin main"},
            {"who": "each", "mock": "refresh", "say": "We ask Argo CD to check Git right now instead of waiting for its normal poll. This only saves demo time.",
             "cmd": "kubectl annotate application @APP@ -n argocd argocd.argoproj.io/refresh=hard --overwrite"},
            {"who": "each", "mock": "poll_pods", "show": "watch pods in @NS@ (6 checks)", "say": "Watch the pods. On the left, Argo CD deploys whatever Git says and the root pod starts. On the right, the API server first asks Kyverno, which denies it, so the pod never exists.",
             "cmd": "for i in 1 2 3 4 5 6; do date +%T; kubectl get pods -n @NS@ --no-headers "
                    "-o custom-columns=NAME:.metadata.name,IMAGE:.spec.containers[0].image,PHASE:.status.phase; echo; sleep 1; done"},
        ],
    },
    "reset": {
        "title": "Reset both sides",
        "steps": [
            {"who": "shared", "mock": "reset_git", "say": "Reset: remove the malicious file from Git so both sides can return to normal.",
             "cmd": "git rm -q -f --ignore-unmatch apps/root-pod.yaml apps-vanilla/root-pod.yaml; "
                    "git commit -q -m 'chore: flush demo artifacts' || true; git push origin main"},
            {"who": "each", "mock": "reset_pod", "say": "Delete the leftover root pod if there is one.",
             "cmd": "kubectl delete pod non-compliant-root-pod -n @NS@ --ignore-not-found"},
            {"who": "vanilla", "mock": "reset_vanilla", "say": "The left side never repairs itself, so we recreate its pod and sync it by hand.",
             "cmd": "kubectl delete pod compliant-safe-pod -n vanilla --ignore-not-found; "
                    "kubectl patch application vanilla-pipeline -n argocd --type merge "
                    "-p '{\"operation\":{\"sync\":{\"revision\":\"HEAD\"}}}'"},
            {"who": "guard", "mock": "reset_guard", "say": "The right side only needs a refresh to settle back to Synced and Healthy.",
             "cmd": "kubectl annotate application core-application-pipeline -n argocd argocd.argoproj.io/refresh=hard --overwrite"},
        ],
    },
}


PACE_SECS = {"slow": 9, "manual": None, "fast": 0}


class Runner:
    def __init__(self):
        self.procs = {}
        self.cancel = threading.Event()
        self.scn_lock = threading.Lock()
        self.running = None
        self.next_evt = threading.Event()
        self.pace = "slow"
        self.line_delay = 0.0

    # ---- one command in one or more panes
    def exec_real(self, panes, cmd, tag):
        try:
            proc = subprocess.Popen(["bash", "-c", cmd], cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, bufsize=1, env=ENV, start_new_session=True)
        except Exception as e:  # noqa: BLE001
            for p in panes:
                say(p, "could not start: %s" % e, "err")
            return
        self.procs[tag] = proc
        killer = threading.Timer(150, lambda: self._kill(proc))
        killer.daemon = True
        killer.start()
        for line in proc.stdout:
            clean = NOISE.sub("", line)
            if not clean.strip() and clean != line:
                continue
            for p in panes:
                say(p, clean.rstrip("\n"))
            if self.line_delay:
                time.sleep(self.line_delay)
        rc = proc.wait()
        killer.cancel()
        self.procs.pop(tag, None)
        for p in panes:
            bus.publish({"type": "end", "pane": p, "code": rc})

    @staticmethod
    def _kill(proc):
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except Exception:  # noqa: BLE001
            pass

    def stop(self):
        self.cancel.set()
        for proc in list(self.procs.values()):
            self._kill(proc)

    # ---- scenarios
    def start(self, name, pace="slow"):
        if name not in SCENARIOS:
            return "unknown scenario"
        if not self.scn_lock.acquire(blocking=False):
            return "busy: %s" % self.running
        self.cancel.clear()
        self.next_evt.clear()
        self.pace = "fast" if name == "reset" else (pace if pace in PACE_SECS else "slow")
        self.line_delay = {"slow": 0.35, "manual": 0.35, "fast": 0.0}[self.pace]
        self.running = name
        bus.publish({"type": "busy", "value": True, "name": name})
        threading.Thread(target=self._run_scn, args=(name,), daemon=True).start()
        return None

    def _run_scn(self, name):
        try:
            log("vanilla", "scenario: %s" % SCENARIOS[name]["title"], "info")
            log("guard", "scenario: %s" % SCENARIOS[name]["title"], "info")
            steps = SCENARIOS[name]["steps"]
            for i, step in enumerate(steps):
                if self.cancel.is_set():
                    break
                self._narrate(step.get("say"), i + 1, len(steps), name)
                self._run_step(step, "%s-%d" % (name, i))
            if not self.cancel.is_set():
                bus.publish({"type": "narrate", "text": "Done. Compare the two sides above.", "i": len(steps), "n": len(steps), "done": True})
            if self.cancel.is_set():
                for s in SIDES.values():
                    say(s["cmd"], "-- stopped --", "err")
        finally:
            self.running = None
            bus.publish({"type": "busy", "value": False, "name": name})
            self.scn_lock.release()

    def _narrate(self, text, i, n, name):
        if not text:
            return
        bus.publish({"type": "narrate", "text": text, "i": i, "n": n})
        for side in SIDES:
            log(side, "> " + text, "info")
        secs = PACE_SECS[self.pace]
        if secs == 0:
            return
        self.next_evt.clear()
        bus.publish({"type": "wait", "value": True, "manual": secs is None})
        t0 = time.time()
        while not self.cancel.is_set() and not self.next_evt.is_set():
            if secs is not None and time.time() - t0 >= secs:
                break
            time.sleep(0.15)
        bus.publish({"type": "wait", "value": False, "manual": secs is None})

    def _run_step(self, step, tag):
        who = step["who"]
        if step.get("mark"):
            MARK["ts"] = time.time()
            bus.publish({"type": "mark", "kind": step["mark"]})
        if who == "shared":
            panes = [c["cmd"] for c in SIDES.values()]
            shown = step.get("show") or step["cmd"]
            for p in panes:
                say(p, shown, "cmd")
            if MOCK:
                sim.exec(None, step, panes, self)
            else:
                self.exec_real(panes, step["cmd"], tag)
            return
        sides = list(SIDES) if who == "each" else [who]
        threads = []
        for side in sides:
            c = SIDES[side]
            cmd = step["cmd"].replace("@NS@", c["ns"]).replace("@APP@", c["app"])
            shown = (step.get("show") or step["cmd"]).replace("@NS@", c["ns"]).replace("@APP@", c["app"])
            say(c["cmd"], shown, "cmd")
            if MOCK:
                t = threading.Thread(target=sim.exec, args=(side, step, [c["cmd"]], self))
            else:
                t = threading.Thread(target=self.exec_real, args=([c["cmd"]], cmd, "%s-%s" % (tag, side)))
            t.start()
            threads.append(t)
        for t in threads:
            t.join()

    # ---- free terminal (live mode only)
    def free(self, pane, cmd):
        if MOCK:
            say(pane, cmd, "cmd")
            say(pane, "mock mode: the free terminal is disabled (start without --mock to run real commands)", "err")
            bus.publish({"type": "end", "pane": pane, "code": 0})
            return
        say(pane, cmd, "cmd")
        threading.Thread(target=self.exec_real, args=([pane], cmd, "free-" + pane), daemon=True).start()


runner = Runner()


# --------------------------------------------------------------------------- mock simulator
class Sim:
    """Simulated cluster for rehearsing the screen. Timings are compressed. NOT real measurements."""

    def __init__(self):
        self.lock = threading.RLock()
        self.s = {}
        self.reset_state()

    @staticmethod
    def safe(image=SAFE_IMAGE):
        return {"name": "compliant-safe-pod", "image": image, "phase": "Running", "ready": True, "restarts": 0,
                "privileged": False, "nonroot": True}

    def reset_state(self):
        with self.lock:
            self.s = {k: {"sync": "Synced", "health": "Healthy", "pods": [self.safe()], "op": None} for k in SIDES}

    def snapshot(self):
        with self.lock:
            return copy.deepcopy(self.s)

    def after(self, sec, fn):
        def go():
            with self.lock:
                fn()
        t = threading.Timer(sec, go)
        t.daemon = True
        t.start()

    def exec(self, side, step, panes, r):
        k = step["mock"]
        def out(text):
            for p in panes:
                say(p, text)
            if r.line_delay:
                time.sleep(r.line_delay)
        pause = lambda sec: r.cancel.wait(sec)  # noqa: E731
        pause(0.4)
        if k == "noop":
            pass
        elif k == "get_image":
            with self.lock:
                out(self.s[side]["pods"][0]["image"])
        elif k == "tamper":
            with self.lock:
                self.s[side]["pods"][0]["image"] = "nginx:latest"
                self.s[side]["sync"] = "OutOfSync"
            out("pod/compliant-safe-pod image updated")
            if side == "guard":
                def restore():
                    g = self.s["guard"]
                    g["pods"][0]["image"] = SAFE_IMAGE
                    g["pods"][0]["ready"] = False
                    g["sync"], g["health"] = "Synced", "Degraded"
                self.after(2.4, restore)

                def healthy():
                    g = self.s["guard"]
                    g["pods"][0]["ready"] = True
                    g["pods"][0]["restarts"] += 1
                    g["health"] = "Healthy"
                self.after(9.0, healthy)
        elif k == "poll_image":
            for _ in range(8):
                if r.cancel.is_set():
                    break
                with self.lock:
                    img = self.s[side]["pods"][0]["image"]
                out("%s  %s" % (time.strftime("%H:%M:%S"), img))
                pause(1.5)
        elif k == "push":
            for line in ["[main 0000000] feat: attempt automated deployment (MOCK)",
                         " 2 files changed, 20 insertions(+)",
                         "To github.com:Don-Cornelius-B/devops-core-infrastructure-fyp.git",
                         "   mock..mock  main -> main"]:
                out(line)
                pause(0.3)
            self._push_effects()
        elif k == "refresh":
            out("application.argoproj.io/%s annotated" % SIDES[side]["app"])
        elif k == "poll_pods":
            for _ in range(6):
                if r.cancel.is_set():
                    break
                out(time.strftime("%H:%M:%S"))
                with self.lock:
                    for p in self.s[side]["pods"]:
                        out("%-24s %-44s %s" % (p["name"], p["image"], p["phase"]))
                out("")
                pause(1.8)
        elif k == "reset_git":
            for line in ["[main 0000000] chore: flush demo artifacts (MOCK)", " 2 files changed, 20 deletions(-)",
                         "   mock..mock  main -> main"]:
                out(line)
                pause(0.2)
        elif k == "reset_pod":
            with self.lock:
                had = any(p["name"] == "non-compliant-root-pod" for p in self.s[side]["pods"])
                self.s[side]["pods"] = [p for p in self.s[side]["pods"] if p["name"] != "non-compliant-root-pod"]
            out('pod "non-compliant-root-pod" deleted' if had else "(no root pod to delete)")
        elif k in ("reset_vanilla", "reset_guard"):
            with self.lock:
                self.s[side] = {"sync": "Synced", "health": "Healthy", "pods": [self.safe()], "op": None}
            out("application.argoproj.io/%s synced" % SIDES[side]["app"])
        for p in panes:
            bus.publish({"type": "end", "pane": p, "code": 0})

    def _push_effects(self):
        def vanilla_deploys():
            v = self.s["vanilla"]
            v["pods"].append({"name": "non-compliant-root-pod", "image": "nginx:latest", "phase": "Running", "ready": True,
                              "restarts": 0, "privileged": True, "nonroot": False})
            v["sync"], v["health"] = "Synced", "Healthy"
        self.after(3.5, vanilla_deploys)

        def guard_blocked():
            g = self.s["guard"]
            g["sync"] = "OutOfSync"
            g["op"] = {"phase": "Running", "message": DENY_MSG, "retry": 0}
        self.after(2.0, guard_blocked)
        for n in range(1, 6):
            def bump(n=n):
                g = self.s["guard"]
                g["op"] = {"phase": "Failed" if n == 5 else "Running", "message": DENY_MSG + (" (retried 5 times)" if n == 5 else ""),
                           "retry": n}
            self.after(2.0 + 4.0 * n, bump)


sim = Sim()


# --------------------------------------------------------------------------- HTTP
TOKEN = secrets.token_urlsafe(9)


class H(BaseHTTPRequestHandler):
    server_version = "AutoGuardDash/1"

    def log_message(self, *a):  # quiet
        pass

    def _host_ok(self):
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return host in ("localhost", "127.0.0.1", "::1")

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _token_ok(self, qs=None):
        t = self.headers.get("X-Token") or ((qs or {}).get("t") or [""])[0]
        return secrets.compare_digest(t, TOKEN)

    def do_GET(self):  # noqa: N802
        if not self._host_ok():
            return self._json(403, {"error": "bad host"})
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if u.path == "/events":
            qs = parse_qs(u.query)
            if not self._token_ok(qs):
                return self._json(403, {"error": "bad token"})
            return self._sse()
        self._json(404, {"error": "not found"})

    def _sse(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        q, (hist, state, busy) = bus.subscribe()

        def send(ev):
            self.wfile.write(b"data: " + json.dumps(ev).encode() + b"\n\n")
            self.wfile.flush()
        try:
            send({"type": "hello", "mock": MOCK, "safe_image": SAFE_IMAGE,
                  "scenarios": {k: v["title"] for k, v in SCENARIOS.items()}})
            for ev in hist:
                send(ev)
            if busy:
                send(busy)
            if state:
                send(state)
            while True:
                try:
                    send(q.get(timeout=15))
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            bus.unsubscribe(q)

    def do_POST(self):  # noqa: N802
        if not self._host_ok() or not self._token_ok():
            return self._json(403, {"error": "forbidden"})
        n = int(self.headers.get("Content-Length") or 0)
        try:
            data = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._json(400, {"error": "bad json"})
        path = urlparse(self.path).path
        if path == "/api/scenario":
            err = runner.start(str(data.get("name", "")), str(data.get("pace", "slow")))
            return self._json(409 if err else 200, {"error": err} if err else {"ok": True})
        if path == "/api/next":
            runner.next_evt.set()
            return self._json(200, {"ok": True})
        if path == "/api/stop":
            runner.stop()
            return self._json(200, {"ok": True})
        if path == "/api/run":
            pane, cmd = data.get("pane"), str(data.get("cmd", "")).strip()
            if pane not in ("cmdL", "cmdR") or not cmd:
                return self._json(400, {"error": "bad request"})
            runner.free(pane, cmd)
            return self._json(200, {"ok": True})
        self._json(404, {"error": "not found"})


def ensure_kubectl():
    """Shell aliases are invisible to scripts. If there is no real kubectl but minikube exists
    (alias kubectl='minikube kubectl --'), put a tiny wrapper first on PATH."""
    if shutil.which("kubectl", path=ENV.get("PATH")):
        return "kubectl found on PATH"
    mk = shutil.which("minikube", path=ENV.get("PATH"))
    if not mk:
        return "WARNING: neither kubectl nor minikube found on PATH"
    d = tempfile.mkdtemp(prefix="autoguard-bin-")
    p = os.path.join(d, "kubectl")
    with open(p, "w") as f:
        f.write('#!/bin/sh\nexec "%s" kubectl -- "$@"\n' % mk)
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    ENV["PATH"] = d + os.pathsep + ENV.get("PATH", "")
    return "kubectl is an alias here: using wrapper for 'minikube kubectl --'"


def main():
    global MOCK
    ap = argparse.ArgumentParser()
    ap.add_argument("--mock", action="store_true", help="simulated cluster (rehearsal only)")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    MOCK = a.mock
    if not MOCK:
        print(ensure_kubectl())
    threading.Thread(target=poller, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), H)
    srv.daemon_threads = True
    print("AutoGuard-Loop dashboard (%s mode)" % ("MOCK" if MOCK else "LIVE"))
    print("Open this in your browser:  http://localhost:%d/?t=%s" % (a.port, TOKEN))
    print("Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        runner.stop()
        print("\nstopped")


if __name__ == "__main__":
    main()
