#!/usr/bin/env python3
"""The NAT tests: which path a session lands on behind each kind of NAT, and how fast it
gets back to a direct path after the direct way is cut and comes back.

Ported from youros's e2e/nat (the matrix) and spikes/mesh-transport (the cut), onto
hp2p's own bench network (bench/net.sh): two clients, each behind a Linux NAT router in a
network namespace, on a fake internet with the Worker and a STUN/TURN server. Nothing
reaches the real internet.

    sudo python3 test/nat/nat.py                 # every test
    sudo python3 test/nat/nat.py cut binary      # the ones whose names contain every word given

Needs root, iproute2, iptables, conntrack, coturn, Node with worker/ installed, and
`cargo build --release --bin hp2p-node`. Browser tests also need `scripts/build-web.sh
--node` and node-datachannel installed in $NDC_ROOT; they're skipped without them.
Logs go to test/nat/out/.
"""
import json, os, shutil, signal, subprocess, sys, threading, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NET = ["bash", str(ROOT / "bench/net.sh")]
BIN = os.environ.get("BIN", str(ROOT / "target/release/hp2p-node"))
PKG = os.environ.get("PKG", str(ROOT / "target/pkg-node"))
NDC = os.environ.get("NDC_ROOT", "")
OUT = Path(os.environ.get("OUT", ROOT / "test/nat/out"))
W = "http://203.0.113.1:8787"
ICE = [{"urls": ["stun:203.0.113.1:3478"]},
       {"urls": ["turn:203.0.113.1:3478?transport=udp", "turn:203.0.113.1:3478?transport=tcp"],
        "username": "hp2p", "credential": "hp2p-bench"}]
# A closed network: the clients mustn't use this machine's proxy.
CLEAN = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
CLEAN.update(HP2P_NO_ERROR_REPORTS="1", RUST_LOG=os.environ.get("RUST_LOG", "warn"))

# How long each kind of test may take, and the bars the cut tests must clear. youros's
# own pipe got back to direct in 1.7 s (open) and 0.02 s (blocked from the start), and
# failed over in 3 s; iroh as shipped took 38 to 51 s and 15 s.
DIRECT_WITHIN = 30   # s from connecting to a direct path, where the NATs allow one
SETTLED = 40         # s a session runs in a matrix test
FAILOVER_WITHIN = 8  # s from the cut until pings flow again on another path
BACK_WITHIN = 15     # s from the way coming back until the session is direct again


def sh(*cmd, check=True):
    return subprocess.run(cmd, check=check, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout


def profile(side, p):
    sh(*NET, "profile", side, p)


def cut(on):
    sh(*NET, "cut", "on" if on else "off")


class Client:
    """One side, run in its client namespace; every stdout line kept with the time it came."""

    def __init__(self, name, side, argv):
        self.name, self.lines, self.t0 = name, [], time.monotonic()
        self.log = open(OUT / f"{name}.log", "w")
        self.p = subprocess.Popen(["ip", "netns", "exec", f"hp2p-cli-{side}", *argv], env=CLEAN, cwd=ROOT,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=self.log, text=True,
                                  start_new_session=True)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            self.lines.append((time.monotonic(), line.rstrip("\n")))
            self.log.write(line)
            self.log.flush()

    def wait_for(self, prefix, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for _, l in list(self.lines):
                if l.startswith(prefix):
                    return l
            if self.p.poll() is not None and not any(l.startswith(prefix) for _, l in self.lines):
                time.sleep(0.2)
                break
            time.sleep(0.1)
        for _, l in self.lines:
            if l.startswith(prefix):
                return l
        raise AssertionError(f"{self.name}: no {prefix!r} within {timeout} s (see {OUT}/{self.name}.log)")

    def trace(self):
        """(when, rtt ms, route, state) for every ping answered so far."""
        out = []
        for t, l in list(self.lines):
            if l.startswith("TRACE "):
                _, _, rtt, route, state = l.split(" ", 4)
                out.append((t, float(rtt), route, state))
        return out

    def stop(self):
        if self.p.poll() is None:
            os.killpg(self.p.pid, signal.SIGTERM)
            try:
                self.p.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(self.p.pid, signal.SIGKILL)
        self.log.close()


def node(*args):
    return [BIN, *args, "--worker", W]


def browser(*args):
    return ["node", str(ROOT / "test/browser-in-node.mjs"), PKG, W, *args]


def can_browser():
    return bool(NDC) and Path(PKG, "hp2p.js").exists()


# ---------------------------------------------------------------- setup

procs = []


def setup():
    OUT.mkdir(parents=True, exist_ok=True)
    for f in OUT.iterdir():
        f.unlink() if f.is_file() else shutil.rmtree(f)
    sh(*NET, "down", check=False)
    sh(*NET, "up")
    # The clients ask stun.cloudflare.com for their public address (src/stun.rs): here
    # it's the bench's own STUN server. `ip netns exec` reads /etc/netns/<ns>/hosts.
    for s in "ab":
        d = Path(f"/etc/netns/hp2p-cli-{s}")
        d.mkdir(parents=True, exist_ok=True)
        (d / "hosts").write_text("127.0.0.1 localhost\n203.0.113.1 stun.cloudflare.com\n")
    procs.append(subprocess.Popen(["turnserver", "-c", str(ROOT / "bench/turnserver.conf")],
                                  stdout=open(OUT / "turn.log", "w"), stderr=subprocess.STDOUT, start_new_session=True))
    env = dict(CLEAN, WRANGLER_SEND_METRICS="false")
    procs.append(subprocess.Popen(["npx", "wrangler", "dev", "--port", "8787", "--ip", "0.0.0.0",
                                   "--persist-to", str(OUT / "state"), "--var", f"ICE_SERVERS:{json.dumps(ICE)}"], cwd=ROOT / "worker", env=env,
                                  stdout=open(OUT / "worker.log", "w"), stderr=subprocess.STDOUT, start_new_session=True))
    end = time.monotonic() + 90
    while True:
        try:
            urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"{W}/whoami", timeout=2).read()
            break
        except Exception:
            if time.monotonic() > end:
                raise SystemExit(f"the Worker didn't come up; see {OUT}/worker.log")
            time.sleep(0.5)


def teardown():
    for p in procs:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    sh(*NET, "down", check=False)


# Pair once a run, as youros does; every test then reconnects from the saved pairings
# (the Worker's pairing limit is a handful a minute).
PAIRS = {}


def paired(kind):
    """Saved pairings for a binary host on side a and a `kind` joiner on side b."""
    if kind in PAIRS:
        if isinstance(PAIRS[kind], Exception):
            raise AssertionError(f"pairing failed earlier: {PAIRS[kind]}")
        return PAIRS[kind]
    try:
        PAIRS[kind] = pair(kind)
    except AssertionError as e:
        PAIRS[kind] = e
        raise
    return PAIRS[kind]


def pair(kind):
    profile("a", "open"), profile("b", "open"), cut(False)
    a, b = OUT / f"pair-{kind}-a.json", OUT / f"pair-{kind}-b.json"
    host = Client(f"pair-{kind}-host", "a", node("host", "--save", str(a), "--secs", "0"))
    j = None
    try:
        code = host.wait_for("CODE ", 15).split()[1]
        if kind == "binary":
            j = Client(f"pair-{kind}-join", "b", node("join", code, "--save", str(b), "--secs", "2"))
        else:
            j = Client(f"pair-{kind}-join", "b", browser("join", code, "2", "--save", str(b)))
        j.wait_for("RESULT", 60)
        host.wait_for("SAVED", 5)
    finally:
        host.stop()
        if j:
            j.stop()
    return a, b


def session(name, kind, secs):
    a, b = paired(kind)
    host = Client(f"{name}-host", "a", node("connect", str(a), "--secs", "0"))
    time.sleep(1)
    if kind == "binary":
        j = Client(f"{name}-join", "b", node("connect", str(b), "--secs", str(secs), "--trace"))
    else:
        j = Client(f"{name}-join", "b", browser("connect", str(b), str(secs), "--trace"))
    return host, j


def kind_of(state):
    return {"direct": "direct", "turn": "turn"}.get(state, "relay")


# ---------------------------------------------------------------- the matrix

# Each test: the host's router, the joiner's, what's expected. Two port-keeping NATs
# punch through; a full cone takes whatever reaches it, so even a symmetric NAT's new port
# gets in; a symmetric NAT against a port-restricted one, or another symmetric one, needs
# TURN; with UDP dropped, installed apps reach TURN over TCP (webrtc-rs 0.21.4), while the
# browser stand-in (node-datachannel) doesn't, so it stays on the Worker relay.
MATRIX = [
    ("cone", "cone", "direct"),
    ("full", "symmetric", "direct"),
    ("cone", "symmetric", "turn"),
    ("symmetric", "symmetric", "turn"),
    ("cone", "no-udp", {"binary": "turn", "browser": "relay"}),
]


def matrix_test(kind, pa, pb, want):
    def run():
        profile("a", pa), profile("b", pb), cut(False)
        host, j = session(f"matrix-{kind}-{pa}-{pb}", kind, SETTLED)
        try:
            j.wait_for("RESULT", SETTLED + 45)
            tr = j.trace()
            assert tr, "no pings answered"
            first = tr[0][0]
            if want == "direct":
                hit = next((t for t, _, _, s in tr if s == "direct"), None)
                assert hit is not None, f"never direct; ended {tr[-1][2]} ({tr[-1][3]})"
                assert hit - first <= DIRECT_WITHIN, f"direct only after {hit - first:.1f} s"
            got = kind_of(tr[-1][3])
            assert got == want, f"ended on {tr[-1][2]} ({tr[-1][3]}), want {want}"
            on_relay = tr[-1][2].startswith("relay-")
            if want == "relay":
                # "upgrading" too: with no UDP it keeps trying WebRTC now and then, on the relay.
                assert on_relay and tr[-1][3] in ("relay", "relay-only", "upgrading"), f"ended {tr[-1][2]} ({tr[-1][3]})"
            else:
                assert not on_relay, f"{tr[-1][3]} but the route is {tr[-1][2]}"
            assert "failed=0" in j.wait_for("RESULT", 1) or kind == "binary", "pings failed"
            return f"{tr[-1][2]}, {len(tr)} pings"
        finally:
            j.stop(), host.stop()
    return run


# ---------------------------------------------------------------- the cut

def gap_after(tr, t):
    """The longest wait between two answered pings from t on (a ping stuck on a dead path)."""
    # Up to now, so a stall still going counts.
    ts = [x[0] for x in tr if x[0] >= t - 1] + [time.monotonic()]
    return max((b - a for a, b in zip(ts, ts[1:])), default=0)


def cut_test(kind, start_cut):
    """open: direct, then the direct way is cut for 15 s and let through again.
    blocked: cut from the start, let through 12 s after the first ping."""
    secs = 75

    def run():
        profile("a", "cone"), profile("b", "cone"), cut(start_cut)
        host, j = session(f"cut-{kind}-{'blocked' if start_cut else 'open'}", kind, secs)
        try:
            notes = []
            if start_cut:
                end = time.monotonic() + 40
                while not j.trace() and time.monotonic() < end:
                    time.sleep(0.1)
                assert j.trace(), "no pings answered with the direct way cut"
                time.sleep(12)
                assert all(s != "direct" for *_, s in j.trace()), "direct with the way cut?"
                notes.append(f"on {j.trace()[-1][2]} while cut")
            else:
                end = time.monotonic() + DIRECT_WITHIN + 10
                while not any(s == "direct" for *_, s in j.trace()) and time.monotonic() < end:
                    time.sleep(0.1)
                assert any(s == "direct" for *_, s in j.trace()), f"never direct before the cut ({j.trace()[-1:]})"
                time.sleep(5)
                t_cut = time.monotonic()
                cut(True)
                time.sleep(15)
                tr = j.trace()
                after = [x for x in tr if x[0] >= t_cut]
                moved = next((x for x in after if x[3] != "direct"), None)
                stall = gap_after(tr, t_cut)
                assert after, "no ping answered in the 15 s after the cut"
                notes.append(f"longest wait for a ping after the cut {stall:.1f} s")
                if moved:
                    notes.append(f"left direct after {moved[0] - t_cut:.1f} s for {moved[2]}")
                assert stall <= FAILOVER_WITHIN, f"pings stalled {stall:.1f} s after the cut"
            t_back = time.monotonic()
            cut(False)
            end = t_back + BACK_WITHIN + 30
            hit = None
            while time.monotonic() < end and hit is None:
                time.sleep(0.2)
                hit = next((t for t, _, _, s in j.trace() if t >= t_back and s == "direct"), None)
                if j.p.poll() is not None:
                    break
            assert hit is not None, f"not direct within {BACK_WITHIN + 30} s of the way coming back ({j.trace()[-1:]})"
            notes.append(f"direct again {hit - t_back:.1f} s after the way came back")
            assert hit - t_back <= BACK_WITHIN, "; ".join(notes)
            return "; ".join(notes)
        finally:
            j.stop(), host.stop()
            cut(False)
    return run


TESTS = []
for kind in ["binary", "browser"]:
    for pa, pb, want in MATRIX:
        want = want[kind] if isinstance(want, dict) else want
        TESTS.append((f"matrix {kind} {pa}-{pb} {want}", kind, matrix_test(kind, pa, pb, want)))
    TESTS.append((f"cut {kind} open", kind, cut_test(kind, False)))
    TESTS.append((f"cut {kind} blocked", kind, cut_test(kind, True)))


def main():
    if os.geteuid() != 0:
        raise SystemExit("needs root (network namespaces)")
    words = sys.argv[1:]
    chosen = [t for t in TESTS if all(w in t[0] for w in words)]
    failed = 0
    results = []
    try:
        setup()
        for name, kind, run in chosen:
            if kind == "browser" and not can_browser():
                print(f"SKIP {name}: no browser build (scripts/build-web.sh --node) or NDC_ROOT", flush=True)
                continue
            t = time.monotonic()
            try:
                note = run()
                line = f"ok   {name} ({time.monotonic() - t:.0f} s): {note}"
            except AssertionError as e:
                failed += 1
                line = f"FAIL {name}: {e}"
            print(line, flush=True)
            results.append(line)
    finally:
        teardown()
        (OUT / "results.txt").write_text("\n".join(results) + "\n")
    print(f"{len(results) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
