#!/usr/bin/env python3
"""Turns grid.txt (one RESULT line per scenario) into results/RESULTS.md."""
import json, sys, pathlib
out = pathlib.Path(sys.argv[1])
rows = []
for line in (out / "grid.txt").read_text().splitlines():
    name, _, rest = line.partition(" ")
    rep = {}
    if "report=" in rest:
        try:
            rep = json.loads(rest.split("report=", 1)[1])
        except ValueError:
            pass
    pings = rest.split("pings=", 1)[1].split()[0] if "pings=" in rest else "-"
    failed = rest.split("failed=", 1)[1].split()[0] if "failed=" in rest else "0"
    routes = {r["route"]: r["state"] for r in rep.get("routes", [])}
    f = lambda k: routes.get(k, "-")
    ms = lambda v: f"{v:.0f}" if isinstance(v, (int, float)) else "-"
    rows.append(f"| {name} | {rep.get('started_on','-')} | {rep.get('selected','none')} | {ms(rep.get('first_byte_ms'))} | "
                f"{ms(rep.get('upgrade_ms'))} | {f('relay-websocket')} | {f('relay-polling')} | {f('stun')} | "
                f"{f('webrtc-direct')} | {f('webrtc-turn')} | {f('iroh-direct-udp')} | {pings}/{failed} |")
hdr = ("| scenario | started on | selected | first byte ms | upgrade ms | relay ws | relay polling | stun | "
       "webrtc direct | webrtc turn | iroh direct | pings/failed |\n|" + "---|" * 12)
(out / "RESULTS.md").write_text("# Bench results\n\n" + hdr + "\n" + "\n".join(rows) + "\n")
print(hdr); print("\n".join(rows))
