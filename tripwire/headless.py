"""python -m tripwire.headless [--events N]"""
import json
import sys
import time

import time as _time

from .app import build

if __name__ == "__main__":
    n = int(sys.argv[sys.argv.index("--events") + 1]) if "--events" in sys.argv else None
    app = build(max_events=n)
    print("meko:", app.meko.mode, "| events:", len(app.events), flush=True)
    app.reset(); app.tracer.reset()
    t0 = time.time()
    steps = ["playbook", "week1", "analyst", "week2", "baseline", "passkey"] + (["review"] if "--review" in sys.argv else [])
    for s in steps:
        if s == "week2" and app.meko.mode == "cloud":
            _time.sleep(15)  # hosted Meko's search index lag: let the last learnings become searchable
        print(s, app.run(s) or "ok", f"{time.time() - t0:.0f}s", flush=True)
    for m in app.metrics():
        print(m.get("label") or m["note"], m.get("values", ""))
    print("meko calls:", dict(app.meko.calls), "errors:", list(app.meko.errors)[-3:])
