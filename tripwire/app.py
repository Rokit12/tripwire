"""Tripwire — Theme 3, "Remember the Attacker"."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from collections import defaultdict
from pathlib import Path

from mekokit import App, Ctx, Scope, kb, trusted
from mekokit.explain import walkthrough

from .agents import (CHANNELS, PAT, SENSITIVE, SIG, THRESHOLDS, ChannelAgent, SignalBus, decide, indicators,
                     pattern_matches)
from .passkeys import Passkeys
from .stream import build as build_stream

HERE = Path(__file__).parent
ALWAYS_CHECK = {"change_phone", "reset_2fa", "change_address", "password_reset", "payee_add", "device_enrolled"}



def attack_rings(incidents: dict[str, list[str]]) -> list[dict]:
    """Group confirmed incidents into attacker rings: a graph of incidents and the infrastructure they
    used (networks, phones, payees); each connected component is one ring. Script words link nothing
    (many unrelated attackers use the same lines), but stay in the ring's pattern."""
    import networkx as nx
    g = nx.Graph()
    for a, ind in incidents.items():
        if not ind:
            continue
        g.add_node(("incident", a))
        for i in ind:
            if not i.startswith("script:"):
                g.add_edge(("incident", a), ("infra", i))
    rings = []
    for comp in nx.connected_components(g):
        inc = sorted(n[1] for n in comp if n[0] == "incident")
        if not inc:
            continue
        links = sorted(n[1] for n in comp if n[0] == "infra" and g.degree(n) > 1)
        infra = sorted({i for a in inc for i in incidents[a]})
        rings.append({"incidents": inc, "infrastructure": infra, "links": links})
    return sorted(rings, key=lambda r: r["incidents"])


class Tripwire(App):
    slug = "tripwire"
    name = "Tripwire"
    theme = "Theme 3 · Agentic fraud detection"
    tagline = "account takeover leaves a trail; our agents share it"
    feed_title = "Decisions"
    steps = [
        {"id": "playbook", "label": "Load ATO playbook", "sub": "patterns datapack KB"},
        {"id": "week1", "label": "Stream week 1", "sub": "~1,000 events, unseen attackers"},
        {"id": "analyst", "label": "Analyst confirms incidents", "sub": "→ confirmed patterns"},
        {"id": "week2", "label": "Stream week 2", "sub": "same groups, new victims & devices"},
        {"id": "baseline", "label": "Same stream, no sharing", "sub": "agents decide alone", "primary": False},
        {"id": "passkey", "label": "Passkey step-up", "sub": "Face ID / Touch ID instead of SMS codes", "primary": False},
        {"id": "review", "label": "Claude reviews grey zone", "sub": "may only tighten or flag", "primary": False},
    ]
    metric_columns = ["No sharing · wk1", "No sharing · wk2", "Meko · wk1", "Meko · wk2",
                      "Passkey only · wk1", "Passkey only · wk2", "Meko + passkey · wk1", "Meko + passkey · wk2",
                      "Meko + Claude review · wk1", "Meko + Claude review · wk2"]

    def __init__(self, ctx: Ctx, max_events: int | None = None):
        super().__init__(ctx)
        self.events = build_stream()
        if max_events:
            keep = {e["id"] for e in self.events if e["label"] == "fraud"}
            legit = [e for e in self.events if e["label"] != "fraud"][: max(0, max_events - len(keep))]
            keep |= {e["id"] for e in legit}
            self.events = [e for e in self.events if e["id"] in keep]
        self.scopes = {c: Scope(self.meko, f"tripwire:{c}", read={SIG, PAT}, write={SIG}) for c in CHANNELS}
        self.scopes["guardian"] = Scope(self.meko, "tripwire:guardian", read={SIG, PAT})
        self.scopes["analyst"] = Scope(self.meko, "tripwire:analyst", read={SIG, PAT}, write={PAT})
        Path(ctx.s.data_dir).mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(Path(ctx.s.data_dir) / "tripwire.db"), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("""CREATE TABLE IF NOT EXISTS decisions(mode TEXT, id TEXT, week INTEGER, action TEXT, risk REAL,
                           label TEXT, attack TEXT, step INTEGER, data TEXT, case_id TEXT, PRIMARY KEY(mode, id))""")
        self.db.execute("CREATE TABLE IF NOT EXISTS skipped(mode TEXT, id TEXT, attack TEXT, PRIMARY KEY(mode, id))")
        self.db.execute("CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS reviews(id TEXT PRIMARY KEY, before TEXT, after TEXT, verdict TEXT, reason TEXT, "
                        "model TEXT, tokens INTEGER, case_id TEXT)")
        # biometric step-up (WebAuthn passkeys via py_webauthn); origin must match the page the customer uses
        self.passkeys = Passkeys(self.db, rp_id=os.getenv("TRIPWIRE_RP_ID", "localhost"),
                                 origin=os.getenv("TRIPWIRE_ORIGIN", "http://localhost:8003"))
        self.scopes["auth"] = Scope(self.meko, "tripwire:auth", read={SIG}, write={SIG})
        self._fresh_state()

    def _fresh_state(self) -> None:
        self.state = {m: {"agents": {c: ChannelAgent(c) for c in CHANNELS}, "stopped": {}} for m in ("meko", "baseline")}
        self.bus = SignalBus(self.meko)
        self._patterns: dict[str, dict] = {}

    def meta(self) -> dict:
        return {**super().meta(), "feed_title": self.feed_title}

    # -- actions --------------------------------------------------------------------------
    def do_playbook(self, _: dict) -> dict:
        return kb.seed(self.meko, PAT, {"ato_playbook.md": (HERE / "kb" / "ato_playbook.md").read_text()}, "tripwire:librarian")

    def do_week1(self, _: dict) -> None:
        self._stream("meko", 1)

    def do_week2(self, _: dict) -> None:
        self._stream("meko", 2)

    def do_baseline(self, _: dict) -> None:
        self._stream("baseline", 1)
        self._stream("baseline", 2)

    def do_passkey(self, _: dict) -> dict:
        """Score the same decisions with passkey step-ups (see metrics); the customer page is /passkey."""
        self.db.execute("INSERT OR REPLACE INTO settings VALUES('passkey_columns', '1')")
        self.db.commit()
        return {"columns": ["Passkey only", "Meko + passkey"], "customer_page": "/passkey"}

    # -- Claude grey-zone reviewer ---------------------------------------------------------------
    GREY = 0.15  # how close to a cut-off a decision must be for review

    REVIEW_SYSTEM = (
        "You are a second fraud analyst reviewing one decision an automated guardian made on a sensitive account action. "
        "You see the event, the guardian's risk score, its reasons, the risk signals other channel agents shared, and any "
        "confirmed attack patterns it matched. You may only make the decision stricter, or flag it for a human analyst: "
        "'tighten' turns allow into step-up, and step-up into block; 'flag' keeps the decision but queues it for an analyst; "
        "'keep' leaves it. A step-up costs a real customer a few seconds; a missed takeover costs their money. Tighten only "
        "when the facts given point to an attack, not on a hunch. Reply with JSON only: "
        '{"verdict": "keep" | "tighten" | "flag", "reason": "<one sentence, from the facts given>"}')

    def _grey(self, action: str, risk: float, e: dict) -> bool:
        su, bl = THRESHOLDS.get(e["action"], (0.5, 0.9))
        return (action == "allow" and 0 < risk and risk >= su - self.GREY) or (action == "step_up" and risk >= bl - self.GREY)

    def do_review(self, _: dict) -> dict:
        """Claude reviews the Meko run's grey-zone decisions. It can only tighten or flag, so its effect on the
        stream is computed exactly from the same decisions (an earlier stop only skips the attack's later moves)."""
        if not self.llm.enabled:
            return {"skipped": "needs ANTHROPIC_API_KEY: the reviewer is a model and has no deterministic stand-in"}
        done = {r["id"] for r in self.db.execute("SELECT id FROM reviews")}
        n = changed = 0
        for r in self.db.execute("SELECT * FROM decisions WHERE mode='meko' ORDER BY id").fetchall():
            d = json.loads(r["data"])
            e = d["event"]
            if r["id"] in done or not self._grey(r["action"], d["decision"]["risk"], e):
                continue
            seen = {k: v for k, v in e.items() if k not in ("label", "attack", "step")}  # never the ground truth
            prompt = json.dumps({"event": seen, "guardian": d["decision"],
                                 "thresholds": dict(zip(("step_up", "block"), THRESHOLDS.get(e["action"], (0.5, 0.9)))),
                                 "own_channel_signal": d.get("own_signal"), "shared_signals_read": d.get("signals"),
                                 "matched_patterns": d.get("patterns") or []},
                                default=str)
            c = self.llm.complete(self.REVIEW_SYSTEM, prompt, lambda: '{"verdict": "keep", "reason": "reviewer unavailable"}',
                                  want_json=True, max_tokens=300)
            v = (c.data or {}).get("verdict", "keep")
            v = v if v in ("keep", "tighten", "flag") else "keep"
            after = {"allow": "step_up", "step_up": "block"}.get(r["action"], r["action"]) if v == "tighten" else r["action"]
            case = self.tracer.case(f"review:{r['id']}", f"grey-zone review · {e['action']} on {e['account']}")
            case.step("reviewer", f"Claude review: {v.upper()}", {"decision": r["action"], "risk": d["decision"]["risk"]},
                      {"verdict": v, "after": after, "reason": (c.data or {}).get("reason", "")},
                      f"{r['action']} → {after}: {(c.data or {}).get('reason', '')}"[:300])
            case.close()
            self.db.execute("INSERT OR REPLACE INTO reviews VALUES(?,?,?,?,?,?,?,?)",
                            (r["id"], r["action"], after, v, (c.data or {}).get("reason", ""), c.model, c.tokens_in + c.tokens_out, case.id))
            n += 1
            changed += after != r["action"]
        self.db.commit()
        return {"reviewed": n, "tightened": changed, "model": self.llm.label}

    def _passkey_columns(self) -> bool:
        return bool(self.db.execute("SELECT 1 FROM settings WHERE key='passkey_columns'").fetchone())

    def reset(self) -> None:
        self.db.execute("DELETE FROM settings")
        self.db.execute("DELETE FROM decisions")
        self.db.execute("DELETE FROM skipped")
        self.db.commit()
        self._fresh_state()
        for dp, agents in ((SIG, {f"tripwire:{c}" for c in CHANNELS}), (PAT, {"tripwire:analyst"})):
            self.meko.delete_memories(dp, agents)

    # -- the stream -------------------------------------------------------------------------
    def _stream(self, mode: str, week: int) -> None:
        evs = [e for e in self.events if e["week"] == week]
        st = self.state[mode]
        st["signal_logs"] = {}
        for i, e in enumerate(evs):
            if i % 25 == 0:
                self.progress(f"{'Meko' if mode == 'meko' else 'no sharing'} · week {week}", i, len(evs))
            if e["attack"] and e["attack"] in st["stopped"]:
                self.db.execute("INSERT OR REPLACE INTO skipped VALUES(?,?,?)", (mode, e["id"], e["attack"]))
                continue  # the attacker was stopped earlier in the chain
            self.process(e, mode)
        self.db.commit()

    def process(self, e: dict, mode: str) -> dict | None:
        st = self.state[mode]
        sig = st["agents"][e["channel"]].observe(e)
        sensitive = e["action"] in SENSITIVE
        if not sensitive and not sig:
            return None
        if mode == "baseline":
            # each channel agent decides alone, from its own channel only
            signals = [{"memory": "", "metadata": {"channel": e["channel"], "severity": sig["severity"]}}] if sig else []
            d = decide(e, signals, []) if sensitive else {"action": "allow", "risk": sig["severity"], "channels": [e["channel"]], "why": [sig["detail"]]}
            return self._record(mode, e, d, None, {"own_signal": sig})

        needs_meko = sig is not None or e["action"] in ALWAYS_CHECK or (e["action"] == "transfer" and e["amount"] >= 1000)
        if not needs_meko:
            return self._record(mode, e, {"action": "allow", "risk": 0.0, "channels": [], "why": ["routine, no signals"]}, None, {})
        if not sensitive:
            # signal-only events go to one signal-log trace per channel agent (one Meko message
            # per flush instead of one per event; each signal is also a memory with its event id)
            logs = st.setdefault("signal_logs", {})
            if e["channel"] not in logs:
                logs[e["channel"]] = self.tracer.case(f"signals:{e['channel']}:w{e['week']}", f"{e['channel']} agent signal log · week {e['week']}")
            case = logs[e["channel"]]
            agent = f"{e['channel']}_agent"
            case.step(agent, f"observe {e['action']} · {e['id']}", {k: e[k] for k in ("id", "account", "action", "device", "net", "country") if e.get(k)},
                      sig, sig["detail"])
            recent = [m for m in self.bus.recent.get(e["account"], [])
                      if m["metadata"]["channel"] == e["channel"] and e["ts"] - m["metadata"]["ts"] < 3600]
            if not recent or sig["severity"] > max(m["metadata"]["severity"] for m in recent):
                mid = self.bus.write(self.scopes[e["channel"]], e, sig, case)
                case.step(agent, f"share risk signal · {e['account']}", {"datapack": SIG}, {"memory_id": mid},
                          f"wrote RISK SIGNAL for {e['account']}", kind="memory_write")
            return self._record(mode, e, {"action": "allow", "risk": sig["severity"], "channels": [e["channel"]], "why": [sig["detail"]]},
                                None, {"own_signal": sig})
        case = self.tracer.case(e["id"], f"{e['id']} {e['action']} · {e['account']}")
        t0 = time.perf_counter()
        agent = f"{e['channel']}_agent"
        case.step(agent, f"observe {e['action']}", {k: e[k] for k in ("id", "account", "action", "device", "net", "country", "amount", "payee", "text") if e.get(k)},
                  sig or {"signal": None}, sig["detail"] if sig else "nothing unusual on this channel")
        if sig:
            # dedupe: one signal per account+channel per hour
            recent = [m for m in self.bus.recent.get(e["account"], [])
                      if m["metadata"]["channel"] == e["channel"] and e["ts"] - m["metadata"]["ts"] < 3600]
            if not recent or sig["severity"] > max(m["metadata"]["severity"] for m in recent):
                mid = self.bus.write(self.scopes[e["channel"]], e, sig, case)
                case.step(agent, "share risk signal", {"datapack": SIG}, {"memory_id": mid},
                          f"wrote RISK SIGNAL for {e['account']} so every channel agent can see it", kind="memory_write")
        if not sensitive:
            case.close()
            return self._record(mode, e, {"action": "allow", "risk": sig["severity"], "channels": [e["channel"]], "why": [sig["detail"]]},
                                case.id, {"own_signal": sig})
        g = self.scopes["guardian"]
        t1 = time.perf_counter()
        signals = self.bus.read(g, e, case)
        case.step("guardian", "read cross-channel signals", {"query": f"RISK SIGNAL acct:{e['account']}", "datapack": SIG},
                  [{"id": s["id"], "by": s["agent_id"], "via": s["via"], "text": s["memory"]} for s in signals],
                  f"{len(signals)} signal(s) on this account in 48h from: "
                  + (", ".join(sorted({s['agent_id'].split(':')[-1] for s in signals})) or "no channel"),
                  kind="retrieval", ms=(time.perf_counter() - t1) * 1000)
        t2 = time.perf_counter()
        ind = [i for i in indicators(e) if not i.startswith(("acct:", "dev:"))]
        # With separate datapacks the patterns rank first. If signals and patterns share one physical
        # datapack (e.g. MEKO_DATAPACK_MAP on an account that can't create more), signals carrying the
        # same indicators crowd them out (measured live: patterns at ranks 12 and 22), so look deeper.
        shared = self.meko.dp(PAT) == self.meko.dp(SIG)
        res = g.context_search("CONFIRMED ATTACK PATTERN " + " ".join(ind) + f" {e['action']}", PAT, case, limit=30 if shared else 8)
        pats = pattern_matches(e, res)
        case.step("guardian", "recall past attacks", {"query_indicators": ind, "datapack": PAT},
                  {"patterns": pats, "playbook": [kb.source_of(k.get("chunk_text", "")) for k in res["knowledge"]]},
                  f"matches {len(pats)} confirmed pattern(s)" + (f" on {', '.join(pats[0]['matched'])}" if pats else ""),
                  kind="retrieval", ms=(time.perf_counter() - t2) * 1000)
        d = decide(e, signals, pats)
        case.step("guardian", f"decide: {d['action'].upper()}", {"risk": d["risk"], "channels": d["channels"]}, d,
                  f"{d['action'].upper()} (risk {d['risk']:.2f}): " + "; ".join(d["why"]),
                  ms=(time.perf_counter() - t0) * 1000)
        case.close()
        return self._record(mode, e, d, case.id, {"own_signal": sig, "signals": len(signals), "patterns": pats[:2]})

    def _record(self, mode: str, e: dict, d: dict, case_id: str | None, extra: dict) -> dict:
        st = self.state[mode]
        if e["attack"]:
            hijacked = st.setdefault("hijacked", set())
            if d["action"] == "block" or (d["action"] == "step_up" and e["attack"] not in hijacked):
                st["stopped"][e["attack"]] = e["step"]
            elif d["action"] == "step_up":
                # the step-up goes to the phone/2FA on file, which the attacker now controls
                d = {**d, "bypassed": True, "why": d["why"] + ["step-up bypassed: attacker already controls account recovery"]}
            if d["action"] in ("allow",) or d.get("bypassed"):
                if e["action"] in ("change_phone", "reset_2fa", "password_reset"):
                    hijacked.add(e["attack"])
        rec = {**extra, "decision": d, "event": e}
        self.db.execute("INSERT OR REPLACE INTO decisions VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (mode, e["id"], e["week"], d["action"], d["risk"], e["label"], e["attack"], e["step"],
                         json.dumps(rec, default=str), case_id))
        return rec

    # -- passkey step-up ------------------------------------------------------------------
    def passkey_outcome(self, res: dict, device: str = "", net: str = "") -> dict:
        """Write a passkey step-up to Meko: a trace always, and a RISK SIGNAL when it failed, so the
        guardian and every channel agent see the failed biometric on the account's next action."""
        case = self.tracer.case(f"stepup:{res['id']}", f"passkey step-up · {res['account']}")
        case.step("auth", "verify passkey (WebAuthn, user verification required)",
                  {"account": res["account"], "decision": res["decision"]}, res,
                  ("customer verified: " if res["ok"] else "step-up FAILED: ") + res["reason"])
        out = {**res}
        if not res["ok"]:
            e = {"id": f"pk-{res['id']}", "account": res["account"], "device": device or "unknown", "net": net or "unknown",
                 "action": "passkey_failed", "ts": time.time()}
            # an answer that fails verification weighs more than a check never completed (which can be a cancel)
            sig = {"channel": "auth", "severity": 0.4 if res.get("abandoned") else 0.6,
                   "detail": "passkey step-up failed (" + res["reason"][:80] + ")"}
            out["signal_id"] = self.bus.write(self.scopes["auth"], e, sig, case)
            case.step("auth", "share risk signal", {"datapack": SIG}, {"memory_id": out["signal_id"]},
                      f"wrote RISK SIGNAL [auth] for {res['account']} so every agent sees the failed check", kind="memory_write")
        case.close()
        out["case_id"] = case.id
        return out

    # -- analyst --------------------------------------------------------------------------
    def do_analyst(self, _: dict) -> dict:
        """Confirm week-1 incidents (blocked/stepped-up attempts plus customer-reported
        takeovers), find attacker rings with a graph, and store each ring's infrastructure
        as one confirmed pattern."""
        attacks = sorted({e["attack"] for e in self.events if e["week"] == 1 and e["attack"]})
        sc = self.scopes["analyst"]
        incidents: dict[str, list[str]] = {}
        for a in attacks:
            evs = [json.loads(r["data"])["event"] for r in self.db.execute(
                "SELECT data FROM decisions WHERE mode='meko' AND attack=?", (a,))]
            if not evs:
                continue
            counts: dict[str, int] = defaultdict(int)
            for e in evs:
                for i in indicators(e):
                    if not i.startswith(("acct:", "dev:")):
                        counts[i] += 1
            incidents[a] = sorted(i for i, n in counts.items() if n >= 2 or i.startswith(("payee:", "phone:", "script:")))
        rings = attack_rings(incidents)
        out = []
        for a in [a for a, ind in incidents.items() if not ind]:
            case = self.tracer.case(f"confirm:{a}", f"analyst confirms {a.split('-')[0]} incident")
            case.step("analyst", "confirm incident", {"attack": a}, {"indicators": [], "action": "none"},
                      f"confirmed {a}, but it was stopped before showing reusable infrastructure: nothing to remember", kind="tool")
            out.append({"attack": a, "indicators": [], "action": "none"})
        for ring in rings:
            name = ring["incidents"][0]
            case = self.tracer.case(f"confirm:{name}", f"analyst confirms ring of {len(ring['incidents'])} incident(s)")
            ind = ring["infrastructure"]
            case.step("analyst", "find attacker ring", {"incidents": ring["incidents"]},
                      {"shared_links": ring["links"], "infrastructure": ind},
                      f"{len(ring['incidents'])} incident(s) joined into one ring through shared "
                      f"{', '.join(ring['links']) or 'infrastructure'} (NetworkX connected component)", kind="tool")
            existing = next((p for p in self._patterns.values() if set(p["ind"]) & set(ind)), None)
            if existing:
                existing["ind"] = sorted(set(existing["ind"]) | set(ind))
                existing["cases"] = sorted(set(existing["cases"]) | set(ring["incidents"]))
                text = self._pattern_text(existing)
                sc.update(existing["id"], text, PAT, case)
                act, mid = "memory_update", existing["id"]
            else:
                p = {"ind": ind, "cases": ring["incidents"]}
                text = self._pattern_text(p)
                mid = sc.remember(text, PAT, case, {"kind": "confirmed_pattern", "indicators": ind})
                p["id"] = mid
                self._patterns[mid] = p
                act = "memory_add"
            case.artifact("ring.json", json.dumps(ring, indent=1).encode())
            case.step("analyst", "confirm incident", {"attack": ring["incidents"], "events": len(ring["incidents"])},
                      {"indicators": ind, "action": act, "memory_id": mid},
                      f"confirmed {', '.join(ring['incidents'])}; attacker infrastructure {' '.join(ind)} → {act}", kind="memory_write")
            out += [{"attack": a, "indicators": ind, "action": act, "ring": name} for a in ring["incidents"]]
        return {"confirmed": len(out), "rings": len(rings)}

    @staticmethod
    def _pattern_text(p: dict) -> str:
        return (f"CONFIRMED ATTACK PATTERN — account takeover; attacker infrastructure: {' '.join(p['ind'])}. "
                f"Confirmed incidents: {', '.join(p['cases'])}. The victim accounts are not indicators.")

    # -- metrics ------------------------------------------------------------------------------
    def metrics(self) -> list[dict]:
        chains: dict[str, dict] = {}
        for e in self.events:
            if e["attack"]:
                c = chains.setdefault(e["attack"], {"week": e["week"], "last": 0, "amount": 0.0})
                c["last"] = max(c["last"], e["step"])
                if e.get("completes"):
                    c["amount"] = e["amount"]
        cols = {}
        # "+ passkey": the step-up is a passkey with user verification (Face ID / Touch ID / fingerprint) on
        # the customer's own devices instead of a code sent to the phone or 2FA on file. It changes no
        # agent decision, only whether a step-up can be bypassed: a SIM swap or 2FA reset doesn't move a
        # device-bound passkey, so the attacker fails it. Computed from the same stored decisions: under
        # passkeys an attack stops at its first block or step-up, and every decision before that point is
        # identical, so this is exact, not a second run.
        runs = [("baseline", "No sharing", False), ("meko", "Meko", False)]
        if self._passkey_columns():
            runs += [("baseline", "Passkey only", True), ("meko", "Meko + passkey", True)]
        reviewed = {r["id"]: r["after"] for r in self.db.execute("SELECT id, after FROM reviews")}
        if reviewed:
            runs += [("meko", "Meko + Claude review", False)]
        for mode, label, passkey in runs:
            rv = reviewed if label == "Meko + Claude review" else {}
            for wk in (1, 2):
                rows = [dict(r) for r in self.db.execute("SELECT mode, id, action, label, attack, step FROM decisions WHERE mode=? AND week=?", (mode, wk))]
                if not rows:
                    continue
                # from the stored decisions (not process state), so the scoreboard survives restarts
                # replays the stream's own rule (see _record): a step-up after the attacker hijacked recovery is
                # bypassed unless it's a passkey; reviewed decisions use the reviewer's (only ever stricter) action
                stopped, hijacked = {}, set()
                for d in self.db.execute("SELECT id, attack, step, action, data FROM decisions WHERE mode=? AND attack!='' ORDER BY id", (mode,)):
                    if d["attack"] in stopped:
                        continue
                    act = rv.get(d["id"], d["action"])
                    if act == "block" or (act == "step_up" and (passkey or d["attack"] not in hijacked)):
                        stopped[d["attack"]] = d["step"]
                    elif json.loads(d["data"])["event"]["action"] in ("change_phone", "reset_2fa", "password_reset"):
                        hijacked.add(d["attack"])
                att = [a for a, c in chains.items() if c["week"] == wk]
                caught = [a for a in att if a in stopped]
                early = [chains[a]["last"] - stopped[a] for a in caught]
                legit = [r for r in rows if r["label"] == "legit"]
                cols[f"{label} · wk{wk}"] = {
                    "attacks": len(att), "caught": len(caught), "done": len(att) - len(caught),
                    "early": round(sum(early) / len(early), 1) if early else 0,
                    "lost": round(sum(chains[a]["amount"] for a in att if a not in caught), 2),
                    "fp_step": sum(1 for r in legit if rv.get(r["id"], r["action"]) == "step_up"),
                    "fp_block": sum(1 for r in legit if rv.get(r["id"], r["action"]) == "block"),
                }
        def row(label, key, better=None, unit=None):
            return {"label": label, "values": {k: v[key] for k, v in cols.items()}, **({"better": better} if better else {}), **({"unit": unit} if unit else {})}
        return [row("Takeover attempts", "attacks"), row("Caught before takeover", "caught", "higher"),
                row("Takeovers completed", "done", "lower"), row("Avg steps early", "early", "higher"),
                row("Money lost", "lost", "lower", "$"), row("Legit step-ups", "fp_step", "lower"),
                row("Legit blocks", "fp_block", "lower"),
                {"note": "Steps early = attacker steps still remaining in the kill chain when it was stopped (probe → foothold → recovery "
                         "hijack → payee → transfer). A step-up after the attacker hijacked recovery (phone/2FA/password) is bypassed. "
                         "'+ passkey' = the same decisions, with step-ups answered by a passkey (Face ID / Touch ID) on the customer's "
                         "own device, which a SIM swap can't move, so no step-up is bypassed. Legit step-ups pass with a glance. "
                         "'No sharing' = the same channel agents deciding alone, without Meko; 'Passkey only' = no sharing, with passkey step-ups. "
                         "'+ Claude review' = Claude re-reads the grey-zone decisions (near a cut-off) and may only tighten them."}]

    # -- read side ------------------------------------------------------------------------------
    def items(self) -> list[dict]:
        tone = {"block": "bad", "step_up": "warn", "allow": "good"}
        out = []
        for r in self.db.execute("""SELECT * FROM decisions WHERE mode='meko' AND case_id IS NOT NULL
                                    AND (action!='allow' OR label='fraud') ORDER BY id DESC"""):
            d = json.loads(r["data"])
            e = d["event"]
            out.append({"id": r["id"], "title": f"{e['action']} · {e['account']}",
                        "subtitle": f"risk {r['risk']:.2f} · {', '.join(d['decision']['channels']) or '—'}",
                        "group": f"W{r['week']} {r['id']}", "badge": r["action"].replace("_", "-"), "tone": tone[r["action"]],
                        "tag": e["attack"].split("-")[0].upper() if e["attack"] else "",
                        "tag_title": f"simulator ground truth: {e['attack']} step {e['step']}"})
        return out

    def item(self, item_id: str) -> dict:
        r = self.db.execute("SELECT * FROM decisions WHERE mode='meko' AND id=?", (item_id,)).fetchone()
        if not r:
            return {}
        d = json.loads(r["data"])
        e = d["event"]
        b = self.db.execute("SELECT action FROM decisions WHERE mode='baseline' AND id=?", (item_id,)).fetchone()
        return {
            "title": f"{e['action']} · {e['account']} · {e['id']}",
            "subtitle": f"week {e['week']} · {e['channel']} channel · device {e['device']} · {e['net']}.0/24 · {e['country']} (home {e['home']})",
            "badge": r["action"].replace("_", "-"), "tone": {"block": "bad", "step_up": "warn", "allow": "good"}[r["action"]],
            "summary": f"{r['action'].upper()} at risk {r['risk']:.2f}: " + "; ".join(d["decision"]["why"]),
            "case_id": r["case_id"],
            "actions": [{"id": "explain", "label": "Explain this decision"}],
            "sections": [
                {"title": "Event", "kind": "kv", "data": {k: e[k] for k in ("channel", "action", "amount", "payee", "text") if e.get(k)}},
                {"title": "Same event, agents not sharing", "kind": "kv",
                 "data": {"decision without Meko": b["action"] if b else "not reached (attacker already stopped)" if e["attack"] else "allow"}},
                *([{"title": "Customer verification (passkey step-up)", "kind": "kv",
                    "data": {"page": f"/passkey?account={e['account']}&decision={e['id']}",
                             "method": "Face ID / Touch ID / fingerprint via WebAuthn; a SIM swap can't move it"}}]
                  if r["action"] == "step_up" else []),
                {"title": "Ground truth (simulator; agents never see it)", "kind": "kv",
                 "data": {"label": e["label"], "attack": e["attack"] or "—", "kill-chain step": e["step"] or "—"}},
            ],
        }

    def item_action(self, item_id: str, name: str, payload: dict):
        if name != "explain":
            raise KeyError(name)
        return self.explain(item_id)

    def explain(self, item_id: str) -> str:
        r = self.db.execute("SELECT * FROM decisions WHERE mode='meko' AND id=?", (item_id,)).fetchone()
        d = json.loads(r["data"])
        e = d["event"]
        b = self.db.execute("SELECT action FROM decisions WHERE mode='baseline' AND id=?", (item_id,)).fetchone()
        outcome = (f"{r['action'].upper().replace('_', '-')} of {e['action']} on {e['account']} (risk {r['risk']:.2f}). "
                   + "; ".join(d["decision"]["why"]) + ". "
                   + f"Without shared memory the same agents would have answered: {b['action'] if b else 'n/a'}.")
        plain = self.llm.complete(
            "You explain fraud-prevention decisions to a non-technical reader, such as a support lead or the account owner. "
            "In 2 to 4 short sentences, say what was stopped or allowed and why, from the facts only. No jargon, no "
            "speculation, no customer data beyond the account id.",
            f"Decision: {outcome}\nSignals and patterns behind it:\n" + "\n".join(f"- {w}" for w in d["decision"]["why"]),
            lambda: outcome, max_tokens=250)
        head = f"**In plain words** ({plain.model}): {plain.text.strip()}\n\n" if not plain.estimated else ""
        return head + walkthrough(self.tracer, r["case_id"], f"{e['action']} on {e['account']} ({item_id}, week {e['week']})", outcome)

    def replay(self, item_id: str) -> dict:
        r = self.db.execute("SELECT * FROM decisions WHERE mode='meko' AND id=?", (item_id,)).fetchone()
        if not r or not r["case_id"]:
            return {"error": "no trace"}
        steps = self.tracer.from_meko(r["case_id"])
        sig = next((s for s in steps if s.get("label") == "read cross-channel signals"), None)
        pat = next((s for s in steps if s.get("label") == "recall past attacks"), None)
        if not sig or not pat:
            return {"error": "no guardian decision in this trace"}
        e = json.loads(r["data"])["event"]
        signals = [{"memory": s["text"], "metadata": {}} for s in sig["output"]]
        for s, raw in zip(signals, sig["output"]):
            m = re.search(r"\[(\w+)\].*severity ([0-9]+(?:\.[0-9]+)?)", raw["text"])
            if m:
                s["metadata"] = {"channel": m.group(1), "severity": float(m.group(2))}
        d = decide(e, signals, pat["output"]["patterns"])
        return {"source": "meko", "original": r["action"], "replayed": d["action"], "reproduced": d["action"] == r["action"],
                "note": f"re-ran the guardian on the {len(signals)} signals and {len(pat['output']['patterns'])} patterns recorded in the trace (risk {d['risk']})"}

    def memory_panels(self) -> list[dict]:
        pats = [m for m in self.meko.memory_get_all(PAT)
                if trusted(m, {"confirmed_pattern"}, {"tripwire:analyst"}, {"confirmed_pattern": "CONFIRMED ATTACK PATTERN"})]
        sigs = [m for m in self.meko.memory_get_all(SIG)
                if trusted(m, {"risk_signal"}, {f"tripwire:{c}" for c in CHANNELS}, {"risk_signal": "RISK SIGNAL"})]
        return [
            {"title": "Confirmed attack patterns", "datapack": PAT,
             "cards": [{"kind": "confirmed pattern", "text": m["memory"], "by": "analyst", "tone": "bad"} for m in pats],
             "empty": "None yet: run the analyst after week 1."},
            {"title": f"Risk signals (latest 12 of {len(sigs)})", "datapack": SIG,
             "cards": [{"kind": "signal", "text": m["memory"], "by": m["agent_id"].split(":")[-1], "tone": "warn"} for m in sigs[:12]],
             "empty": "No signals yet."},
        ]


def build(settings=None, max_events: int | None = None) -> Tripwire:
    return Tripwire(Ctx.build("tripwire", settings), max_events)
