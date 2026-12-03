"""Tripwire agents.

Channel agents (login, device, support, transaction) see only their own
channel's history. They write RISK SIGNALs to the signals datapack and read
other channels' signals from it. The guardian decides allow / step-up /
block at each sensitive action from all channels' signals plus CONFIRMED
ATTACK PATTERNs kept in a separate datapack. The analyst turns confirmed
incidents into patterns.
"""
from __future__ import annotations

import re
from collections import defaultdict

from mekokit import Case, Scope, trusted

SIG = "tripwire-signals"    # raw risk signals (memory)
PAT = "tripwire-patterns"   # confirmed attack patterns (memory) + ATO playbook (KB)
CHANNELS = ("login", "device", "support", "transaction")
SENSITIVE = {"login_ok", "device_enrolled", "change_phone", "reset_2fa", "change_address", "password_reset",
             "payee_add", "transfer"}
IND_RE = re.compile(r"\b(acct|dev|net|payee|phone|script):([^\s,;]+[^\s,;.])")
SCRIPT_WORDS = ["lost my phone", "travelling", "new sim", "stopped working", "reset my 2fa"]


def indicators(e: dict) -> list[str]:
    out = [f"acct:{e['account']}", f"dev:{e['device']}", f"net:{e['net']}"]
    if e.get("payee"):
        out.append(f"payee:{e['payee']}")
    if e.get("phone"):
        out.append(f"phone:{e['phone'].rsplit(' ', 1)[0].replace(' ', '')}")
    for w in SCRIPT_WORDS:
        if w in (e.get("text") or "").lower():
            out.append("script:" + w.replace(" ", "_"))
    return out


class ChannelAgent:
    """Feature extraction over the agent's own channel only."""

    def __init__(self, channel: str):
        self.channel = channel
        self.hist: dict[str, list[dict]] = defaultdict(list)       # by account
        self.by_net: dict[str, set] = defaultdict(set)
        self.by_payee: dict[str, set] = defaultdict(set)
        self.by_phone: dict[str, set] = defaultdict(set)

    def observe(self, e: dict) -> dict | None:
        a, t = e["account"], e["ts"]
        mine = self.hist[a]
        seen_devices = {x["device"] for x in mine if x["ts"] < t - 7200}
        reasons, sev = [], 0.0

        def add(text: str, s: float) -> None:
            nonlocal sev
            reasons.append(text)
            sev = 1 - (1 - sev) * (1 - s)

        if self.channel == "login":
            fails = [x for x in mine if x["action"] == "login_failed" and x["ts"] > t - 3600]
            if e["action"] == "login_failed" and len(fails) >= 2:
                nets = {x["net"] for x in fails} | {e["net"]}
                add(f"{len(fails) + 1} failed logins in 1h from {len(nets)} network(s)", 0.35 if len(nets) < 3 else 0.5)
            if e["action"] in ("login_ok", "password_reset"):
                if mine and e["device"] not in seen_devices:
                    add(f"{e['action']} from a device not seen on this account", 0.3)
                if len(fails) >= 3:
                    add(f"success after {len(fails)} failures", 0.3)
                if e["action"] == "password_reset":
                    add("password reset", 0.2)
        elif self.channel == "device":
            if e["action"] == "device_enrolled":
                add("new device enrolled", 0.1)
            accts = self.by_net[e["net"]] - {a}
            if len(accts) >= 1:
                add(f"network {e['net']}.0/24 also enrolled devices on {len(accts)} other account(s)", 0.35)
        elif self.channel == "support":
            if e["action"] == "reset_2fa":
                add("2FA reset requested through support", 0.35)
            if e["action"] == "change_phone":
                add("phone number change requested through support", 0.2)
            pre = e.get("phone", "").rsplit(" ", 1)[0]
            if pre and len(self.by_phone[pre] - {a}) >= 1:
                add(f"new phone in range {pre} used by {len(self.by_phone[pre] - {a})} other account(s)", 0.35)
        elif self.channel == "transaction":
            if e["action"] == "payee_add":
                others = self.by_payee[e["payee"]] - {a}
                if others:
                    add(f"payee {e['payee']} was added by {len(others)} other account(s) this week", 0.55)
            if e["action"] == "transfer":
                past = [x["amount"] for x in mine if x["action"] in ("transfer", "card_purchase")]
                if e["amount"] > 2000 and (not past or e["amount"] > 4 * (sum(past) / len(past))):
                    add(f"${e['amount']:,.0f} transfer, far above this account's usual spend", 0.3)
                fresh = [x for x in mine if x["action"] == "payee_add" and x["payee"] == e["payee"] and x["ts"] > t - 86400]
                if fresh:
                    add("transfer to a payee added in the last 24h", 0.2)
            if e["country"] != e["home"] and e["action"] in ("payee_add", "transfer"):
                add(f"from {e['country']} (home {e['home']})", 0.1)
        # update own-channel history
        mine.append(e)
        self.by_net[e["net"]].add(a)
        if e.get("payee") and e["action"] == "payee_add":
            self.by_payee[e["payee"]].add(a)
        if e.get("phone"):
            self.by_phone[e["phone"].rsplit(" ", 1)[0]].add(a)
        if not reasons:
            return None
        return {"channel": self.channel, "severity": round(sev, 2), "detail": "; ".join(reasons)}


def signal_text(e: dict, sig: dict) -> str:
    return (f"RISK SIGNAL [{sig['channel']}] {' '.join(indicators(e))} — {sig['detail']}. "
            f"severity {sig['severity']}. event {e['id']} ({e['action']}).")


class SignalBus:
    """Shared signals through Meko, with a write-through cache: hosted Meko's
    search index trails writes by a few seconds, so a signal written moments
    ago is merged in from the cache (and marked as such in the trace)."""

    def __init__(self, meko):
        self.meko = meko
        self.recent: dict[str, list[dict]] = defaultdict(list)

    def write(self, scope: Scope, e: dict, sig: dict, case: Case) -> str:
        text = signal_text(e, sig)
        mid = scope.remember(text, SIG, case, {"kind": "risk_signal", "channel": sig["channel"], "account": e["account"],
                                               "severity": sig["severity"], "ts": e["ts"], "event": e["id"]})
        self.recent[e["account"]].append({"id": mid, "memory": text, "agent_id": scope.agent_id,
                                          "metadata": {"kind": "risk_signal", "channel": sig["channel"],
                                                       "severity": sig["severity"], "ts": e["ts"]}})
        return mid

    def read(self, scope: Scope, e: dict, case: Case, window: float = 48 * 3600) -> list[dict]:
        hits = scope.memory_search(f"RISK SIGNAL acct:{e['account']}", SIG, case, limit=20)
        out, ids = [], set()
        for m in hits:
            meta = m.get("metadata") or {}
            if not trusted(m, {"risk_signal"}, {f"tripwire:{c}" for c in CHANNELS} | {"tripwire:auth"}, {"risk_signal": "RISK SIGNAL"}):
                continue
            if f"acct:{e['account']} " not in m["memory"] + " ":
                continue
            if meta.get("ts") and not (e["ts"] - window <= float(meta["ts"]) <= e["ts"]):
                continue
            ids.add(m["id"])
            out.append({**m, "via": "meko"})
        for m in self.recent.get(e["account"], []):
            if m["id"] not in ids and e["ts"] - window <= m["metadata"]["ts"] <= e["ts"]:
                out.append({**m, "via": "write-through cache (not yet indexed)"})
        return out


def pattern_matches(e: dict, res: dict) -> list[dict]:
    ev = set(indicators(e)) - {f"acct:{e['account']}", f"dev:{e['device']}"}
    out = []
    for m in res["memory"]:
        if not trusted(m, {"confirmed_pattern"}, {"tripwire:analyst"}, {"confirmed_pattern": "CONFIRMED ATTACK PATTERN"}):
            continue
        ind = {f"{k}:{v}" for k, v in IND_RE.findall(m["memory"])} | set((m.get("metadata") or {}).get("indicators", []))
        hit = ev & ind
        strong = [h for h in hit if not h.startswith("script:")]
        if hit:
            out.append({"id": m["id"], "text": m["memory"], "matched": sorted(hit),
                        "strength": len(strong) + 0.5 * (len(hit) - len(strong))})
    return sorted(out, key=lambda x: -x["strength"])


THRESHOLDS = {  # (step_up, block)
    "login_ok": (0.5, 0.85), "device_enrolled": (0.45, 0.85), "password_reset": (0.4, 0.8),
    "change_phone": (0.4, 0.8), "reset_2fa": (0.4, 0.8), "change_address": (0.5, 0.9),
    "payee_add": (0.4, 0.7), "transfer": (0.4, 0.7),
}


def decide(e: dict, signals: list[dict], patterns: list[dict]) -> dict:
    by_channel: dict[str, float] = {}
    for s in signals:
        meta = s.get("metadata") or {}
        ch = meta.get("channel") or (re.search(r"\[(\w+)\]", s["memory"]) or [None, "?"])[1]
        by_channel[ch] = max(by_channel.get(ch, 0), float(meta.get("severity") or 0.3))
    risk = 0.0
    for v in by_channel.values():
        risk = 1 - (1 - risk) * (1 - v)
    cross = len(by_channel)
    if cross >= 2:
        risk = 1 - (1 - risk) * (1 - 0.1 * (cross - 1))  # independent channels agreeing
    best = patterns[0] if patterns else None
    if best:
        risk = 1 - (1 - risk) * (1 - (0.8 if best["strength"] >= 1 else 0.4))
    step_up, block = THRESHOLDS.get(e["action"], (0.5, 0.9))
    action = "block" if risk >= block else "step_up" if risk >= step_up else "allow"
    why = [f"{ch} signal {v:.2f}" for ch, v in sorted(by_channel.items())]
    if best:
        why.append(f"matches confirmed attack pattern [mem:{best['id'][:8]}] on {', '.join(best['matched'])}")
    return {"action": action, "risk": round(risk, 3), "channels": sorted(by_channel), "why": why or ["no risk signals"]}
