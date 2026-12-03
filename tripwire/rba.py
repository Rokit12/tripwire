"""Replay of a third-party login data set: does remembering confirmed takeovers in Meko catch later ones?

Data: the RBA login data set (Wiefling, Jørgensen, Thunem, Lo Iacono, ACM TOPS 2022; CC BY 4.0),
synthesized from 33M real login attempts at a large Norwegian single sign-on service, Feb 2020 to Feb
2021, with an "Is Account Takeover" label set by the service's incident response team. Its authors
warn the values are artificial and not for production use; it is used here only to test a claim.

    python -m tripwire.rba prepare --csv rba-dataset.csv     # one pass over 9 GB → data/rba/sample.parquet
    python -m tripwire.rba run                               # replay, with and without Meko memory

Both agents score every login of a sampled set of users in time order:
- login agent alone: how different the login is from the user's own earlier logins (new IP, network,
  country, browser, OS, device type), the "no sharing" baseline;
- login agent + Meko: the same, plus a match against confirmed takeover patterns. When the incident
  response label confirms a takeover, the analyst writes its attacker infrastructure to a Meko datapack;
  a pattern becomes usable 24 hours later, and the agent syncs patterns from Meko once a simulated day.

They are compared at the same false step-up rate for real users, on a later period, so a gain in
caught takeovers can't come from simply challenging more people.
"""
from __future__ import annotations

import argparse
import json
import logging
import math
import re
import time
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

DATA = Path("data/rba")
log = logging.getLogger("tripwire.rba")
CONFIRM_DELAY = timedelta(hours=24)
MAX_LOGINS = 100_000
TRAIN_END = datetime(2020, 7, 1)          # Feb–Jun: fitting; Jul 2020–Feb 2021: test
HISTORY_FEATURES = ["new_ip", "new_asn", "new_country", "new_ua", "new_browser", "new_os", "new_device", "first_login"]
MEMORY_FEATURES = ["pat_ip", "pat_asn_ua", "pat_ua", "pat_asn"]
# hand-set weights (the starting point the learned model replaces)
HAND_WEIGHTS = {"new_ip": 1.0, "new_asn": 1.5, "new_country": 2.0, "new_ua": 1.0, "new_browser": 0.5, "new_os": 0.5,
                "new_device": 0.5, "first_login": 1.0, "pat_ip": 4.0, "pat_asn_ua": 3.0, "pat_ua": 1.0, "pat_asn": 0.5}


# -- 1. sample -------------------------------------------------------------------------------
def prepare(csv: str, out: Path = DATA, keep_one_in: int = 50) -> Path:
    """Every user with a takeover, plus a deterministic 1-in-N sample of the others, all their logins."""
    import polars as pl
    out.mkdir(parents=True, exist_ok=True)
    lf = pl.scan_csv(csv)
    ato_users = lf.filter(pl.col("Is Account Takeover")).select("User ID").unique().collect(engine="streaming")["User ID"]
    # one account has ~14M logins, nearly all failed: a credential-stuffing target, not a user's
    # behaviour; accounts above MAX_LOGINS are excluded from both arms and reported
    excluded = (lf.group_by("User ID").agg(pl.len().alias("n")).filter(pl.col("n") > MAX_LOGINS)
                .collect(engine="streaming"))
    keep = (((pl.col("User ID").hash(seed=7) % keep_one_in == 0) | pl.col("User ID").is_in(ato_users.implode()))
            & ~pl.col("User ID").is_in(excluded["User ID"].implode()))
    df = (lf.filter(keep)
            .select(pl.col("Login Timestamp").str.to_datetime(strict=False).alias("ts"), pl.col("User ID").alias("user"),
                    pl.col("IP Address").alias("ip"), pl.col("Country").alias("country"), pl.col("ASN").alias("asn"),
                    pl.col("User Agent String").alias("ua"), pl.col("Browser Name and Version").alias("browser"),
                    pl.col("OS Name and Version").alias("os"), pl.col("Device Type").alias("device"),
                    pl.col("Login Successful").alias("ok"), pl.col("Is Account Takeover").alias("ato"))
            .sort("ts").collect(engine="streaming"))
    path = out / "sample.parquet"
    df.write_parquet(path)
    (out / "sample.json").write_text(json.dumps({"rows": df.height, "users": df["user"].n_unique(),
                                                 "takeovers": int(df["ato"].sum()), "keep_one_in": keep_one_in,
                                                 "excluded_accounts": excluded.height,
                                                 "excluded_logins": int(excluded["n"].sum())}))
    return path


# -- 2. Meko-backed pattern memory ---------------------------------------------------------------
class PatternMemory:
    """Confirmed takeover infrastructure, stored in Meko; agents read it through a daily sync."""
    DP = "tripwire-rba-patterns"

    def __init__(self, meko, conv: str):
        self.meko, self.conv = meko, conv
        self.dp = meko.dp(self.DP)
        self.ip, self.asn, self.ua, self.asn_ua = set(), set(), set(), set()
        self.writes = self.syncs = 0

    def confirm(self, r: dict) -> None:
        text = f"CONFIRMED TAKEOVER PATTERN — ip:{r['ip']} asn:{r['asn']} country:{r['country']} ua:{r['ua']}"
        self.meko.memory_add(text, self.conv, "tripwire:analyst", self.DP,
                             {"type": "rba_pattern", "ip": r["ip"], "asn": r["asn"], "ua": r["ua"]}, verify=False)
        self.writes += 1

    def sync(self) -> None:
        for m in self.meko.memory_get_all(self.DP, conv=self.conv):
            md = m["metadata"] if m["metadata"].get("type") == "rba_pattern" else self.parse(m["memory"])
            if not md:
                continue
            self.ip.add(md["ip"]); self.asn.add(int(md["asn"])); self.ua.add(md["ua"]); self.asn_ua.add((int(md["asn"]), md["ua"]))
        self.syncs += 1

    @staticmethod
    def parse(text: str) -> dict | None:
        """The pattern as stored in Meko's memory text (metadata isn't returned by every Meko read)."""
        m = re.match(r"CONFIRMED TAKEOVER PATTERN — ip:(\S+) asn:(\d+) country:\S* ua:(.*)$", text or "", re.S)
        return {"ip": m.group(1), "asn": int(m.group(2)), "ua": m.group(3)} if m else None

    def reset(self) -> int:
        return self.meko.delete_memories(self.DP, {"tripwire:analyst"})

    def match(self, r: dict) -> dict:
        return {"pat_ip": r["ip"] in self.ip, "pat_asn_ua": (r["asn"], r["ua"]) in self.asn_ua,
                "pat_ua": r["ua"] in self.ua, "pat_asn": r["asn"] in self.asn}


# -- 3. replay -------------------------------------------------------------------------------------
def replay(sample: Path, memory: PatternMemory) -> list[dict]:
    """One pass in time order: history features per user, pattern features from Meko memory."""
    import polars as pl
    df = pl.read_parquet(sample)
    seen: dict = defaultdict(lambda: {k: set() for k in ("ip", "asn", "country", "ua", "browser", "os", "device")})
    pending: list[tuple] = []            # (usable_at, row) confirmed takeovers waiting for the delay
    day, out = None, []
    for r in df.iter_rows(named=True):
        ts = r["ts"]
        if day != ts.date():             # once a simulated day: publish matured patterns, then sync
            day = ts.date()
            published = 0
            while pending and pending[0][0] <= ts:
                memory.confirm(pending.pop(0)[1])
                published += 1
            if published or memory.syncs == 0:   # a day with nothing new would read back the same set
                memory.sync()
                log.info("%s: %d patterns published, %d known to the login agent", day, memory.writes, len(memory.ip))
        h = seen[r["user"]]
        f = {"first_login": not h["ip"],
             **{f"new_{k}": r[k] not in h[k] for k in ("ip", "asn", "country", "ua", "browser", "os", "device")}}
        f.update(memory.match(r))
        out.append({"ts": ts, "user": r["user"], "ato": bool(r["ato"]), "ok": bool(r["ok"]), **{k: int(v) for k, v in f.items()}})
        if r["ok"] and not r["ato"]:     # only the user's own successful logins become their history
            for k in h:
                h[k].add(r[k])
        if r["ato"]:                     # incident response confirms it; usable after the delay
            pending.append((ts + CONFIRM_DELAY, r))
    return out


# -- 4. compare at equal friction -----------------------------------------------------------------
def score(rows: list[dict], weights: dict, features: list[str]) -> list[float]:
    return [sum(weights.get(k, 0.0) * r[k] for k in features) for r in rows]


def at_equal_friction(rows: list[dict], scores: list[float], legit_rates=(0.01, 0.02, 0.05, 0.10)) -> dict:
    """For each target share of legitimate logins challenged, the share of takeovers caught."""
    legit = sorted((s for s, r in zip(scores, rows) if not r["ato"]), reverse=True)
    atos = [s for s, r in zip(scores, rows) if r["ato"]]
    out = {}
    for rate in legit_rates:
        k = max(1, int(len(legit) * rate))
        thr = legit[k - 1]
        # ties at the threshold are challenged only as far as the rate allows: count strictly above,
        # plus a proportional share of ties, for both groups alike
        above = sum(1 for s in legit if s > thr)
        ties = sum(1 for s in legit if s == thr)
        frac = (k - above) / ties if ties else 0.0
        caught = sum(1 for s in atos if s > thr) + frac * sum(1 for s in atos if s == thr)
        out[f"{rate:.0%}"] = round(caught / len(atos), 3) if atos else None
    return out


def evaluate(rows: list[dict], weights: dict | None = None, period=(TRAIN_END, None)) -> dict:
    w = weights or HAND_WEIGHTS
    lo, hi = period
    test = [r for r in rows if r["ts"] >= lo and (hi is None or r["ts"] < hi)]
    return {"logins": len(test), "takeovers": sum(r["ato"] for r in test),
            "alone": at_equal_friction(test, score(test, w, HISTORY_FEATURES)),
            "with_meko": at_equal_friction(test, score(test, w, HISTORY_FEATURES + MEMORY_FEATURES)),
            "memory_only_hits": sum(1 for r in test if r["ato"] and (r["pat_ip"] or r["pat_asn_ua"]))}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["prepare", "run"])
    ap.add_argument("--csv", default="rba-dataset.csv")
    ap.add_argument("--keep-one-in", type=int, default=50)
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    if a.cmd == "prepare":
        t = time.time()
        p = prepare(a.csv, keep_one_in=a.keep_one_in)
        print(p, (DATA / "sample.json").read_text(), f"{time.time() - t:.0f}s")
        return
    from mekokit import Meko, Settings
    s = Settings()
    meko = Meko(s)
    conv = meko.call("conversation_create", agent_id="tripwire:analyst", datapack_id=meko.dp(PatternMemory.DP),
                     title="RBA replay")["id"]
    mem = PatternMemory(meko, conv)
    mem.reset()
    t = time.time()
    rows = replay(DATA / "sample.parquet", mem)
    from .learn import run as learned
    res = {"meko": meko.mode, "sample": json.loads((DATA / "sample.json").read_text()),
           "pattern_writes": mem.writes, "daily_syncs": mem.syncs, "replay_s": round(time.time() - t),
           "hand_set_weights": evaluate(rows), "learned": learned(rows, Path("models"))}
    print(json.dumps(res, indent=1, default=str))
    (DATA / "result.json").write_text(json.dumps(res, indent=1, default=str))


if __name__ == "__main__":
    main()
