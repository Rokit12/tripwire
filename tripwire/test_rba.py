"""The RBA replay, learned cut-offs and the Claude grey-zone reviewer, on small inputs (no 9 GB file needed)."""
from datetime import datetime, timedelta

import pytest

from mekokit import Meko, Settings

from .rba import PatternMemory, at_equal_friction, replay


def _meko(tmp_path):
    s = Settings()
    s.meko_mode, s.meko_api_key, s.anthropic_api_key, s.data_dir = "local", "", "", str(tmp_path)
    m = Meko(s)
    conv = m.call("conversation_create", agent_id="tripwire:analyst", datapack_id=m.dp(PatternMemory.DP), title="t")["id"]
    return m, conv


def test_pattern_round_trips_through_meko_text(tmp_path):
    m, conv = _meko(tmp_path)
    pm = PatternMemory(m, conv)
    pm.confirm({"ip": "10.1.2.3", "asn": 64512, "country": "RO", "ua": "Mozilla/5.0 (X11; Linux) Gecko Firefox/80"})
    pm.sync()
    assert pm.match({"ip": "10.1.2.3", "asn": 64512, "ua": "Mozilla/5.0 (X11; Linux) Gecko Firefox/80"}) == \
        {"pat_ip": True, "pat_asn_ua": True, "pat_ua": True, "pat_asn": True}


def test_pattern_only_usable_after_the_confirmation_delay(tmp_path):
    pl = pytest.importorskip("polars")
    t0 = datetime(2020, 7, 1, 12)
    rows = [  # a takeover, then the same attacker 1 hour later (too soon) and 2 days later (usable)
        {"ts": t0, "user": 1, "ip": "6.6.6.6", "country": "RO", "asn": 9, "ua": "evil", "browser": "b", "os": "o", "device": "d", "ok": True, "ato": True},
        {"ts": t0 + timedelta(hours=1), "user": 2, "ip": "6.6.6.6", "country": "RO", "asn": 9, "ua": "evil", "browser": "b", "os": "o", "device": "d", "ok": True, "ato": True},
        {"ts": t0 + timedelta(days=2), "user": 3, "ip": "6.6.6.6", "country": "RO", "asn": 9, "ua": "evil", "browser": "b", "os": "o", "device": "d", "ok": True, "ato": True},
    ]
    p = tmp_path / "s.parquet"
    pl.DataFrame(rows).write_parquet(p)
    m, conv = _meko(tmp_path)
    out = replay(p, PatternMemory(m, conv))
    assert [r["pat_ip"] for r in out] == [0, 0, 1]


def test_equal_friction_counts_ties_fairly():
    rows = [{"ato": False}] * 98 + [{"ato": True}] * 2
    # every login scores the same: challenging 10% of real users can only catch ~10% of takeovers
    assert at_equal_friction(rows, [1.0] * 100, (0.10,))["10%"] == pytest.approx(0.10, abs=0.02)
    # takeovers score above everyone: all caught at 1%
    assert at_equal_friction(rows, [0.0] * 98 + [1.0, 1.0], (0.01,))["1%"] == 1.0


def test_learned_cutoffs_trade_cost_explicitly():
    np = pytest.importorskip("numpy")
    pytest.importorskip("optuna")
    from .learn import choose_cutoffs, outcomes
    rng = np.random.default_rng(0)
    y = np.array([0] * 2000 + [1] * 20)
    s = np.concatenate([rng.uniform(0, 0.6, 2000), rng.uniform(0.5, 1.0, 20)])
    cut = choose_cutoffs(s, y)
    o = outcomes(s, y, cut)
    assert cut["step_up"] <= cut["block"]
    assert int(o["takeovers_stopped"].split("/")[0]) >= 15   # missing a takeover costs 100x a step-up


def test_reviewer_can_only_tighten_and_never_sees_ground_truth(tmp_path):
    from .app import build
    s = Settings()
    s.meko_mode, s.meko_api_key, s.anthropic_api_key, s.data_dir = "local", "", "", str(tmp_path)
    a = build(s, max_events=400)
    for step in ("playbook", "week1"):
        a.run(step)
    seen = []

    class FakeLLM:
        enabled, label, calls, fallbacks = True, "fake", 0, 0

        def complete(self, system, prompt, fallback, want_json=False, max_tokens=0):
            seen.append(prompt)
            from types import SimpleNamespace
            # a reviewer that wants to loosen everything: the code must refuse to loosen
            return SimpleNamespace(data={"verdict": "loosen", "reason": "x"}, model="fake", tokens_in=1, tokens_out=1)

    a.llm = FakeLLM()
    out = a.run("review")
    assert out["reviewed"] > 0 and out["tightened"] == 0           # unknown verdicts count as keep
    assert all('"label"' not in p and '"attack"' not in p for p in seen)
    before = {r["id"]: r["action"] for r in a.db.execute("SELECT id, action FROM decisions WHERE mode='meko'")}
    assert all(r["after"] == before[r["id"]] for r in a.db.execute("SELECT id, after FROM reviews"))
