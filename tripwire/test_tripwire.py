import json

import pytest

from mekokit import Settings

from .agents import PAT, SIG
from .app import build
from .stream import build as stream


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    s = Settings()
    s.meko_mode, s.meko_api_key, s.anthropic_api_key, s.data_dir = "local", "", "", str(tmp_path_factory.mktemp("t"))
    a = build(s)
    for step in ("playbook", "week1", "analyst", "week2", "baseline"):
        a.run(step)
    return a


def vals(app, label):
    return next(m["values"] for m in app.metrics() if m.get("label") == label)


def test_stream_matches_brief():
    ev = stream()
    assert 1500 <= len(ev) <= 2500
    assert {e["channel"] for e in ev} == {"login", "device", "support", "transaction"}
    assert len({e["attack"] for e in ev if e["attack"]}) == 20


def test_shared_memory_beats_agents_alone(app):
    lost = vals(app, "Money lost")
    assert lost["Meko · wk1"] == 0 and lost["Meko · wk2"] == 0 and lost["No sharing · wk1"] > 0
    early = vals(app, "Avg steps early")
    assert early["Meko · wk2"] > early["No sharing · wk2"]
    assert all(v == 0 for v in vals(app, "Legit blocks").values())


def test_week2_blocked_by_remembered_pattern(app):
    rows = app.db.execute("SELECT data FROM decisions WHERE mode='meko' AND week=2 AND action='block'").fetchall()
    assert any(json.loads(r["data"]).get("patterns") for r in rows)


def test_signals_and_patterns_in_separate_datapacks(app):
    sigs = app.meko.memory_get_all(SIG)
    pats = app.meko.memory_get_all(PAT)
    assert sigs and all("CONFIRMED ATTACK PATTERN" not in m["memory"] for m in sigs)
    assert pats and all(m["memory"].startswith("CONFIRMED ATTACK PATTERN") for m in pats if m["agent_id"] == "tripwire:analyst")


def test_walkthrough_and_replay_from_meko(app):
    row = app.db.execute("SELECT id FROM decisions WHERE mode='meko' AND week=2 AND action='block' LIMIT 1").fetchone()
    text = app.explain(row["id"])
    assert "Why this outcome" in text and "guardian" in text
    r = app.replay(row["id"])
    assert r["source"] == "meko" and r["reproduced"]


def test_scoreboard_survives_restart(app):
    fresh = build(app.ctx.s)  # new process, same data: metrics come from stored decisions
    assert vals(fresh, "Money lost") == vals(app, "Money lost")
    assert vals(fresh, "Caught before takeover")["Meko · wk2"] == 10


def test_attack_rings_join_incidents_through_shared_infrastructure():
    from .app import attack_rings
    rings = attack_rings({"a": ["net:1", "payee:X"], "b": ["payee:X", "phone:9"], "c": ["phone:9", "script:new_sim"],
                          "d": ["net:7", "script:new_sim"], "e": []})
    assert [r["incidents"] for r in rings] == [["a", "b", "c"], ["d"]]  # a-b via payee, b-c via phone; script links nothing
    assert rings[0]["links"] == ["payee:X", "phone:9"] and "script:new_sim" in rings[0]["infrastructure"]
