"""Passkey step-up: a real WebAuthn ceremony in Chromium (its built-in virtual authenticator stands in for
Face ID / Touch ID), verified by py_webauthn on the server, plus the failure paths and the Meko signal."""
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from mekokit import Settings

from .agents import SIG
from .app import build

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def small(tmp_path_factory):
    s = Settings()
    s.meko_mode, s.meko_api_key, s.anthropic_api_key, s.data_dir = "local", "", "", str(tmp_path_factory.mktemp("pk"))
    return build(s, max_events=200)


def test_passkey_columns_never_bypassed_and_catch_earliest():
    s = Settings()
    s.meko_mode, s.meko_api_key, s.anthropic_api_key = "local", "", ""
    s.data_dir = str(Path(os.getenv("TMPDIR", "/tmp")) / f"pkm{time.time_ns()}")
    a = build(s)
    for step in ("playbook", "week1", "analyst", "week2", "baseline"):
        a.run(step)
    assert not any("Passkey only · wk1" in (x.get("values") or {}) for x in a.metrics())  # optional step not run yet
    a.run("passkey")
    m = {x["label"]: x["values"] for x in a.metrics() if x.get("label")}
    for wk in ("wk1", "wk2"):
        assert m["Takeovers completed"][f"Meko + passkey · {wk}"] == 0
        assert m["Takeovers completed"][f"Passkey only · {wk}"] == 0
        # passkeys change no decision, so legitimate friction is identical
        assert m["Legit step-ups"][f"Meko + passkey · {wk}"] == m["Legit step-ups"][f"Meko · {wk}"]
        # Meko stops attacks at least as early as passkeys alone
        assert m["Avg steps early"][f"Meko + passkey · {wk}"] >= m["Avg steps early"][f"Passkey only · {wk}"]
    assert m["Avg steps early"]["Meko + passkey · wk1"] >= m["Avg steps early"]["Meko · wk1"]


def test_unenrolled_credential_fails_and_becomes_a_meko_risk_signal(small):
    pk = small.passkeys
    with pytest.raises(Exception):
        pk.begin_stepup("acct_nobody")                      # nothing enrolled: no challenge at all
    small.db.execute("INSERT OR REPLACE INTO passkeys VALUES('acct_0007','Y3JlZC1yZWFs','x',0,'[]',0)")
    ch = pk.begin_stepup("acct_0007", "ev-test")
    res = pk.finish_stepup(ch["challenge_id"], {"id": "YXR0YWNrZXItZGV2aWNl", "response": {}})
    assert not res["ok"] and "not enrolled" in res["reason"]
    out = small.passkey_outcome(res, device="fp_attacker", net="102.89.34")
    assert out["signal_id"]
    e = {"account": "acct_0007", "ts": time.time() + 1}
    sigs = small.bus.read(small.scopes["guardian"], e, small.tracer.case("t", "t"))
    assert any("[auth]" in s["memory"] and "passkey step-up failed" in s["memory"] for s in sigs)
    with pytest.raises(Exception):
        pk.finish_stepup(ch["challenge_id"], {"id": "Y3JlZC1yZWFs"})  # challenges are single use


def _free_port() -> int:
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        return so.getsockname()[1]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    pytest.importorskip("playwright.sync_api")
    port = _free_port()
    env = {**os.environ, "PYTHONPATH": str(ROOT), "MEKO_MODE": "local", "MEKO_API_KEY": "", "ANTHROPIC_API_KEY": "",
           "DATA_DIR": str(tmp_path_factory.mktemp("srv")), "TRIPWIRE_MAX_EVENTS": "200",
           "TRIPWIRE_ORIGIN": f"http://localhost:{port}"}
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "tripwire.server:app", "--port", str(port)], cwd=ROOT, env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://localhost:{port}"
    for _ in range(120):
        try:
            urllib.request.urlopen(base + "/api/meta", timeout=2)
            break
        except OSError:
            time.sleep(0.5)
    yield base
    p.terminate()


def _browser_with_authenticator(pw, user_verified: bool):
    b = pw.chromium.launch()
    page = b.new_page()
    cdp = page.context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    auth = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
        "hasUserVerification": True, "isUserVerified": user_verified, "automaticPresenceSimulation": True}})
    return b, page, cdp, auth["authenticatorId"]


def _status(page) -> str:
    page.wait_for_function("document.getElementById('status').className !== 'info'", timeout=15000)
    return page.eval_on_selector("#status", "e => e.className + ': ' + e.textContent")


def test_real_webauthn_ceremony_in_chromium(server):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        # the customer's own device: enrol a passkey, then pass the step-up with "Face ID"
        b, page, cdp, aid = _browser_with_authenticator(pw, user_verified=True)
        page.goto(server + "/passkey?account=acct_0032&decision=ev00116")
        page.click("#enrol")
        assert _status(page).startswith("ok"), _status(page)
        page.click("#verify")
        assert _status(page).startswith("ok"), _status(page)
        # the same passkey, but the biometric check fails: refused
        cdp.send("WebAuthn.setUserVerified", {"authenticatorId": aid, "isUserVerified": False})
        page.click("#verify")
        assert _status(page).startswith("bad")
        b.close()
        # an attacker's device after a SIM swap: it has no passkey for this account
        b2, page2, _, _ = _browser_with_authenticator(pw, user_verified=True)
        page2.goto(server + "/passkey?account=acct_0032&decision=ev00117")
        page2.click("#verify")
        assert _status(page2).startswith("bad")
        b2.close()
    import json
    results = json.loads(urllib.request.urlopen(server + "/api/passkey/results").read())
    assert any(r["ok"] and r["user_verified"] and r["decision"] == "ev00116" for r in results)
    # the attacker's attempt reached the server as a failed step-up (and so as a Meko risk signal)
    assert any(not r["ok"] and r["decision"] == "ev00117" for r in results)
