"""uvicorn tripwire.server:app --port 8003"""
import os
from pathlib import Path

from fastapi import HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from mekokit.web.server import make_app

from .app import build
from .passkeys import PasskeyError

core = build(max_events=int(os.getenv("TRIPWIRE_MAX_EVENTS", "0")) or None)
app = make_app(core)
PAGE = Path(__file__).parent / "web" / "passkey.html"


class Begin(BaseModel):
    account: str
    decision: str = ""


class Finish(BaseModel):
    challenge_id: str
    credential: dict
    device: str = ""
    net: str = ""


@app.get("/passkey")
def passkey_page():
    return FileResponse(PAGE)


@app.post("/api/passkey/register/begin")
def register_begin(b: Begin):
    return core.passkeys.begin_registration(b.account)


@app.post("/api/passkey/register/finish")
def register_finish(f: Finish):
    try:
        return core.passkeys.finish_registration(f.challenge_id, f.credential)
    except PasskeyError as ex:
        raise HTTPException(400, str(ex))


@app.post("/api/passkey/stepup/begin")
def stepup_begin(b: Begin):
    try:
        return core.passkeys.begin_stepup(b.account, b.decision)
    except PasskeyError as ex:
        raise HTTPException(400, str(ex))


@app.post("/api/passkey/stepup/finish")
def stepup_finish(f: Finish):
    try:
        res = core.passkeys.finish_stepup(f.challenge_id, f.credential)
    except PasskeyError as ex:
        raise HTTPException(400, str(ex))
    return core.passkey_outcome(res, f.device, f.net)


class Abandon(BaseModel):
    challenge_id: str
    reason: str = ""


@app.post("/api/passkey/stepup/abandon")
def stepup_abandon(a: Abandon):
    try:
        res = core.passkeys.abandon_stepup(a.challenge_id, a.reason)
    except PasskeyError as ex:
        raise HTTPException(400, str(ex))
    return core.passkey_outcome(res)


@app.get("/api/passkey/results")
def passkey_results():
    return core.passkeys.results()
