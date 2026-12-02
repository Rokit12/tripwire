"""uvicorn tripwire.server:app --port 8003"""
import os

from mekokit.web.server import make_app

from .app import build

core = build(max_events=int(os.getenv("TRIPWIRE_MAX_EVENTS", "0")) or None)
app = make_app(core)
