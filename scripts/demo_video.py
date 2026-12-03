"""Record a narrated, captioned demo video of the dashboard: docs/demo/<app>.mp4

    python scripts/demo_video.py              # local Meko stand-in, no model (fast, reproducible)
    python scripts/demo_video.py --live       # uses MEKO_* / ANTHROPIC_API_KEY from your environment

The script reads docs/demo/narration.json, starts the dashboard, clicks each numbered
step in a headless Chromium that records the screen (playwright), speaks each scene's
narration (Piper neural voice when PIPER_VOICE points at an .onnx voice, otherwise
espeak-ng), then lays the narration and burnt-in captions over the recording with ffmpeg.
Each scene lasts as long as its narration or its step, whichever is longer.

Needs: playwright + chromium, ffmpeg, and piper-tts or espeak-ng.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import wave
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "docs" / "demo"
W, H = 1280, 800


def call(url: str, method: str = "GET"):
    req = urllib.request.Request(url, method=method, data=b'{"payload": {}}' if method == "POST" else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.loads(r.read())


def speak(text: str, out: Path) -> float:
    voice = os.getenv("PIPER_VOICE", "")
    if voice and Path(voice).exists():
        subprocess.run([sys.executable, "-m", "piper", "-m", voice, "-f", str(out), "--length-scale", "1.0",
                        "--sentence-silence", "0.25"], input=text.encode(), check=True, capture_output=True)
    elif shutil.which("espeak-ng"):
        subprocess.run(["espeak-ng", "-v", "en-us", "-s", "160", "-w", str(out), text], check=True)
    else:
        raise SystemExit("install piper-tts (and set PIPER_VOICE) or espeak-ng for narration")
    with wave.open(str(out)) as w:
        return w.getnframes() / w.getframerate()


def srt_time(t: float) -> str:
    ms = int(round(t * 1000))
    return f"{ms // 3600000:02}:{ms // 60000 % 60:02}:{ms // 1000 % 60:02},{ms % 1000:03}"


def chunks(text: str, words: int = 14) -> list[str]:
    """Caption lines: one sentence each, long sentences split into even parts."""
    import math
    import re
    out = []
    for sent in re.split(r"(?<=[.!?])\s+", text.strip()):
        w = sent.split()
        n = max(1, math.ceil(len(w) / words))
        size = math.ceil(len(w) / n)
        out += [" ".join(w[i:i + size]) for i in range(0, len(w), size)]
    return out or [""]


CARD_JS = """([title, lines]) => {
  let c = document.getElementById('demo-card');
  if (!c) { c = document.createElement('div'); c.id = 'demo-card'; document.body.appendChild(c); }
  c.style.cssText = 'position:fixed;inset:0;z-index:9999;display:flex;flex-direction:column;justify-content:center;' +
    'align-items:flex-start;padding:0 110px;background:rgba(10,14,22,.96);color:#e8edf6;font:400 26px/1.45 system-ui,sans-serif';
  c.innerHTML = `<div style="font:700 54px/1.15 system-ui;margin-bottom:26px;color:#fff">${title}</div>` +
    lines.map(l => `<div style="margin:6px 0">${l}</div>`).join('');
}"""
UNCARD_JS = "() => { const c = document.getElementById('demo-card'); if (c) c.remove(); }"

# A terminal window for transcript excerpts. Line prefixes: "$ " command, "+ " good, "! " bad,
# "* " highlight, "# " dim comment; anything else plain. Lines appear one after another.
TERM_JS = """([title, lines, step]) => {
  let c = document.getElementById('demo-card');
  if (!c) { c = document.createElement('div'); c.id = 'demo-card'; document.body.appendChild(c); }
  c.style.cssText = 'position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;' +
    'background:#0a0e16;font:400 21px/1.55 "DejaVu Sans Mono",monospace';
  const esc = t => t.replace(/&/g,'&amp;').replace(/</g,'&lt;');
  const col = {'$ ':'#e8edf6','+ ':'#7fd18b','! ':'#ff8a7a','* ':'#f2a65a','# ':'#7d8aa3'};
  const rows = lines.map((l, i) => {
    const k = l.slice(0, 2), c2 = col[k] || '#c9d3e3', body = col[k] && k !== '$ ' ? l.slice(2) : l;
    return `<div style="color:${c2};opacity:0;animation:tl .25s ${i * step}ms forwards;white-space:pre-wrap">${esc(body) || '&nbsp;'}</div>`;
  }).join('');
  c.innerHTML = `<style>@keyframes tl{to{opacity:1}}</style>
   <div style="width:1140px;background:#121a28;border:1px solid #26324a;border-radius:12px;overflow:hidden;box-shadow:0 20px 60px #0008">
    <div style="padding:12px 18px;background:#1a2436;color:#9fb0cc;font:600 17px system-ui,sans-serif;display:flex;gap:8px;align-items:center">
     <span style="width:12px;height:12px;border-radius:50%;background:#ff6b5e"></span><span style="width:12px;height:12px;border-radius:50%;background:#f5bf4f"></span><span style="width:12px;height:12px;border-radius:50%;background:#5ccb5f"></span>
     <span style="margin-left:14px">${esc(title)}</span></div>
    <div style="padding:24px 30px 30px">${rows}</div></div>`;
}"""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="use hosted Meko and the model from your environment")
    ap.add_argument("--port", type=int, default=8790)
    args = ap.parse_args()

    spec = json.loads((DEMO / "narration.json").read_text())
    app = spec["app"]
    work = Path(tempfile.mkdtemp(prefix=f"demo-{app}-"))
    env = {**os.environ, "PYTHONPATH": str(ROOT), "DATA_DIR": str(work / "data")}
    if not args.live:
        env.update(MEKO_MODE="local", MEKO_API_KEY="", ANTHROPIC_API_KEY="")
    # WebAuthn (passkey scenes) needs the page origin the server expects: localhost, not 127.0.0.1
    env[f"{app.upper()}_ORIGIN"] = f"http://localhost:{args.port}"

    # 1. narration first, so every scene knows how long it must last
    scenes = spec["scenes"]
    for i, sc in enumerate(scenes):
        sc["wav"] = work / f"s{i:02}.wav"
        sc["dur"] = speak(sc["say"], sc["wav"])

    srv = subprocess.Popen([sys.executable, "-m", "uvicorn", f"{app}.server:app", "--port", str(args.port)],
                           cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://localhost:{args.port}"
    try:
        for _ in range(240):
            try:
                call(f"{base}/api/meta")
                break
            except OSError:
                time.sleep(0.5)
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            b = p.chromium.launch()
            ctx = b.new_context(viewport={"width": W, "height": H}, record_video_dir=str(work / "rec"),
                                record_video_size={"width": W, "height": H})
            page = ctx.new_page()
            t0 = time.monotonic()
            sc_state: dict = {}
            page.goto(base)
            page.wait_for_timeout(800)
            for sc in scenes:
                sc["start"] = time.monotonic() - t0
                kind = sc.get("do", "none")
                if kind == "card":
                    page.evaluate(CARD_JS, [sc["title"], sc.get("lines", [])])
                elif kind == "term":
                    step_ms = int(min(900, max(150, sc["dur"] * 600 / max(1, len(sc["lines"])))))
                    page.evaluate(TERM_JS, [sc["title"], sc["lines"], step_ms])
                else:
                    page.evaluate(UNCARD_JS)
                if kind == "step":
                    page.click(f'[data-act="{sc["step"]}"]')
                    page.wait_for_timeout(600)
                    while call(f"{base}/api/state")["status"]["state"] != "idle":
                        page.wait_for_timeout(500)
                    st = call(f"{base}/api/state")["status"]
                    if st.get("error"):
                        raise RuntimeError(f"{sc['step']}: {st['error']}")
                elif kind == "item":
                    items = call(f"{base}/api/items")
                    pick = next((i["id"] for i in items if sc["match"].lower() in json.dumps(i).lower()), None)
                    if pick:
                        page.evaluate("id => openItem(id)", pick)
                        page.wait_for_timeout(900)
                        if sc.get("click"):
                            page.click(f'[data-ia="{sc["click"]}"]')
                elif kind == "passkey":
                    # a real WebAuthn ceremony; Chromium's virtual authenticator stands in for Face ID / Touch ID
                    if "pk" not in sc_state:
                        cdp = page.context.new_cdp_session(page)
                        cdp.send("WebAuthn.enable")
                        aid = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
                            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
                            "hasUserVerification": True, "isUserVerified": True,
                            "automaticPresenceSimulation": True}})["authenticatorId"]
                        sc_state["pk"] = (cdp, aid)
                    cdp, aid = sc_state["pk"]
                    page.goto(f"{base}/passkey?account={sc['account']}&decision={sc.get('decision', '')}")
                    page.wait_for_timeout(1200)
                    if sc["phase"] == "customer":
                        page.click("#enrol")
                        page.wait_for_function("document.getElementById('status').className === 'ok'", timeout=15000)
                        page.wait_for_timeout(int(sc["dur"] * 400))
                        page.click("#verify")
                        page.wait_for_function("document.getElementById('status').className === 'ok'", timeout=15000)
                    else:  # the attacker's phone: no passkey for this account on it
                        cdp.send("WebAuthn.clearCredentials", {"authenticatorId": aid})
                        page.wait_for_timeout(int(sc["dur"] * 300))
                        page.click("#verify")
                        page.wait_for_function("document.getElementById('status').className === 'bad'", timeout=15000)
                elif kind == "scroll":
                    page.evaluate(f"window.scrollTo({{top: {sc.get('y', 0)}, behavior: 'smooth'}})")
                remaining = sc["dur"] + 0.7 - (time.monotonic() - t0 - sc["start"])
                if remaining > 0:
                    page.wait_for_timeout(int(remaining * 1000))
                sc["end"] = time.monotonic() - t0
            page.wait_for_timeout(500)
            total = time.monotonic() - t0
            ctx.close()
            b.close()
        raw = next((work / "rec").glob("*.webm"))
    finally:
        srv.terminate()

    # 2. captions + narration track
    srt, n = [], 1
    for sc in scenes:
        parts = chunks(sc["say"])
        per_word = sc["dur"] / max(1, sum(len(x.split()) for x in parts))
        t = sc["start"]
        for part in parts:
            end = t + len(part.split()) * per_word
            srt.append(f"{n}\n{srt_time(t)} --> {srt_time(end)}\n{part}\n")
            t, n = end, n + 1
    (work / "captions.srt").write_text("\n".join(srt))
    inputs, delays = [], []
    for i, sc in enumerate(scenes):
        inputs += ["-i", str(sc["wav"])]
        ms = int(sc["start"] * 1000)
        delays.append(f"[{i + 1}:a]adelay={ms}|{ms},aresample=44100[a{i}]")
    mix = ";".join(delays) + ";" + "".join(f"[a{i}]" for i in range(len(scenes))) + \
        f"amix=inputs={len(scenes)}:normalize=0[aout]"
    style = "FontName=DejaVu Sans,FontSize=18,PrimaryColour=&H00FFFFFF,BackColour=&H99000000,BorderStyle=4,Outline=0,MarginV=22"
    DEMO.mkdir(parents=True, exist_ok=True)
    out = DEMO / f"{app}.mp4"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(raw), *inputs,
                    "-filter_complex", f"[0:v]subtitles={work / 'captions.srt'}:force_style='{style}'[v];{mix}",
                    "-map", "[v]", "-map", "[aout]", "-c:v", "libx264", "-preset", "veryfast", "-crf", "26",
                    "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "96k", "-t", f"{total:.2f}",
                    "-movflags", "+faststart", str(out)], check=True)
    shutil.copy(work / "captions.srt", DEMO / f"{app}.srt")
    print(f"{out.relative_to(ROOT)}  {total:.0f}s  {out.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
