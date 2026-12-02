# Tripwire · ContextCon submission

**Theme:** Theme 3 · Agentic fraud detection
**One line:** Account takeover leaves a trail across accounts; Tripwire's agents share it through Meko.
**Repository:** https://github.com/<your-account>/tripwire
**Demo video:** [docs/demo/tripwire.mp4](docs/demo/tripwire.mp4)

## Problem
Each fraud agent sees one account. Attackers reuse devices, networks and scripts across many victims, but nothing connects them in time.

## Solution
Agents score a streaming event feed against the playbook. An analyst confirms incidents; NetworkX links them into attacker rings by shared devices and networks, and the confirmed patterns are saved to Meko. In week 2, every agent checks those patterns and blocks the same groups earlier.

## How it uses Meko
knowledge base for the playbook, shared confirmed-pattern memories, artifacts (ring graph), conversations per decision with plain-language explanations.

## Third-party tools
NetworkX (ring detection), Claude for analyst explanations; Anthropic Claude (`claude-sonnet-5-5`), FastAPI dashboard, Playwright, Piper TTS + ffmpeg (demo video).

## Results
- Live with Claude: 2 attacker rings found; 10/10 takeovers caught both weeks; $0 lost
- Week 2 caught 4.3 steps earlier than week 1
- Walkthroughs regenerated from live traces

Logs for every live run are in `docs/live/`. The dashboard and tests also run fully offline on a local Meko stand-in.

## Run it
```bash
pip install -r requirements.txt && cp .env.example .env   # add MEKO_API_KEY, ANTHROPIC_API_KEY
uvicorn tripwire.server:app --port 8000                      # or: python -m tripwire.headless
```

## Known limits
Synthetic event stream.
