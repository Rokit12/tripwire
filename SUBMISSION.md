# Tripwire · ContextCon submission

**Theme:** Theme 3 · Agentic fraud detection
**One line:** Remember the attacker: fraud agents share every risk signal and confirmed attack pattern through Meko, behind a passkey step-up a SIM swap can't bypass.
**Repository:** https://github.com/Rokit12/tripwire
**Demo video:** [docs/demo/tripwire.mp4](docs/demo/tripwire.mp4) (3:43)
**Pitch deck:** 14 slides (PDF uploaded with the submission)

## Problem
In an account takeover, each fraud agent sees only its own channel: a new device, a login from it, a support call to change the phone number. Each looks harmless alone. Attackers also come back with the same networks, phone ranges and scripts, but nothing remembers them. And the usual step-up, a code sent to the phone on file, goes to the attacker after a SIM swap.

## Solution
- Login, device, support and transaction agents write risk signals to a Meko datapack. At every sensitive action, a guardian agent reads every channel's signals plus confirmed attack patterns and decides allow, step-up or block, and says why.
- An analyst links confirmed incidents into attacker rings with **NetworkX** (shared networks, phones, payees) and saves one pattern per ring to a separate Meko datapack, never victim details.
- The step-up is a **passkey** with Face ID, Touch ID or a fingerprint on the customer's own device, verified with Duo Security's open-source **py_webauthn**. The biometric never leaves the device, a SIM swap can't move it, and a failed check becomes a Meko risk signal every agent reads.

## How it uses Meko
Two memory datapacks (risk signals; confirmed patterns), the account-takeover playbook as a knowledge base, one trace per decision (Explain and Replay from Meko), artifacts for each ring's graph, and separate datapacks so retrieval ranks patterns first.

## Third-party tools
NetworkX (attacker rings), py_webauthn (passkey step-up), Anthropic Claude (`claude-sonnet-5-5`) for plain-language explanations; FastAPI dashboard, Playwright (also runs the passkey test in Chromium), Piper TTS + ffmpeg (demo video).

## Results
- Live on hosted Meko, full stream of 2,037 events (Dec 1, 2026): takeovers caught in week 1, 8 → 10; money lost $14,119 → $0; week 2 stopped earlier, 3.2 → 4.3 attacker moves before the end; SIM-swaps blocked at their first support call; 0 legitimate customers blocked. Identical to the offline run.
- NetworkX found 2 attacker rings among 10 confirmed incidents.
- Passkey step-up (simulated from the same decisions): passkeys alone also stop all 10 takeovers each week, but later (2.5 moves early in week 1); Meko + passkey stops them earliest (3.6 and 4.3).
- The passkey ceremony is tested end to end in Chromium with its virtual authenticator: enrol, pass, refuse a failed biometric, refuse an attacker's device.
- Cost: about a dozen extra step-up checks for legitimate customers (≈0.8% of legit events), now a Face ID glance, never a block.

Logs for every live run are in `docs/live/`. The dashboard and tests also run fully offline on a local Meko stand-in.

## Run it
```bash
pip install -r requirements.txt && cp .env.example .env   # add MEKO_API_KEY, ANTHROPIC_API_KEY
uvicorn tripwire.server:app --port 8003                      # or: python -m tripwire.headless
```

## Known limits
- The event stream is synthetic, and the guardian's thresholds were tuned on it.
- Without sharing, week 2 also catches all 10 attacks; the gain there is stopping them earlier.
- The passkey check is tested with Chromium's virtual authenticator, not yet on a physical phone or on hosted Meko; deploying it needs HTTPS.
- Claude only explains decisions; the detection runs make no model calls.
