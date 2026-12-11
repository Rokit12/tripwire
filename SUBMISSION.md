# Tripwire · ContextCon submission

**Theme:** Theme 3 · Agentic fraud detection
**One line:** Remember the attacker: fraud agents share every risk signal and confirmed attack pattern through Meko, behind a passkey step-up a SIM swap can't bypass.
**Repository:** https://github.com/Rokit12/tripwire
**Live demo:** https://rokit12.github.io/tripwire/ (recorded run on hosted Meko with Claude; click the steps to replay it)
**Demo video:** [docs/demo/tripwire.mp4](docs/demo/tripwire.mp4) (3:25)
**Pitch deck:** 16 slides (PDF uploaded with the submission)

## Problem
In an account takeover, each fraud agent sees only its own channel: a new device, a login from it, a support call to change the phone number. Each looks harmless alone. Attackers also come back with the same networks, phone ranges and scripts, but nothing remembers them. And the usual step-up, a code sent to the phone on file, goes to the attacker after a SIM swap.

## Solution
- Login, device, support and transaction agents write risk signals to a Meko datapack. At every sensitive action, a guardian agent reads every channel's signals plus confirmed attack patterns and decides allow, step-up or block, and says why.
- An analyst links confirmed incidents into attacker rings with **NetworkX** (shared networks, phones, payees) and saves one pattern per ring to a separate Meko datapack, never victim details.
- Claude **reviews grey-zone decisions** (near a cut-off): it may only tighten them or flag them for an analyst, and never sees the ground truth.
- The step-up is a **passkey** with Face ID, Touch ID or a fingerprint on the customer's own device, verified with Duo Security's open-source **py_webauthn**. The biometric never leaves the device, a SIM swap can't move it, and a failed check becomes a Meko risk signal every agent reads.

## How it uses Meko
Two memory datapacks (risk signals; confirmed patterns), the account-takeover playbook as a knowledge base, one trace per decision (Explain and Replay from Meko), artifacts for each ring's graph, and separate datapacks so retrieval ranks patterns first.

## Third-party tools
NetworkX (attacker rings), py_webauthn (passkey step-up), the RBA login data set + Polars (third-party test), scikit-learn, Optuna and SHAP (learned, cost-chosen cut-offs), Anthropic Claude (`claude-sonnet-5-5`) for explanations and grey-zone review; FastAPI dashboard, Playwright (also runs the passkey test in Chromium), Piper TTS + ffmpeg (demo video).

## Results
- Live on hosted Meko, full stream of 2,037 events (Dec 1, 2026): takeovers caught in week 1, 8 → 10; money lost $14,119 → $0; week 2 stopped earlier, 3.2 → 4.3 attacker moves before the end; SIM-swaps blocked at their first support call; 0 legitimate customers blocked. Identical to the offline run.
- NetworkX found 2 attacker rings among 10 confirmed incidents.
- Passkey step-up (simulated from the same decisions): passkeys alone also stop all 10 takeovers each week, but later (2.5 moves early in week 1); Meko + passkey stops them earliest (3.6 and 4.3).
- The passkey ceremony is tested end to end in Chromium with its virtual authenticator: enrol, pass, refuse a failed biometric, refuse an attacker's device.
- **Third-party test** (RBA login data set: 31M logins from a Norwegian sign-on service, 141 takeovers labelled by its incident response team; hosted Meko, Dec 3): with confirmed-takeover patterns from Meko, the login agent caught 73.8% of test-period takeovers at 1% of real logins challenged, against 61.9% alone (gain +1.4 to +21.2 points, 95% interval), and 80.2% against 65.0% at 5%. Models fitted on earlier months only, frozen, compared at equal friction.
- **Learned cut-offs** (scikit-learn + Optuna against a stated cost): with Meko, 42/65 takeovers stopped with 0.33% of real logins stepped up and 38 blocked, against 40/65, 0.6% and 301 alone.
- **Claude grey-zone review** (100 decisions): tightened 44, all of them attack moves, none on a real customer; attacks stopped earlier (3.4 → 3.8 and 4.3 → 4.6 moves) with no extra checks on customers.
- Cost: about a dozen extra step-up checks for legitimate customers (≈0.8% of legit events), now a Face ID glance, never a block.

Logs for every live run are in `docs/live/`. The dashboard and tests also run fully offline on a local Meko stand-in.

## Run it
```bash
pip install -r requirements.txt && cp .env.example .env   # add MEKO_API_KEY, ANTHROPIC_API_KEY
uvicorn tripwire.server:app --port 8003                      # or: python -m tripwire.headless
```

## Known limits
- The simulator's event stream is synthetic and its guardian is rule-based (its 20 planted attacks are too few to learn cut-offs from); learned cut-offs are shown on the RBA replay.
- The RBA values are artificial (synthesized from real logins), and its test period has 65 takeovers, so the gain's interval is wide.
- The Claude review is one run, on the synthetic stream.
- The passkey check is tested with Chromium's virtual authenticator, not yet on a physical phone or on hosted Meko; deploying it needs HTTPS.
