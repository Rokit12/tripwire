# Tripwire: remember the attacker

**Theme 3 · Agentic fraud detection.** ~2,000 synthetic events over 14 days across login, device, support and transaction channels for 400 customers, with 20 planted account-takeover attempts from three groups (proxy "vipers", SIM-swappers, credential stuffers). Week 2 brings the same groups back with new victims and devices, reusing infrastructure.

**Key tools:** **NetworkX** (links incidents into attacker rings by shared devices and networks) · **py_webauthn** (passkey step-up: Face ID, Touch ID or fingerprint on the customer's own device, which a SIM swap can't move) · **RBA login data set** + **Polars** (tested on 31M third-party logins) · **scikit-learn**, **Optuna**, **SHAP** (learned, cost-chosen cut-offs with per-decision explanations) · **Claude** as a grey-zone reviewer that may only tighten.

**Live demo:** [rokit12.github.io/tripwire/](https://rokit12.github.io/tripwire/). It's a recorded run on hosted Meko with Claude: click the numbered steps to replay what the agents did, and open any item to see its Meko decision trace. To run it live, follow [Setup](#setup).

## Contents

1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Results](#results-offline)
4. [Retrieval quality and Meko self-learning](#retrieval-quality-and-meko-self-learning)
5. [Live with Claude on hosted Meko](#live-with-claude-on-hosted-meko)
6. [Demo video](#demo-video)
7. [Run](#run)
8. [Setup](#setup)
9. [Attacker rings with NetworkX](#attacker-rings-with-networkx)
10. [Passkey step-up (Face ID, Touch ID) with py_webauthn](#passkey-step-up-face-id-touch-id-with-py_webauthn)
11. [Tested on third-party data: the RBA login data set](#tested-on-third-party-data-the-rba-login-data-set)
12. [Learned cut-offs instead of hand-set thresholds](#learned-cut-offs-instead-of-hand-set-thresholds)
13. [Claude as a grey-zone reviewer, measured](#claude-as-a-grey-zone-reviewer-measured)
14. [How it's built](#how-its-built)
15. [Models](#models)
16. [What running on hosted Meko taught us](#what-running-on-hosted-meko-taught-us)
17. [Meko plan limits](#meko-plan-limits)
18. [Notes](#notes)

## Overview

![Tripwire](docs/screenshots/tripwire.png)

| Agent | Role |
|---|---|
| login / device / support / transaction agents | see only their own channel; write `RISK SIGNAL`s to `tripwire-signals` |
| guardian | at each sensitive action reads every channel's signals + `CONFIRMED ATTACK PATTERN`s from `tripwire-patterns`, decides **allow / step-up / block**, explains why |
| analyst | turns confirmed incidents into patterns (attacker networks, mule payees, phone ranges, support scripts), never victim details |
| reviewer | Claude re-reads grey-zone decisions (within 0.15 of a cut-off) and may only tighten them or flag them for an analyst |
| auth | runs the guardian's step-ups as passkey checks (Face ID / Touch ID via WebAuthn); a failed check becomes a `RISK SIGNAL [auth]` in `tripwire-signals` |

Raw signals and confirmed patterns are in **separate datapacks**; only signals and patterns are saved as memories. The ATO playbook is in the patterns KB. A step-up after the attacker has hijacked recovery (phone, 2FA, password) is bypassed, as in real takeovers.

## Architecture

```mermaid
flowchart LR
  subgraph Channel agents
    L[Login] & D[Device] & S[Support] & X[Transaction]
  end
  L & D & S & X -->|RISK SIGNAL| SIG[(tripwire-signals)]
  G[Guardian] -->|reads all channels| SIG
  G -->|context_search| PAT[(tripwire-patterns<br/>confirmed patterns + playbook KB)]
  G --> DEC{allow / step-up / block}
  DEC -->|step-up| PK[Passkey check<br/>py_webauthn, Face ID]
  PK -->|failed| SIG
  DEC -->|near a cut-off| RV[Claude reviewer<br/>may only tighten]
  INC[Confirmed incidents] --> AN[Analyst<br/>NetworkX rings]
  AN -->|one pattern per ring| PAT
  DEC -.->|trace| TR[(tripwire-traces)]
  SL[Meko self-learning] -.->|weak searches → context notes| PAT
```

Solid arrows are what agents read and write in Meko; dotted ones are traces and the self-learning loop.

## Results (offline)

| | No sharing wk1 | No sharing wk2 | Meko wk1 | Meko wk2 |
|---|---:|---:|---:|---:|
| Takeover attempts | 10 | 10 | 10 | 10 |
| Caught before takeover | 8 | 10 | **10** | **10** |
| Money lost | $14,119 | $0 | **$0** | **$0** |
| Avg steps early | 3.1 | 3.2 | 3.4 | **4.3** |
| Legit step-ups | 0 | 3 | 6 | 9 |
| Legit blocks | 0 | 0 | 0 | 0 |

**With passkey step-ups** (same decisions; see [Passkey step-up](#passkey-step-up-face-id-touch-id-with-py_webauthn)):

| | Passkey only wk1 | Passkey only wk2 | Meko + passkey wk1 | Meko + passkey wk2 |
|---|---:|---:|---:|---:|
| Caught before takeover | 10 | 10 | **10** | **10** |
| Money lost | $0 | $0 | **$0** | **$0** |
| Avg steps early | 2.5 | 3.2 | **3.6** | **4.3** |
| Legit step-ups (now a Face ID glance) | 0 | 3 | 6 | 9 |
| Legit blocks | 0 | 0 | 0 | 0 |

Passkeys alone also stop the two week-1 takeovers that succeed without sharing, but late (2.5 moves before the end). With Meko they are stopped earliest. The passkey is the safety net that can't be bypassed; Meko is what stops attacks sooner.

Trade-off, stated plainly: sharing adds about a dozen step-up checks for legitimate customers on new devices (≈0.8% of legit events), never a block, in exchange for stopping every takeover earlier. Week-2 SIM-swap attempts are blocked at their very first support call by a remembered pattern.

**Live on hosted Meko, full stream** (Standard tier, Nov 28, 2026, [log](docs/live/tripwire-live-2026-11-28.log)): all 2,037 events, signals and patterns in their own datapacks. **Every number in the table above matched exactly**, including week 2 caught 4.3 steps early with SIM-swap calls blocked by the remembered pattern. The run took 12 minutes and made about 1,700 Meko calls.

Earlier live run (400 events, all 20 attacks; signals and patterns mapped onto one shared datapack because the account could not create more): no sharing loses $14,119, with Meko $0, every attack caught before takeover, 0 legit blocks. Week 2 was caught 3.9 steps early instead of 4.3 because, in a shared datapack, confirmed patterns ranked 12th and 22nd behind risk signals with the same indicators, so week-2 SIM-swap calls were stepped up rather than blocked. That is the brief's reason for separate datapacks, measured; the guardian now searches deeper when the two share one.

Three decisions explained from their Meko traces: [WALKTHROUGHS.md](WALKTHROUGHS.md) (`python -m tripwire.walkthroughs`). Every decision has **Explain this decision** and **Replay from Meko trace** in the UI.

## Retrieval quality and Meko self-learning

Every repo ships `mekokit/learning.py`, which uses Meko's self-learning tools on the hosted service. It runs in five steps:

1. `selflearning_query_log` lists the agents' searches that Meko rated low or mid.
2. For each one, Claude checks whether any stored memory or knowledge document answers it.
3. If one does, the loop adds a `CONTEXT NOTE` memory that pairs the question with that answer word for word.
4. `selflearning_verify` asks Meko to replay the original search and say whether its score went up.
5. Eight held-out probes (`tripwire/probes.py`) score retrieval before and after, with hit@1, hit@3 and MRR. If those probes get worse, the loop deletes its own notes.

Run on hosted Meko, 2026-12-04 ([json](docs/live/selflearning-cloud-2026-12-04.json)):

| Probes (held out) | hit@1 | hit@3 | MRR |
|---|---:|---:|---:|
| Before · as agents ask today | 62% | 100% | 0.81 |
| Before · as a plain question | 62% | 100% | 0.81 |
| After loop · as agents ask today | 62% | 100% | 0.81 |
| After loop · as a plain question | 62% | 100% | 0.81 |

| Datapack (Meko's replay of real agent searches) | Weak searches | Note added | Score up | Mean score gain | Band up | Reached high |
|---|---:|---:|---:|---:|---:|---:|
| tripwire-patterns | 8 | 0 | 0 | – | 0 | 0 |

Claude found no stored answer for any of the 8 weak searches, so the loop added nothing. These searches look for attack patterns that are not in the datapack yet. That is a gap in the content, not in the ranking.

Run it yourself: `MEKO_MODE=cloud python -m mekokit.learning tripwire`. Use `--seed` for the local stand-in.

## Live with Claude on hosted Meko

Nov 29, 2026: hosted Meko (Standard tier) with `claude-sonnet-5-5` configured, [log](docs/live/tripwire-live-claude-2026-11-29.log). The detection run itself makes no model calls (the log shows `0 model calls`), because the guardian's decisions are deterministic; Claude writes the plain-language explanations, on demand in the dashboard and in the walkthroughs, and reviews grey-zone decisions as a separate, measured step (see [Claude as a grey-zone reviewer](#claude-as-a-grey-zone-reviewer-measured)).

Same detection results as every earlier run: 10/10 attacks caught before takeover each week with Meko, against 8 and 10 without; week 2 caught 4.3 steps early. The three walkthroughs in [WALKTHROUGHS.md](tripwire/WALKTHROUGHS.md) were regenerated from this run's live traces and now open with the model's plain-language explanation of each decision.

**Dec 1 rerun with the NetworkX ring analyst** ([log](docs/live/tripwire-live-claude-2026-12-01.log)): the graph found the same 2 attacker rings among 10 confirmed incidents on hosted Meko; detection identical (10/10 both weeks, $0 lost, week 2 caught 4.3 steps early).

## Demo video
[docs/demo/tripwire.mp4](docs/demo/tripwire.mp4): 3:25, narrated and captioned, including the passkey step-up, the third-party test and Claude's review. Regenerate it with:
```bash
python scripts/demo_video.py          # add --live to record against hosted Meko and the model
```
Needs ffmpeg, playwright's Chromium, and Piper (`pip install piper-tts`, set `PIPER_VOICE` to an .onnx voice) or espeak-ng.

## Run
```bash
uvicorn tripwire.server:app --port 8003     # TRIPWIRE_MAX_EVENTS=600 for a smaller live run
python -m tripwire.headless [--events 600]
```

To record a run as a static demo page (this is how the live demo was made):

```bash
MEKO_MODE=cloud python -m mekokit.snapshot tripwire playbook week1 analyst week2 baseline passkey review --sleep-before week2 --out demo-site
```

## Setup

```bash
pip install -r requirements.txt
python -m pytest -q                              # no keys needed
uvicorn tripwire.server:app --port 8003         # dashboard at http://localhost:8003
python -m tripwire.headless                        # or headless, printing the metrics
```

Open the dashboard, press the numbered steps left to right, then click any item. The timeline shows every agent step (retrievals, memory writes, access denials, tool calls) with timing and tokens. **Replay from Meko trace** re-runs the decision from the trace stored in Meko, and **Raw Meko trace** shows `conversation_get`.

**Connect real Meko.** `cp .env.example .env` and set `MEKO_API_KEY` (from your Meko account → API keys). The app then uses hosted Meko and creates its datapacks on first use. `ANTHROPIC_API_KEY` is optional: with it, agents that write text use Claude and real token usage is recorded. `DATABASE_URL` (YugabyteDB/Postgres, see `docker-compose.yml`) is optional for the app's own tables; SQLite otherwise. On a Free-tier account that can't create more datapacks, map them onto an existing one: `MEKO_DATAPACK_MAP="*=meko_default_datapack"`.

## Attacker rings with NetworkX

The analyst doesn't treat confirmed incidents one by one. It builds a graph ([NetworkX](https://networkx.org)) of incidents and the infrastructure each used (networks, phones, payees), and each connected component is one **attacker ring**. A ring's pattern memory holds every member's infrastructure, so week 2 matches an attacker who returns on a phone number first seen in a *different* incident of the same ring. Script phrases ("new SIM") are kept in the pattern but never link incidents, because unrelated attackers use the same lines. On the week-1 data the graph finds 2 rings among 10 confirmed incidents, the two crews planted in the stream, without being told the crew labels. Each ring is saved to Meko as a `ring.json` artifact for audit.

The ring step replaced an order-dependent merge ("join the first existing pattern that overlaps"), which could miss incidents linked only through a third one. Detection results are unchanged (10/10 caught both weeks, $0 lost). Per-channel anomaly models (for example scikit-learn's IsolationForest) were considered and left out: detection has no headroom here, and another score would only risk false positives.

## Passkey step-up (Face ID, Touch ID) with py_webauthn

A step-up used to be a code sent to the phone or 2FA on file. Once a SIM swapper has hijacked recovery, that code goes to the attacker, so the simulator counts such a step-up as bypassed. Tripwire's step-up is now a **passkey with user verification**: Face ID, Touch ID, an Android fingerprint or Windows Hello, through the WebAuthn standard, verified on the server with Duo Security's open-source [py_webauthn](https://github.com/duo-labs/py_webauthn).

- **The biometric never leaves the customer's device.** The server receives a signature from the device's passkey and a flag saying the device verified the user. Tripwire requires that flag, so a passkey used without Face ID, Touch ID or a PIN is refused.
- **A SIM swap can't move it.** The passkey is bound to the customer's own devices (and synced between them by Apple, Google or Microsoft), so an attacker who now controls the phone number still fails the check.
- **A failed check is shared through Meko.** Every check is a trace in Meko, and a failed one is also written as a `RISK SIGNAL [auth]` that the guardian and every channel agent read on the account's next sensitive action. A check never completed on the device (no passkey for the account there, a failed biometric, or a cancel) counts too, with a lower severity, since it can be an honest cancel.
- **Where it shows up.** The dashboard's sixth step, **Passkey step-up**, adds the two passkey columns to the scoreboard. Each step-up decision links to the customer page `/passkey?account=…&decision=…`, which enrols a passkey and runs the check. API: `/api/passkey/register/{begin,finish}`, `/api/passkey/stepup/{begin,finish,abandon}`, `/api/passkey/results`.

**Tested end to end.** `tripwire/test_passkeys.py` runs the real WebAuthn ceremony in Chromium, with its built-in virtual authenticator standing in for Face ID: enrol a passkey, pass the step-up, refuse it when the biometric check fails, and refuse an attacker's device that has no passkey for the account, which reaches the server as a failed step-up. A further test checks that a failed check becomes a Meko risk signal the guardian reads.

**In the simulation**, a passkey changes no agent decision, only whether a step-up can be bypassed, so the "+ passkey" columns are computed exactly from the same stored decisions rather than from a second run.

**Not done yet:** tested with Chromium's virtual authenticator, not on a physical phone, and not on hosted Meko. Deploying it needs HTTPS (browsers allow WebAuthn without it only on `localhost`): set `TRIPWIRE_RP_ID` to your domain and `TRIPWIRE_ORIGIN` to the page's exact origin.

## Tested on third-party data: the RBA login data set

The simulator's week-2 attackers are easy enough that agents without sharing also catch all 10, so it can't show memory catching *more*. So Tripwire's login agent was replayed on a data set we didn't design: the **RBA login data set** (Wiefling, Jørgensen, Thunem, Lo Iacono, *ACM TOPS* 2022, [das-group/rba-dataset](https://github.com/das-group/rba-dataset), CC BY 4.0). It was synthesized from 31M login attempts at a large Norwegian single sign-on service, Feb 2020 to Feb 2021, with an *Is Account Takeover* label from that service's incident response team. Its authors warn the values are artificial and not for production use; here it only tests a claim.

**Setup** (`python -m tripwire.rba prepare --csv rba-dataset.csv`, then `run`):
- Every user with a takeover plus a 1-in-50 sample of the rest: 343,418 logins from 86,361 users, all 141 takeovers. One account with 14,025,899 logins (almost all failed, a credential-stuffing target) is excluded from both arms.
- **Login agent alone:** scores each login against the user's own earlier logins (new IP, network, country, browser, OS, device).
- **+ Meko:** when the incident-response label confirms a takeover, the analyst writes its attacker infrastructure (IP, network, browser string) to the Meko datapack `tripwire-rba-patterns`. It becomes usable 24 hours later; the login agent syncs patterns from Meko on each day something new was published.
- Models are fitted on Feb–Jun 2020 only and frozen; the test period is Jul 2020–Feb 2021 (65 takeovers). Both arms get identical treatment, and they're compared **at the same share of real logins challenged**, so a gain can't come from challenging more people.

**Results on hosted Meko** (Dec 3, 2026, 141 pattern writes, 106 syncs, identical to the local run; [result](docs/live/rba-replay-hosted-2026-12-03.json), [log](docs/live/rba-replay-hosted-2026-12-03.log)):

| Takeovers caught, test period | Login agent alone | + Meko patterns | Gain, 95% interval |
|---|---:|---:|---:|
| at 1% of real logins challenged | 61.9% | **73.8%** | +1.4% to +21.2% |
| at 5% | 65.0% | **80.2%** | +5.6% to +25.2% |
| at 10% | 69.0% | **82.6%** | |

The interval comes from resampling the test period 1,000 times. It stays above zero, but it is wide: there are only 65 test takeovers. A confirmed pattern (same network and browser string) matched 41.5% of test-period takeovers and 0.1% of real logins.

## Learned cut-offs instead of hand-set thresholds

In the replay, nothing is hand-tuned. **scikit-learn** fits the risk model (Optuna chose gradient boosting for both arms) on Feb–Apr 2020 and picks its settings on May–Jun. **Optuna** then picks the step-up and block cut-offs against a stated cost: a missed takeover costs 100, a real customer stepped up 1, a real customer blocked 25. The models are frozen with a hash ([models/rba_models.json](models/rba_models.json)) and scored once on the test period. **SHAP** gives each decision its feature contributions.

| With the learned cut-offs, test period | Login agent alone | + Meko patterns |
|---|---:|---:|
| Takeovers stopped | 40/65 | **42/65** |
| Real logins stepped up | 0.60% | **0.33%** |
| Real logins blocked | 301 | **38** |
| Total cost | 10,996 | **3,915** |

For comparison, the same agent with hand-set weights caught 0.8% at 1% friction alone and 54.8% with Meko: hand-set weights made the baseline look far worse than it is, so the learned numbers are the ones we report.

The simulator keeps its rule-based guardian: its 20 planted attacks are too few to learn cut-offs from, so learned cut-offs are shown where there is data for them.

## Claude as a grey-zone reviewer, measured

Beyond explaining, Claude now reviews the guardian's **grey-zone** decisions: those within 0.15 of a cut-off. It sees the event (never the simulator's ground truth), the risk score, the reasons, the shared-signal count and any matched pattern, and returns `keep`, `tighten` (allow → step-up, step-up → block) or `flag` (queue for an analyst). The code refuses anything else, so it can never loosen a decision. Because it only ever tightens, its effect is computed exactly from the same decisions, like the passkey columns. Dashboard step 7, **Claude reviews grey zone**, runs it (it needs `ANTHROPIC_API_KEY`).

Full stream, local Meko stand-in plus `claude-sonnet-5-5` (Dec 3, 2026, 100 model calls, 0 fallbacks, [log](docs/live/tripwire-claude-review-2026-12-03.log)):

| | Meko · wk1 | Meko + Claude review · wk1 | Meko · wk2 | Meko + Claude review · wk2 |
|---|---:|---:|---:|---:|
| Caught before takeover | 10 | 10 | 10 | 10 |
| Avg steps early | 3.4 | **3.8** | 4.3 | **4.6** |
| Legit step-ups | 6 | 6 | 9 | 9 |

Of 100 grey-zone decisions, Claude tightened 44, all of them attack moves (many were credential-stuffing logins: several failed logins from different networks in an hour), and tightened no real customer. It flagged 27 for an analyst (20 attacks, 7 real customers) and kept 29. One run; the stream is synthetic.

## How it's built

```
tripwire/        the agents, data, app, dashboard server, headless runner, tests
mekokit/       the Meko layer: MCP client, typed Meko client, local stand-in with Meko's tool surface (tests and keyless
               runs), per-agent datapack scopes and roles, decision traces (one Meko conversation per decision),
               knowledge seeding, plain-English explanations, Postgres in the datapack (AMP), token accounting, dashboard
tests/         tests for mekokit
scripts/       screenshots.py: runs the dashboard and captures docs/screenshots/tripwire.png
```

Offline runs use `mekokit`'s local stand-in, which implements Meko's tool names and the response shapes verified on hosted Meko. Live runs use the same code against `https://mcp.mekodata.ai/mcp` (logs in [docs/live](docs/live)).

## Models

With `ANTHROPIC_API_KEY` set, agents call Claude (`claude-sonnet-5-5` by default; set `LLM_MODEL` to change it). Here the model explains each block, step-up or allow in plain words for a non-technical reader (dashboard and WALKTHROUGHS.md). What stays deterministic, so results are auditable and replayable: every risk score and decision: the guardian's thresholds over shared signals and remembered patterns.

Without a key, each model call is replaced by deterministic text built from the same retrieved context, and tokens are estimated from the exact prompt. Every run with a key ends with a line like `llm: claude-sonnet-5-5 · 96 model calls · 0 fallbacks`. Any call that failed is counted as a fallback and its error is shown, never hidden. Extended thinking is off for these short, structured turns (`LLM_THINKING=1` turns it on).

## What running on hosted Meko taught us

All of these are handled in `mekokit` and pinned by tests against the local stand-in:

1. **Stored turns become memories.** Meko auto-extracts memories from conversation turns, and memory search spans every agent in a datapack. Traces therefore live in a separate `tripwire-traces` datapack, and evidence only counts if it carries our metadata `kind`, or comes from one of our agents and *starts with* our header (extracted text can quote headers).
2. **`context_search`'s knowledge bucket came back empty for promoted knowledge**, while `knowledgebase_search` found it; the client falls back automatically and labels it. Hosted KB search also trims results relative to the best match, so agents query per concern.
3. **Document upload never indexed** (S3 upload accepted, document stayed `awaiting_upload`), while `memory_promote` makes content searchable immediately, so knowledge is seeded via promote.
4. **Response shapes differ by tool**: `memory_add` takes metadata as a JSON string; `memory_get_all` returns `memories` / `promoted_memories` with `data` and no metadata; tool results can be JSON text inside `structuredContent`; `conversation_get` returns JSON already parsed.
5. **Eventual consistency**: new conversations can 404 for seconds; new memories take seconds to become searchable. Writes retry with backoff; agents keep a write-through view of their own recent writes.
6. **`memory_delete_all` removes ~1 row per call**, so reset deletes by id in parallel.
7. **`conversation_add_message` is accepted asynchronously**: a trace read right after writing can miss the last messages (an audit read 7 s after billing found 0 of 5 denials; re-read later, 5 of 5). `from_meko` now waits until Meko holds every step that was written.
8. **Separate datapacks matter for retrieval, not just governance.** With Tripwire's signals and patterns in one datapack, confirmed patterns ranked 12th and 22nd behind risk signals carrying the same indicators, so the guardian's top 8 never saw them; week-2 attacks were stepped up instead of blocked. Separate datapacks keep patterns at the top; when they share one, the guardian now searches deeper.
9. **Each API key is rate-limited.** Eight apps running at once got `PAT_RATE_LIMITED` ("retry after 60s"). The client now waits the time Meko asks for and retries.
10. **`context_search` only searches the current conversation.** Its conversation bucket came back empty for earlier sessions that were stored in the same datapack. Recalling past conversations now lists the datapack's conversations and reads them (`recall_conversations`). Meko does extract memories from those turns automatically, and memory search finds them.
11. **Long write runs meet gateway errors.** Writing about 3,600 customer-memory updates hit a `502 Bad Gateway` once and a dropped connection once. The client now retries those for calls that are safe to repeat (searches, reads, updates), but not for adds, where a retry could create a duplicate.

## Meko plan limits

The live runs of Nov 28, 2026 used the **Standard** tier (50 datapacks, 10,000 conversations, 30,000 memory adds; mekodata.ai/pricing). The notes below are from the Free tier, where development started.


Free accounts can create 10 datapacks **over the account's lifetime** (deleting datapacks does not free slots: measured) and get 1,000 lifetime calls each for `conversation_add_message`, `context_search`, `memory_search` and `knowledgebase_search` (Meko docs). Traces are therefore written as **one Meko message per decision** containing every step (set `MEKO_TRACE_MODE=step` for one message per step). One full live pass of all eight apps needs about 18 datapacks and ~460 trace messages, ~345 `context_search`, ~250 `memory_search` calls. Before recording all eight live, upgrade to Standard or ask Yugabyte (Discord) for hackathon credits; or use `MEKO_DATAPACK_MAP="*=<existing datapack>"` to run apps inside one existing datapack (at the cost of server-side separation and some retrieval quality).

## Notes

- All data is synthetic. Any ground-truth labels are used only for scoring; agents never see them.
- Without an LLM key, agents are deterministic: they build the real prompts, retrieve from Meko and follow its context, but generation is rule- or template-based, and tokens are estimated from the exact prompts. The effect of shared context is measured the same way with or without a model.
