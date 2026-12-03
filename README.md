# Tripwire: remember the attacker

**Theme 3 · Agentic fraud detection.** ~2,000 synthetic events over 14 days across login, device, support and transaction channels for 400 customers, with 20 planted account-takeover attempts from three groups (proxy "vipers", SIM-swappers, credential stuffers). Week 2 brings the same groups back with new victims and devices, reusing infrastructure.

**Key tools:** **NetworkX** (links incidents into attacker rings by shared devices and networks).

## Contents

1. [Overview](#overview)
2. [Results](#results-offline)
3. [Live with Claude on hosted Meko](#live-with-claude-on-hosted-meko)
4. [Demo video](#demo-video)
5. [Run](#run)
6. [Setup](#setup)
7. [Attacker rings with NetworkX](#attacker-rings-with-networkx)
8. [How it's built](#how-its-built)
9. [Models](#models)
10. [What running on hosted Meko taught us](#what-running-on-hosted-meko-taught-us)
11. [Meko plan limits](#meko-plan-limits)
12. [Notes](#notes)

## Overview

![Tripwire](docs/screenshots/tripwire.png)

| Agent | Role |
|---|---|
| login / device / support / transaction agents | see only their own channel; write `RISK SIGNAL`s to `tripwire-signals` |
| guardian | at each sensitive action reads every channel's signals + `CONFIRMED ATTACK PATTERN`s from `tripwire-patterns`, decides **allow / step-up / block**, explains why |
| analyst | turns confirmed incidents into patterns (attacker networks, mule payees, phone ranges, support scripts), never victim details |

Raw signals and confirmed patterns are in **separate datapacks**; only signals and patterns are saved as memories. The ATO playbook is in the patterns KB. A step-up after the attacker has hijacked recovery (phone, 2FA, password) is bypassed, as in real takeovers.

## Results (offline)

| | No sharing wk1 | No sharing wk2 | Meko wk1 | Meko wk2 |
|---|---:|---:|---:|---:|
| Takeover attempts | 10 | 10 | 10 | 10 |
| Caught before takeover | 8 | 10 | **10** | **10** |
| Money lost | $14,119 | $0 | **$0** | **$0** |
| Avg steps early | 3.1 | 3.2 | 3.4 | **4.3** |
| Legit step-ups | 0 | 3 | 6 | 9 |
| Legit blocks | 0 | 0 | 0 | 0 |

Trade-off, stated plainly: sharing adds about a dozen step-up checks for legitimate customers on new devices (≈0.8% of legit events), never a block, in exchange for stopping every takeover earlier. Week-2 SIM-swap attempts are blocked at their very first support call by a remembered pattern.

**Live on hosted Meko, full stream** (Standard tier, Nov 28, 2026, [log](docs/live/tripwire-live-2026-11-28.log)): all 2,037 events, signals and patterns in their own datapacks. **Every number in the table above matched exactly**, including week 2 caught 4.3 steps early with SIM-swap calls blocked by the remembered pattern. The run took 12 minutes and made about 1,700 Meko calls.

Earlier live run (400 events, all 20 attacks; signals and patterns mapped onto one shared datapack because the account could not create more): no sharing loses $14,119, with Meko $0, every attack caught before takeover, 0 legit blocks. Week 2 was caught 3.9 steps early instead of 4.3 because, in a shared datapack, confirmed patterns ranked 12th and 22nd behind risk signals with the same indicators, so week-2 SIM-swap calls were stepped up rather than blocked. That is the brief's reason for separate datapacks, measured; the guardian now searches deeper when the two share one.

Three decisions explained from their Meko traces: [WALKTHROUGHS.md](WALKTHROUGHS.md) (`python -m tripwire.walkthroughs`). Every decision has **Explain this decision** and **Replay from Meko trace** in the UI.

## Live with Claude on hosted Meko

Nov 29, 2026: hosted Meko (Standard tier) plus `claude-sonnet-5-5`, every model call real (0 fallbacks), [log](docs/live/tripwire-live-claude-2026-11-29.log).

Same detection results as every earlier run (the model doesn't make the decisions): 10/10 attacks caught before takeover each week with Meko, against 8 and 10 without; week 2 caught 4.3 steps early. The three walkthroughs in [WALKTHROUGHS.md](tripwire/WALKTHROUGHS.md) were regenerated from this run's live traces and now open with the model's plain-language explanation of each decision.

**Dec 1 rerun with the NetworkX ring analyst** ([log](docs/live/tripwire-live-claude-2026-12-01.log)): the graph found the same 2 attacker rings among 10 confirmed incidents on hosted Meko; detection identical (10/10 both weeks, $0 lost, week 2 caught 4.3 steps early).

## Demo video
[docs/demo/tripwire.mp4](docs/demo/tripwire.mp4): narrated, captioned walk-through of every step (captions also in [tripwire.srt](docs/demo/tripwire.srt)). It is recorded from the dashboard on the local Meko stand-in, so anyone can regenerate it, and ends on the numbers from the live run on hosted Meko with Claude.
```bash
python scripts/demo_video.py          # add --live to record against hosted Meko and the model
```
Narration is in `docs/demo/narration.json`. The voice is Piper (`pip install piper-tts`, set `PIPER_VOICE` to an .onnx voice), or espeak-ng if Piper is not installed. Needs ffmpeg and playwright's Chromium.

Shot list for a longer hand-recorded version:
Playbook → week 1 (open the vipers change-phone step-up: three channels' signals in one trace) → analyst → week 2 (open a SIM-swap BLOCK at step 1: pattern matched on phone range + script) → scoreboard vs "no sharing" → explain + replay.

## Run
```bash
uvicorn tripwire.server:app --port 8003     # TRIPWIRE_MAX_EVENTS=600 for a smaller live run
python -m tripwire.headless [--events 600]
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
