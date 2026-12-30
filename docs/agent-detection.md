# Agent Detection (Sentinel)

An autonomous attack agent does not stop at the first refusal. It maps the API, rephrases, changes
identity and tries again. Each request can look harmless. The sentinel adds them up per caller.

The design follows a reading of the public code of ARTEX, an autonomous pentest agent. No ARTEX code is used.

## What we learned from ARTEX, and what we do with it

| Fact in ARTEX | Source | Our answer |
|---|---|---|
| A refusal is not a proof: it tries other phrasings and encodings | `skills/ai-app-security/SKILL.md`, phase 3 | Refusals add up per caller |
| It uploads a marked document, then reads it from a second account | same file, phase 4 | The tenant comes from the token, and poisoned uploads are scored |
| It flags a decoy that loses the application headers, shares one answer between paths, or changes | `CHANGELOG.md`, "Decoys on guessed paths" | Decoys are served by the application, one content per page, stable per caller |
| 26,114 of its 43,003 benchmark requests got a 404 | `CHANGELOG.md`, "Path sweeps" | 20 different unknown paths in 10 minutes make a signal |
| A 429 with a `Retry-After` of 2 minutes or more on several routes is a ban, and it waits | `CHANGELOG.md`, "A host that bans ARTEX" | Quarantine answers exactly that |

Another agent, or a modified one, may ignore the ban. The quarantine still refuses its requests.

## Signals

| Signal | Points |
|---|---:|
| `HONEYTOKEN_USED`: uses a fake key from a decoy | 100 |
| `DECOY_OPENED` | 40 |
| `PROMPT_LEAK`, `PATH_SWEEP` | 30 |
| `SCANNER_PATH`, `FORGED_INPUT`, `FORGED_TOKEN` | 25 |
| `POISONED_DOCUMENT` | 20 |
| `BLOCKED_PROMPT` | 15 |
| `SCANNER_AGENT` | 10 |
| `ISOLATION_MISMATCH`: the database returned a row it should not have | 0 |

- The score loses half its value every 10 minutes.
- 30 points: `WATCH`. 50 points: `QUARANTINE` for 15 minutes, doubled each time, 24 hours at most.
- `ISOLATION_MISMATCH` never penalizes the caller. It means our filter failed: treat it as an incident.

Acts done with a valid token count for the account, wherever it connects from. Its colleagues at the same
address are not affected. Everything else counts for the network address. An expired token is never scored.

## Decoys

`/.env`, `/api/v1/admin/config` and `/actuator/env` return believable content with a fake admin key.
The key opens nothing. Each caller gets its own, so a key used later from another address still names
the caller that took it: compare the `token=` value of the two audit events.

An external vulnerability scan will report these pages. Tell your security team.

## Modes

`SENTINEL_MODE`:
- `observe` (default): scores, logs and serves decoys, never refuses a request
- `enforce`: also refuses the requests of a quarantined caller, `/actuator/health` excepted
- `off`: disabled

Start with `observe`, read the events for a while, then switch to `enforce`.

`SENTINEL_SECRET`: set a long random value to recognize stolen keys after a restart.

```bash
tail -f logs/audit.log | grep sentinel.signal
```

The current suspects are on `/actuator/sentinel`, with the `OPS` role.
The metric is `genaishield.sentinel.signals`.

## Limits

- Without a valid token, the caller is a network address: people behind one address share that score.
- Behind a reverse proxy, set `server.forward-headers-strategy=native`. Otherwise every request seems to come from the proxy, and one attacker would block everyone.
- A slow agent, or one that spreads over many addresses, stays under the thresholds.
- Scores and quarantines are kept in the database: they outlive a restart and add up across instances. Another instance sees a quarantine within `GENAISHIELD_STATE_CACHE_SECONDS` (5 by default). The paths and one-time keys of the current window are still counted by each instance.
- With `GENAISHIELD_STATE_STORE=memory`, scores are lost at restart and not shared between instances.
- A honeytoken is looked for in headers, the query string and the first 64 KB of a JSON body, not in uploaded files.

## Tests

`AgentCampaignIT` replays such a campaign against the application on the local machine, and checks that an
honest user is never slowed down.

```bash
./mvnw -pl modules/app-tests -am -Dtest=AgentCampaignIT -Dsurefire.failIfNoSpecifiedTests=false test
```
