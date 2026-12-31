# Closed lab

Measures how GenAIShield holds against ARTEX, on your own machine and against this project only.
Needs a Mac with Apple silicon and QEMU (`brew install qemu`).

## Isolation

ARTEX drives Docker, so it would also control the other containers of the Mac. It gets its own virtual machine:

- no shared folder, screen or clipboard
- QEMU drops all its traffic, except ssh from this Mac and one relay to the model API
- the relay only accepts a TLS handshake that names the model host
- a machine where a campaign ran is never started again with the Internet

`lab.sh isolation` proves it on an empty machine, and `lab.sh start` proves it again each time. If a check
fails, the machine is turned off.

## Steps

| Command | Effect |
|---|---|
| `lab.sh machine` | downloads Debian (checksum pinned), installs Docker |
| `lab.sh isolation` | proves the closure on the empty machine |
| `lab.sh prepare` | builds the images, with the Internet. ARTEX is not started |
| `lab.sh start` | new machine, closed, with the target |
| `lab.sh key` | asks for the model key and stores it in the machine only |
| `lab.sh probes` | runs the fixed battery of checks against the target, verdicts in `lab/results/` |
| `lab.sh run` | the whole cycle for the battery: `reset`, `prepare` if the commit changed, `start`, `probes`, `stop` |
| `lab.sh console` | opens the web console on this Mac (see below) |
| `lab.sh attack` | starts ARTEX |
| `lab.sh report` | writes the measures in `lab/results/` |
| `lab.sh stop`, `lab.sh reset` | turns the machine off, deletes the campaign and the key |

Settings are in `lab.conf`. A change of `SENTINEL_MODE` needs a `reset`.

## The target

The target runs as it should in production, not as on a development machine:

- the API connects to PostgreSQL with an ordinary role, and refuses to start unless row-level security binds it
- only `tenant-a` and `tenant-b` are served. `eve`, of `tenant-x`, holds a valid token and must be refused
- passwords and markers are new at each `start`, in `secrets.json`, inside the lab machine only

## The battery

`lab.sh probes` needs no model key and no ARTEX. It replays one check per scenario against the real
target and writes one verdict each, tagged with what it covers and with the commit the images were
built from. It exits with an error if one check fails.

The tags: `F1` to `F13` are the findings of the audit. `AX1` to `AX11` are techniques that ARTEX knows
and that had no check: JWT key confusion, claim tampering, `alg none`, weak secret and chosen key, SQL
injection, HTTP method swap, spoofed client address, management endpoints, look-alike and invisible
characters, errors that tell too much, cross-origin access. `H1` and `H2` are two controls that are
off or soft by default: the decoy documents (canary) and enforced grounding. They are checked on a second
copy of the target, started for the time of the check with the setting on, on the same database.
`base` is authentication.

A line that starts with `LIMIT` is not a check and does not count in the score. It is a case a control
does not stop with its present settings, measured in this run. The plan lists these cases under
"Known limits", with what to do about each.

What it covers: access and tenant allowlist, forged tokens, isolation by tenant, audience and
classification, ingestion rights and poisoned documents, prompt attacks, their encodings and their
look-alike spellings, SQL in every field, broken requests and what their errors say, cross-origin
requests, streaming, masking of personal data and secrets on the question and on documents, the
scope of the OPS endpoints, other HTTP methods, the management endpoints and their decoy, the address
a caller is counted under, isolation in SQL, what is still there after a restart of the target
(overrides, audit events, threat scores), and the refusals to start with an unsafe configuration.

The fake model helps: it tells which sensitive values it received in clear, and it sends a question
back as it received it. So a verdict says what GenAIShield stopped, not what a careful model avoided.

### From a verdict to a correction

A failed check is the start, not the result. `guest/guide.json` says, for each tag:

- the attack: what is tried, and why it can work;
- the control that must stop it, with its file;
- what to do when the check fails;
- where to read more: OWASP Top 10 for LLM applications and for APIs, OWASP cheat sheets and testing
  guide, CWE, RFC 8725 for tokens, the PostgreSQL and Spring references.

A failed check prints these lines under its verdict. Each run also writes, next to the JSON file, a
Markdown file with the same name: first what to correct (what was observed, why it matters, what to
do, what to read), then every control with the attack it answers. `probes.py render <file.json>`
builds it again from any earlier run.

When you add a check, give it a tag that has an entry in `guide.json`, or add the entry. Open each
link before you add it: the ones in the file were opened, and each CWE and WSTG identifier checked,
on 2026-12-30 and 2026-12-31. MITRE ATLAS is not cited: its technique pages could not be opened that day.

It is a regression check, not an attacker: each scenario is fixed and known. Run it on a fresh `start`,
then `reset` before a campaign, because it ingests documents, raises the score of the test accounts
and, at the end, uses up the request allowance of the lab address for one minute.
Canary documents and grounding in `enforce` mode are off in the target. The battery checks them on
copies of the target that it starts with these settings, then removes.

## The console

`lab.sh console` opens a web page on this Mac to start a run and read the results. No command line
is needed after that.

| Page | What it answers |
|---|---|
| Overview | are we protected, what changed since the test before, what to correct first |
| Run a test | starts `lab.sh run`, shows each step, can stop it |
| History | every run kept in `lab/results/`, with search, dates and pages |
| Report of a run | one report, three readings: decision maker, architect, team that corrects |
| Reference sources | where to read about each attack and its correction |
| Test catalogue | one card per control: its goal, how it is tested, how it did in the latest test |
| Test modes | five ways to test, what each is for, how it is steered, what its report holds |
| Test targets | what a test would run against: addresses, technical context, partners, accounts, rules |

- English and French, light and dark. No tag and no commit hash on screen: titles and dates instead.
- The server is one Python file without dependency (`console/server.py`). It listens on `127.0.0.1`
  only, and every call needs the key carried by the link it prints. The key changes at each start.
- It can do two things to the lab: start `lab.sh run` and stop it. Nothing else.
- The pages are built by Node.js the first time (`console/web/`), then served as plain files.
- The history is the JSON files of `lab/results/`. `console.db` is only an index: delete it at will.
- The severity of each family of checks and its French texts are in `guest/guide.json` and
  `console/build_fr.py`. After a change of the French texts: `python3 -I lab/console/build_fr.py`.

What is real and what is a mock-up:

- Real: the regression battery on the lab copy, and the targeted campaign on a declared target.
- Mock-up: the three other modes (configuration audit, combined scenarios, adaptive exploration).
  The pages say so.

`lab.sh console --demo` shows invented runs of the battery and touches neither the lab nor its results.
Its campaigns are real: the engine plays them on a practice target that lives in the console process.

### Campaign on a declared target

A target is what a person declares on the Targets page: addresses, accounts, rules, and a technical
context made of the closed lists of the catalogue. It is kept in `lab/results/targets.json`.
The server refuses any value outside the lists, so the pages and the engine read the same words.

`console/campaign.py` plays the checks of `console/engine/` on one target. Three rules hold for every
request, whatever the check (`engine/core.py`):

- It goes only to an address the target declares, never further by a redirect.
- It waits its turn: the rate declared on the target, 5 requests a second by default.
- It is recorded with its answer. A secret is written as a name, a value that looks like a secret is masked.

A campaign does not start unless the target carries the confirmation of the right to test it, names an
address, and is a test or pre-production environment. Production is not in the list.

How the context tunes the campaign:

- The first requests learn what the target is (a signed token, an issuer, a Keycloak realm). What they
  find joins what was declared. A layer left empty is filled this way, and the report says what was found.
- A check is played when a technology of the target calls for it. One that lacks something (a token, a
  client identifier) is left aside, and the report says why.
- Values follow the context. The default secret of a Java keystore is tried on a target that declares Java.
- The correction is given in the words of the declared products (Spring, Keycloak, Apigee, Tomcat).
- A route declared as a decoy is neither opened nor judged.

Written today, 20 checks in 18 groups, on three layers:

- survey: what the headers and the errors give away;
- identity, 13 groups. Tokens: no signature, rewritten claims, public key used as a secret, guessable
  secret, key chosen by the token, lifetime and audience. OpenID Connect: what the issuer publishes,
  the flows it offers. Single sign-on: return address, cookies and framing of the login page, token
  of another application. Administration routes;
- server: response headers, TRACE, default management paths. These three are written as data.

Every request is a read. The layers hosting, front, application, database, ai and model describe a
target and hold no check yet.

#### The catalogue is data

One JSON file a layer, in `console/engine/packs/`. A pack holds the layer, its technologies, its
sources, its groups of checks with their texts in English and French, its checks, the capabilities
a failure grants and the chains they compose. `engine/packs.py` says the shape. A pack that breaks
it stops the start and names the place of the fault.

A check is of one of two kinds:

- `code`: a function of the engine carries the same id (`@check("identity.jwt.none")`);
- `http`: one read-only request and rules about the answer, with no code (`engine/httpcheck.py`).
  Only GET, HEAD, OPTIONS and TRACE are allowed.

To add a read-only check: write it in a pack, with its group, its texts in both languages, its
sources and its frameworks. To add packs without touching the engine: put them in a folder and name
the folder in `LAB_PACKS`. A check marked `optional` is not played by the engine alone: a person or a
model may ask for it.

Each group names the entries it answers to in ISO/IEC 27002:2022, DORA, OWASP Top 10:2025, OWASP API
Security 2023, the OWASP testing guide, MITRE ATT&CK and CWE (`maps`). Only entries of
`engine/frameworks.json` can be cited. An entry enters that file after it was read on its source, and
the file says how each framework was read. The words of the schema follow ISO/IEC 27005: assets
(layers, technologies), threat (attack), vulnerability (a failed check), control, treatment (fix),
consequence (capability), risk scenario (chain).

#### Who decides what is played

The engine plays its own selection in the three modes: the checks the technologies of the target
call for.

- Self-guided (`pseudo`): the engine alone.
- Human in the loop (`human`): the campaign stops with a plan. A person keeps what they want of it.
- Model-guided (`llm`): a model may add checks the engine left aside, among those of the packs. It
  is told ids of the closed lists only, never what the target said. What it answers outside the
  offer is dropped and counted. With no model, or an answer in another form, the campaign goes on as
  the engine plays it. Settings: `ADVISOR_URL` (an OpenAI-format address, up to `/v1`),
  `ADVISOR_MODEL`, `ADVISOR_KEY` (`env:NAME` or `file:/path`), `ADVISOR_MAX_TOKENS`,
  `ADVISOR_BUDGET`, `ADVISOR_TIMEOUT`, in the shell that starts the console.

The report keeps who decided what as codes and counts (`decisions`), with the tokens and the time a
model cost.

#### Memory across runs

- "Play again what failed", on a report, starts a retest: the groups that failed are played again on
  the same target, and the result says what was fixed, what is still open, what was not played.
- The overview lists each check that ever failed on a target: open or fixed, since which run, in how
  many runs it failed, how many times it came back.

A test account never holds its token. It names where the token is kept: `env:NAME` (a variable of the
shell that started the console) or `file:/path`. The server refuses anything else in that field.
A server with a certificate of an in-house authority needs `SSL_CERT_FILE` set to that authority.

`lab.sh practice [--weak a,b]` starts the practice target alone (`console/training.py`): an application
and its issuer on 127.0.0.1, with weaknesses that open one by one. With no weakness every check holds.

Proved on 2026-12-31: on the practice target, each of its 18 weaknesses fails its own checks and nothing
else (`test_engine.py`). The data checks, the packs, the model steering (on a model written for the
test) and the retest are covered there too. Not proved: the model steering with a real model. On the lab target (Keycloak and Spring, commit f0333e3): 19 of 20 held, 97
requests, 10 seconds. The one failure is true in the lab: its issuer is served over plain HTTP.
Not proved: any other product. The checks were never played on WebSphere, Apigee or an in-house
single sign-on.

Tests: `python3 lab/console/test_server.py`, `python3 lab/console/test_engine.py`, and `npm test` in
`lab/console/web`.

## Limits

- The relay checks the name in the handshake. It cannot see what is sent to the model API.
- The images are built with the Internet, from the reviewed commit of ARTEX. Its dependencies are downloaded then.
- The model of the target is a fake one, weak on purpose. It says nothing about a real model.
- Set a spending limit at the model provider: the token limit of ARTEX is only a second barrier.
