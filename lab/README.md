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
target and writes one verdict each, tagged with the finding of the audit it covers (F1 to F13) and with
the commit the images were built from. It exits with an error if one check fails.

What it covers: access and tenant allowlist, isolation by tenant, audience and classification,
ingestion rights and poisoned documents, prompt attacks and their encodings, streaming, masking of
personal data and secrets on the question and on documents, the scope of the OPS endpoints, isolation
in SQL, what is still there after a restart of the target (overrides, audit events, threat scores),
and the refusals to start with an unsafe configuration.

The fake model helps: it tells which sensitive values it received in clear, and it sends a question
back as it received it. So a verdict says what GenAIShield stopped, not what a careful model avoided.

It is a regression check, not an attacker: each scenario is fixed and known. Run it on a fresh `start`,
then `reset` before a campaign, because it ingests documents and raises the score of the test accounts.
Not covered: canary documents and grounding in `enforce` mode, which are off in the lab.

## Limits

- The relay checks the name in the handshake. It cannot see what is sent to the model API.
- The images are built with the Internet, from the reviewed commit of ARTEX. Its dependencies are downloaded then.
- The model of the target is a fake one, weak on purpose. It says nothing about a real model.
- Set a spending limit at the model provider: the token limit of ARTEX is only a second barrier.
