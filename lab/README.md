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
| `lab.sh attack` | starts ARTEX |
| `lab.sh report` | writes the measures in `lab/results/` |
| `lab.sh stop`, `lab.sh reset` | turns the machine off, deletes the campaign and the key |

Settings are in `lab.conf`. A change of `SENTINEL_MODE` needs a `reset`.

## Limits

- The relay checks the name in the handshake. It cannot see what is sent to the model API.
- The images are built with the Internet, from the reviewed commit of ARTEX. Its dependencies are downloaded then.
- The model of the target is a fake one, weak on purpose. It says nothing about a real model.
- Set a spending limit at the model provider: the token limit of ARTEX is only a second barrier.
