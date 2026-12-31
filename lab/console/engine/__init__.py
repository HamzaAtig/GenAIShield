"""Checks played against a target a person declared (lab/results/targets.json).

core.py       the scope gate, the rate limit, the record of every exchange, the facts and the verdicts
packs.py      the catalogue: layers, technologies, groups, checks and chains, read from packs/*.json
httpcheck.py  the checks described as data: one read-only request and rules about its answer
identity.py, discover.py, servers.py   the functions of the checks that need code
chains.py     the attack paths, composed from what the failed checks granted
advisor.py    the model that may propose more checks, among those of the packs only

Nothing here knows the lab machine. Only the standard library.
"""
from . import core, discover, identity, servers, packs  # noqa: F401  (importing a layer names its functions)

packs.install(packs.load(packs.folders()))
