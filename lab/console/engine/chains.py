"""Chains built from the capability ledger. A chain is an attack path: a sequence of links, each a
capability a failed check granted. A link is reached only when the link before it was granted, so a
chain goes exactly as far as the failures let it, and stops at the first defense that held.

Nothing new is sent here. The checks already ran and wrote their capabilities; a chain reads that
ledger and composes the paths. This is the deterministic core of the pseudo-guided mode: the engine
decides a next step is worth it only when the step before opened. A model is never needed for this.

Today the links are identity capabilities. A chain whose next link needs a capability from a layer
that is not written yet stops there, and says so: the path is not closed, it is not yet tested."""

# reached | held | untested, per link:
#   reached  the capability was granted (a check failed): the path goes on
#   held     the capability was not granted, and its check ran: the defense held, the chain stops
#   untested the check that would grant it is not written yet: the chain stops, the path is open

# A chain: an id, the technologies that make it relevant, and its links in order.
# Each link names the capability it needs and the group of checks that would grant it.
CHAINS = (
    {"id": "forge-then-admin", "techs": ("jwt", "oidc", "sso", "keycloak"),
     "links": ({"cap": "forge_token", "by": "id.jwt.weak"}, {"cap": "act_as_admin", "by": "id.authz.admin"})},
    {"id": "open-then-admin", "techs": (),
     "links": ({"cap": "reach_without_token", "by": "id.entry"}, {"cap": "act_as_admin", "by": "id.authz.admin"})},
    {"id": "forge-then-replay", "techs": ("jwt", "sso", "keycloak", "oidc", "saml"),
     "links": ({"cap": "forge_token", "by": "id.jwt.weak"}, {"cap": "replay_token", "by": "id.sso.audience"})},
    {"id": "phish-then-forge", "techs": ("sso", "keycloak", "oidc"),
     "links": ({"cap": "steal_login_code", "by": "id.sso.redirect"}, {"cap": "forge_token", "by": "id.jwt.weak"})},
)


def build(run):
    """The chains, read from the ledger of one run. Each says how far it went and which link held."""
    granted = {cap["id"] for cap in run.capabilities}
    # A capability's check "ran" when its group produced any verdict in this campaign.
    judged = {v["finding"] for v in run.verdicts}
    stack = run.stack()
    chains = []
    for chain in CHAINS:
        if chain["techs"] and not (set(chain["techs"]) & stack):
            continue                                       # not a path for this target
        links, reached, stopped = [], 0, None
        advancing = True
        for index, link in enumerate(chain["links"]):
            if not advancing:
                state = "later"                            # beyond the stop: not looked at
            elif link["cap"] in granted:
                state = "reached"
                reached += 1
            elif any(group == link["by"] or group.startswith(link["by"]) for group in judged):
                state, advancing, stopped = "held", False, index
            else:
                state, advancing, stopped = "untested", False, index
            links.append({"cap": link["cap"], "by": link["by"], "state": state})
        chains.append({"id": chain["id"], "techs": list(chain["techs"]), "links": links,
                       "reached": reached, "of": len(chain["links"]),
                       "open": reached == len(chain["links"]), "stoppedAt": stopped})
    return chains
