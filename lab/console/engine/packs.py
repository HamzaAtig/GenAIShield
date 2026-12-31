"""The catalogue, read from packs. A pack is one JSON file of engine/packs: the engine knows this
shape and nothing of what a pack holds, so a layer, a technology, a check or a chain is added as data.

    pack, about     its name and what it is for
    layer           the layer it fills: id, and once for each layer its title (en, fr) and order.
                    always: played in every campaign and not part of a target's description.
                    play: its place among the layers that hold checks.
    technologies    what a target of this layer can be made of: id, label, adds (en, fr)
    references      the sources its groups cite: id -> title, url
    groups          one per defense: severity, family, read (its sources), maps (the frameworks it
                    answers to), title, goal, how, attack, control, fix, limits, fixBy (the fix in the
                    words of a product), checks (the name of each verdict, en and fr)
    checks          what is played: id, group, stage, needs, selectedBy, optional, and its kind:
                    code (a function of the engine carries the same id) or http (see httpcheck.py)
    capabilities    what a failed check can grant an attacker
    chains          attack paths: links of capabilities, each granted by a group of checks

Words, as ISO/IEC 27005 uses them: a layer and its technologies are the supporting assets, the
attack of a group is its threat, a failed check is a vulnerability, the control of a group is the
control, its fix is the treatment, a capability is a consequence, a chain is a risk scenario.

A pack that breaks the shape stops the load, with the place of the fault. Nothing is guessed."""
import json
import os
import re

from . import core, httpcheck
from .core import PackError

HERE = os.path.dirname(os.path.abspath(__file__))
FOLDER = os.path.join(HERE, "packs")
FRAMEWORKS = os.path.join(HERE, "frameworks.json")
STACK = os.path.join(HERE, "..", "stack.json")

NAME = re.compile(r"[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*")
PACK_KEYS = {"pack", "about", "layer", "technologies", "references", "groups", "checks", "capabilities", "chains"}
LAYER_KEYS = {"id", "order", "title", "always", "play"}
TECH_KEYS = {"id", "label", "adds"}
GROUP_TEXTS = ("title", "goal", "how", "attack", "control", "fix")
GROUP_KEYS = {*GROUP_TEXTS, "limits", "severity", "family", "read", "maps", "fixBy", "checks"}
CHECK_KEYS = {"id", "group", "stage", "needs", "selectedBy", "kind", "optional", "request", "rules", "unreachable"}
SEVERITIES = ("critical", "high", "medium", "low")
STAGES = ("discover", "checks")
KINDS = ("code", "http")


def both(value, where):
    """A text in English and in French."""
    if not isinstance(value, dict) or set(value) != {"en", "fr"} or not all(isinstance(v, str) and v.strip() for v in value.values()):
        raise PackError(f"{where}: a text in en and fr")
    return value


def named(value, where):
    if not isinstance(value, str) or not NAME.fullmatch(value) or len(value) > 60:
        raise PackError(f"{where}: an id in lower case, with dots or hyphens")
    return value


def only(mapping, allowed, where):
    if not isinstance(mapping, dict):
        raise PackError(f"{where}: an object")
    extra = set(mapping) - allowed
    if extra:
        raise PackError(f"{where}: unknown {sorted(extra)}")
    return mapping


def names(value, where):
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise PackError(f"{where}: a list of names")
    return value


class Catalogue:
    """Every pack, as one. What the rest of the console reads."""

    def __init__(self):
        self.layers, self.technologies, self.references, self.groups = {}, [], {}, {}
        self.checks, self.chains, self.capabilities, self.frameworks = [], [], set(), {}

    def written(self):
        """The layers that hold checks, in the order they are played."""
        held = {check["layer"] for check in self.checks}
        return [layer["id"] for layer in sorted(self.layers.values(), key=lambda l: (l.get("play", 99), l["order"]))
                if layer["id"] in held]

    def always(self):
        return [layer for layer in self.written() if self.layers[layer].get("always")]

    def stack(self):
        """The closed lists that describe a target: the layers a person fills, and their technologies."""
        out = core.read_json(STACK)
        described = sorted((l for l in self.layers.values() if not l.get("always")), key=lambda l: l["order"])
        out["layers"] = [{"id": layer["id"], "title": layer["title"]} for layer in described]
        out["technologies"] = self.technologies
        return out

    def guide(self):
        """What each group is about and how to correct what fails, with its sources and its frameworks."""
        return {"about": "Texts of the checks played on a declared target, read from the packs.",
                "layers": {layer["id"]: layer["title"] for layer in self.layers.values()},
                "groups": self.groups, "references": self.references, "frameworks": self.frameworks}


def read_frameworks(path=FRAMEWORKS):
    """The frameworks a group can answer to, and the entries of each that were checked on their source."""
    frameworks = core.read_json(path)["frameworks"] if os.path.exists(path) else {}
    for name, framework in frameworks.items():
        where = f"frameworks.{name}"
        only(framework, {"title", "short", "url", "checked", "entries"}, where)
        if not str(framework.get("url", "")).startswith("https://") or not framework.get("title") or not framework.get("checked"):
            raise PackError(f"{where}: a title, an https url, and how its entries were checked")
        for entry_id, entry in framework.get("entries", {}).items():
            only(entry, {"title", "label", "url"}, f"{where}.{entry_id}")
            if not entry.get("title") or not str(entry.get("url", framework["url"])).startswith("https://"):
                raise PackError(f"{where}.{entry_id}: a title, and an https url when it has its own page")
    return frameworks


def load(folders=None, frameworks=FRAMEWORKS):
    """Reads every pack of the folders, in the order of their file names, and checks the whole."""
    catalogue = Catalogue()
    catalogue.frameworks = read_frameworks(frameworks)
    files = []
    for folder in folders or [FOLDER]:
        files += [os.path.join(folder, name) for name in sorted(os.listdir(folder)) if name.endswith(".json")]
    seen = set()
    for path in files:
        try:
            pack = core.read_json(path)
        except ValueError as e:
            raise PackError(f"{os.path.basename(path)}: not JSON: {e}") from None
        where = os.path.basename(path)
        only(pack, PACK_KEYS, where)
        if named(pack.get("pack"), f"{where}.pack") in seen:
            raise PackError(f"{where}: the pack {pack['pack']} is read twice")
        seen.add(pack["pack"])
        layer = only(pack.get("layer"), LAYER_KEYS, f"{where}.layer")
        layer_id = named(layer.get("id"), f"{where}.layer.id")
        known = catalogue.layers.setdefault(layer_id, {"id": layer_id})
        if "title" in layer:
            if "title" in known:
                raise PackError(f"{where}: the layer {layer_id} already has its title")
            known.update(title=both(layer["title"], f"{where}.layer.title"), order=int(layer.get("order", 99)))
            known.update({flag: layer[flag] for flag in ("always", "play") if flag in layer})
        for tech in pack.get("technologies", []):
            only(tech, TECH_KEYS, f"{where}.technologies")
            named(tech.get("id"), f"{where}.technologies.id")
            both(tech.get("adds"), f"{where}.{tech['id']}.adds")
            if not tech.get("label") or any(t["id"] == tech["id"] for t in catalogue.technologies):
                raise PackError(f"{where}: the technology {tech['id']} needs a label and must be new")
            catalogue.technologies.append({"id": tech["id"], "label": tech["label"], "layer": layer_id, "adds": tech["adds"]})
        for ref, source in pack.get("references", {}).items():
            only(source, {"title", "url"}, f"{where}.references.{ref}")
            if not source.get("title") or not str(source.get("url", "")).startswith("https://"):
                raise PackError(f"{where}.references.{ref}: a title and an https url")
            catalogue.references[ref] = source
        for tag, group in pack.get("groups", {}).items():
            if tag in catalogue.groups:
                raise PackError(f"{where}: the group {tag} is written twice")
            only(group, GROUP_KEYS, f"{where}.groups.{tag}")
            catalogue.groups[tag] = {**group, "layer": layer_id}
        for index, check in enumerate(pack.get("checks", [])):
            only(check, CHECK_KEYS, f"{where}.checks[{index}]")
            catalogue.checks.append({"stage": "checks", "needs": [], "selectedBy": [], "kind": "code", **check,
                                     "layer": layer_id, "pack": pack["pack"]})
        catalogue.capabilities |= set(names(pack.get("capabilities", []), f"{where}.capabilities"))
        for chain in pack.get("chains", []):
            only(chain, {"id", "techs", "links"}, f"{where}.chains")
            catalogue.chains.append(chain)
    verify(catalogue)
    return catalogue


def verify(catalogue):
    """What can only be checked once every pack is read: a name used in one must exist in another."""
    technologies = {tech["id"] for tech in catalogue.technologies}
    for layer in catalogue.layers.values():
        if "title" not in layer:
            raise PackError(f"the layer {layer['id']} has no title in any pack")
    for tag, group in catalogue.groups.items():
        where = f"groups.{tag}"
        for field in GROUP_TEXTS:
            both(group.get(field), f"{where}.{field}")
        if "limits" in group:
            both(group["limits"], f"{where}.limits")
        if group.get("severity") not in SEVERITIES or not isinstance(group.get("family"), str):
            raise PackError(f"{where}: a severity among {SEVERITIES} and a family")
        if not names(group.get("read"), f"{where}.read") or set(group["read"]) - set(catalogue.references):
            raise PackError(f"{where}.read: at least one source, each among the references")
        for tech, text in group.setdefault("fixBy", {}).items():
            both(text, f"{where}.fixBy.{tech}")
            if tech not in technologies:
                raise PackError(f"{where}.fixBy: unknown technology {tech}")
        if not group.get("checks"):
            raise PackError(f"{where}: the name of each of its verdicts")
        for key, text in group["checks"].items():
            both(text, f"{where}.checks.{key}")
        for framework, entries in group.setdefault("maps", {}).items():
            known = catalogue.frameworks.get(framework, {}).get("entries")
            if known is None or set(names(entries, f"{where}.maps.{framework}")) - set(known):
                raise PackError(f"{where}.maps.{framework}: only entries of frameworks.json")
    ids = set()
    for check in catalogue.checks:
        where = f"checks.{check.get('id')}"
        if named(check.get("id"), where) in ids:
            raise PackError(f"{where}: written twice")
        ids.add(check["id"])
        group = catalogue.groups.get(check.get("group"))
        if group is None or group["layer"] != check["layer"]:
            raise PackError(f"{where}: its group must be a group of its layer")
        if check["stage"] not in STAGES or check["kind"] not in KINDS or not isinstance(check.get("optional", False), bool):
            raise PackError(f"{where}: stage among {STAGES}, kind among {KINDS}, optional true or false")
        if set(names(check["selectedBy"], f"{where}.selectedBy")) - technologies:
            raise PackError(f"{where}.selectedBy: unknown technology")
        names(check["needs"], f"{where}.needs")
        if check["kind"] == "http":
            httpcheck.validate(check, set(group["checks"]), technologies, where)
        elif {"request", "rules", "unreachable"} & set(check):
            raise PackError(f"{where}: request and rules belong to the http kind")
    played = {check["group"] for check in catalogue.checks}
    if set(catalogue.groups) - played:
        raise PackError(f"groups with a text and no check: {sorted(set(catalogue.groups) - played)}")
    chain_ids = set()
    for chain in catalogue.chains:
        where = f"chains.{chain.get('id')}"
        if named(chain.get("id"), where) in chain_ids or set(names(chain.get("techs"), f"{where}.techs")) - technologies:
            raise PackError(f"{where}: a new id, and technologies of the catalogue")
        chain_ids.add(chain["id"])
        if not isinstance(chain.get("links"), list) or len(chain["links"]) < 2:
            raise PackError(f"{where}: at least two links")
        for link in chain["links"]:
            only(link, {"cap", "by"}, where)
            if link.get("cap") not in catalogue.capabilities:
                raise PackError(f"{where}: unknown capability {link.get('cap')}")
            if not any(tag == link.get("by") or tag.startswith(str(link.get("by")) + ".") for tag in catalogue.groups):
                raise PackError(f"{where}: no group grants by {link.get('by')}")


def install(catalogue):
    """Hands the checks to the engine. A check of kind code is played by the function that carries its id."""
    order = {layer: index for index, layer in enumerate(catalogue.written())}
    described = {check["id"] for check in catalogue.checks if check["kind"] == "code"}
    orphans = set(core.IMPLEMENTATIONS) - described
    if orphans:
        raise PackError(f"functions with no check in any pack: {sorted(orphans)}")
    checks = []
    for check in sorted(catalogue.checks, key=lambda c: order[c["layer"]]):     # the sort keeps the order of a pack
        if check["kind"] == "code" and check["id"] not in core.IMPLEMENTATIONS:
            raise PackError(f"checks.{check['id']}: no function of the engine carries this id")
        run = core.IMPLEMENTATIONS[check["id"]] if check["kind"] == "code" else httpcheck.runner(check)
        checks.append({"id": check["id"], "layer": check["layer"], "group": check["group"], "selectedBy": tuple(check["selectedBy"]),
                       "needs": tuple(check["needs"]), "stage": check["stage"], "kind": check["kind"],
                       "optional": bool(check.get("optional")), "run": run})
    core.CHECKS[:] = checks
    core.CATALOGUE = catalogue
    return catalogue


def folders():
    """The packs of the engine, then the folders named in LAB_PACKS: packs added without touching the engine."""
    more = [folder for folder in os.environ.get("LAB_PACKS", "").split(os.pathsep) if folder]
    return [FOLDER, *more]
