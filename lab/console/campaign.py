"""Plays the checks of the engine on one declared target and writes the result.

    campaign.py <targets.json> <target id> <results folder> [--layers identity] [--steering pseudo|human]

It refuses to start unless the target names an address and the person confirmed the right to test it.
Progress goes to stdout as "== step <name>" lines, the way lab.sh run does, so the console follows both.
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)        # this program is started with -I: its own folder is not on the path

from engine import core, discover, identity, servers  # noqa: E402,F401  (importing a layer registers its checks)

STEPS = ("scope", "discover", "checks", "report")
# survey is always played: it is the read-only fingerprinting that fills the stack for the rest.
ALWAYS = ("survey",)
LAYERS = ("survey", "identity", "server")
# Who decides what is played: the engine (pseudo), a person (human), or a model (llm, later).
STEERINGS = ("pseudo", "human", "llm")


def guide():
    return core.read_json(os.path.join(HERE, "engine", "guide.json"))


def catalogue():
    return core.read_json(os.path.join(HERE, "stack.json"))


def blocked(target):
    """Why a campaign may not start on this target, or None."""
    if target.get("authorized") is not True:
        return "not_authorized"
    if target.get("environment") not in ("test", "preprod"):
        return "environment"
    if core.Scope(target).empty():
        return "no_address"
    return None


def preview(target, layers=LAYERS):
    """What a campaign would play, from the description alone. No request is sent."""
    run = core.Run(target, catalogue(), guide(), [layer for layer in layers if layer in LAYERS])
    # What the first requests would bring, when their own needs are met: it cannot be known before.
    later = {"accepted": ("route", "token"), "jwt": ("route", "token"), "metadata": (), "jwks": (), "login_page": ("client", "redirect"),
             "forged": ("route", "token")}
    rows = []
    for entry in core.CHECKS:
        if entry["layer"] not in run.layers or entry["stage"] == "discover":
            continue
        missing = []
        for need in entry["needs"]:
            for static in later.get(need, (need,)):
                if not run.known.get(static) and static not in missing:
                    missing.append(static)
        by = sorted(set(entry["selectedBy"]) & run.declared)
        rows.append({"check": entry["id"], "group": entry["group"], "layer": entry["layer"], "selectedBy": by,
                     "always": not entry["selectedBy"], "candidates": list(entry["selectedBy"]), "missing": missing,
                     "state": "missing" if missing else "ready" if by or not entry["selectedBy"] else "discovery"})
    return {"blocked": blocked(target), "layers": [{"id": layer, "written": layer in LAYERS} for layer in catalogue_layers()],
            "checks": rows, "notes": run.notes}


def catalogue_layers():
    return [layer["id"] for layer in catalogue()["layers"]]


def candidates(run):
    """The checks-stage checks that would play now: in context, and with their needs known.
    This is the plan a person confirms in the human mode."""
    rows = []
    for entry in core.CHECKS:
        if entry["layer"] not in run.layers or entry["stage"] != "checks" or not run.selected(entry):
            continue
        if any(not run.known.get(need) for need in entry["needs"]):
            continue
        rows.append({"check": entry["id"], "group": entry["group"], "layer": entry["layer"],
                     "selectedBy": sorted(set(entry["selectedBy"]) & run.stack())})
    return rows


def wait_for_plan(run, results, say):
    """Human mode: write the plan, wait for the person to choose, return the checks to play.
    The console reads the plan file, shows it, and writes the decision to this process on one line."""
    plan = {"target": run.target.get("id"), "layers": run.layers,
            "technologies": {"declared": sorted(run.declared), "discovered": sorted(run.discovered)},
            "checks": candidates(run)}
    os.makedirs(results, exist_ok=True)
    path = os.path.join(results, "pending-plan.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(plan, f, ensure_ascii=False)
    print(f"== wait plan {path}", flush=True)
    line = sys.stdin.readline()                       # blocks until the console sends the decision
    try:
        os.remove(path)
    except OSError:
        pass
    if not line.strip():                              # no answer (the process was resumed with nothing): play all
        return None
    chosen = json.loads(line).get("checks")
    say(f"   the operator chose {len(chosen)} of {len(plan['checks'])} checks")
    return set(chosen)


def main():
    args = sys.argv[1:]
    if len(args) < 3:
        raise SystemExit(__doc__)
    targets_path, target_id, results = args[:3]
    options = dict(zip(args[3::2], args[4::2]))
    written = [layer for layer in LAYERS if layer not in ALWAYS]  # the campaign plays every written layer by default
    chosen = [layer for layer in options["--layers"].split(",") if layer in LAYERS] if "--layers" in options else written
    layers = [layer for layer in LAYERS if layer in ALWAYS or layer in chosen]
    steering = options.get("--steering", "pseudo")
    if steering not in STEERINGS:
        steering = "pseudo"
    target = next((t for t in core.read_json(targets_path) if t.get("id") == target_id), None)
    if target is None:
        raise SystemExit(f"No target {target_id} in {targets_path}")

    def step(name):
        print(f"== step {name}", flush=True)

    def say(text):
        print(text, flush=True)

    print("== steps " + ",".join(STEPS), flush=True)
    step("scope")
    reason = blocked(target)
    if reason:
        raise SystemExit(f"The campaign does not start: {reason}")
    run = core.Run(target, catalogue(), guide(), layers)
    say(f"Target: {target['name']} ({target['environment']}). Layers: {', '.join(layers)}. "
        f"Rate: {round(1 / run.client.gap, 1)} requests a second at most.")
    for note in run.notes:
        say(f"   note: {note['code']} {note['about']}")
    step("discover")
    run.play("discover", say=say)
    if run.discovered:
        say("   found, not declared: " + ", ".join(sorted(run.discovered)))
    only = wait_for_plan(run, results, say) if steering == "human" else None
    step("checks")
    run.play("checks", only=only, say=say)
    step("report")
    result = run.result(steering)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = os.path.join(results, f"{stamp}-campaign.json")
    os.makedirs(results, exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1, ensure_ascii=False)
    os.replace(path + ".tmp", path)
    say(f"{result['passed']} of {result['total']} checks held, {result['requests']} requests sent.")
    say(f"Written: lab/results/{stamp}-campaign.json")
    print("== done 1", flush=True)


if __name__ == "__main__":
    main()
