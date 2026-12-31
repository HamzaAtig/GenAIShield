"""Plays the checks of the engine on one declared target and writes the result.

    campaign.py <targets.json> <target id> <results folder> [--layers identity] [--steering pseudo|human|llm]
                                                            [--retest <run id>]

It refuses to start unless the target names an address and the person confirmed the right to test it.
Progress goes to stdout as "== step <name>" lines, the way lab.sh run does, so the console follows both.
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)        # this program is started with -I: its own folder is not on the path

from engine import advisor, core  # noqa: E402  (importing the engine reads the packs and installs their checks)

STEPS = ("scope", "discover", "checks", "report")
# The layers that hold checks, in the order they are played, and those played in every campaign.
# Both come from the packs: a layer is written the day a pack gives it a check.
LAYERS = tuple(core.CATALOGUE.written())
ALWAYS = tuple(core.CATALOGUE.always())
# Who decides what is played. The engine plays its own selection in the three modes. A person may
# narrow it or add to it (human), a model may add to it (llm). Nobody adds a check the packs lack.
STEERINGS = ("pseudo", "human", "llm")
RUN_ID = re.compile(r"\d{8}-\d{6}")


def guide():
    return core.CATALOGUE.guide()


def catalogue():
    return core.CATALOGUE.stack()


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
        if entry["layer"] not in run.layers or entry["stage"] != "checks" or entry["optional"] or not run.selected(entry):
            continue
        if any(not run.known.get(need) for need in entry["needs"]):
            continue
        rows.append({"check": entry["id"], "group": entry["group"], "layer": entry["layer"],
                     "selectedBy": sorted(set(entry["selectedBy"]) & run.stack())})
    return rows


def offer(run):
    """What the engine leaves aside and could still play: the optional checks, and those no technology
    of the target calls for. A person or a model may ask for them. Their needs must be known."""
    rows = []
    for entry in core.CHECKS:
        if entry["layer"] not in run.layers or entry["stage"] != "checks":
            continue
        aside = "optional" if entry["optional"] else "not_in_context" if not run.selected(entry) else None
        if aside is None or any(not run.known.get(need) for need in entry["needs"]):
            continue
        rows.append({"check": entry["id"], "group": entry["group"], "layer": entry["layer"], "aside": aside,
                     "candidates": list(entry["selectedBy"])})
    return rows


def wait_for_plan(run, results, say):
    """Human mode: write the plan, wait for the person to choose, return the checks to play.
    The console reads the plan file, shows it, and writes the decision to this process on one line."""
    more = offer(run)
    plan = {"target": run.target.get("id"), "layers": run.layers,
            "technologies": {"declared": sorted(run.declared), "discovered": sorted(run.discovered)},
            "checks": candidates(run), "offer": more}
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
    chosen = set(json.loads(line).get("checks") or [])
    added = chosen & {row["check"] for row in more}
    run.forced.update({check: "human" for check in added})
    kept = chosen & {row["check"] for row in plan["checks"]}
    run.decisions.append({"actor": "human", "action": "choose", "offered": len(plan["checks"]), "chosen": len(kept),
                          "added": len(added)})
    say(f"   the operator chose {len(kept)} of {len(plan['checks'])} checks" + (f", and added {len(added)}" if added else ""))
    return chosen


def ask_the_model(run, say):
    """Model mode: the model may add checks of the offer. What it answers is kept as codes and counts."""
    decision = advisor.propose(offer(run), run.stack(), [cap["id"] for cap in run.capabilities])
    run.decisions.append(decision)
    if decision["action"] == "propose":
        run.forced.update({row["check"]: "llm" for row in decision["checks"]})
        say(f"   the model added {decision['chosen']} of {decision['offered']} checks it was offered"
            + (f", {decision['rejected']} of its answers were not in the offer" if decision["rejected"] else ""))
    else:
        say(f"   the model added nothing ({decision['reason']}): the campaign goes on as the engine plays it")


def failed_before(results, run_id, target_id):
    """The checks that failed in an earlier campaign on the same target, to play them again."""
    if not RUN_ID.fullmatch(run_id or ""):
        raise SystemExit("The campaign does not start: retest names a run by its id")
    try:
        old = core.read_json(os.path.join(results, f"{run_id}-campaign.json"))
    except (OSError, ValueError):
        raise SystemExit(f"The campaign does not start: no campaign {run_id}") from None
    if (old.get("target") or {}).get("id") != target_id:
        raise SystemExit(f"The campaign does not start: {run_id} was played on another target")
    return [{"finding": v["finding"], "name": v["name"]} for v in old.get("verdicts", []) if not v.get("ok")]


def retest_of(before, verdicts):
    """What became of each check that had failed: fixed, still open, or not played this time."""
    now = {(v["finding"], v["name"]): v["ok"] for v in verdicts}
    out = {"fixed": [], "open": [], "notReplayed": []}
    for check in before:
        state = now.get((check["finding"], check["name"]))
        out["notReplayed" if state is None else "fixed" if state else "open"].append(check)
    return out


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
    before = failed_before(results, options["--retest"], target_id) if "--retest" in options else None
    run = core.Run(target, catalogue(), guide(), layers)
    say(f"Target: {target['name']} ({target['environment']}). Layers: {', '.join(layers)}. "
        f"Rate: {round(1 / run.client.gap, 1)} requests a second at most.")
    for note in run.notes:
        say(f"   note: {note['code']} {note['about']}")
    step("discover")
    run.play("discover", say=say)
    if run.discovered:
        say("   found, not declared: " + ", ".join(sorted(run.discovered)))
    only = None
    if before is not None:
        # A retest plays again the groups that failed, and nothing else: it answers one question.
        steering, groups = "pseudo", {check["finding"] for check in before}
        only = {entry["id"] for entry in core.CHECKS if entry["group"] in groups}
        run.decisions.append({"actor": "engine", "action": "retest", "of": options["--retest"], "offered": len(before)})
        say(f"   retest of {options['--retest']}: {len(before)} failed checks, in {len(groups)} groups")
    elif steering == "human":
        only = wait_for_plan(run, results, say)
    elif steering == "llm":
        ask_the_model(run, say)
    step("checks")
    run.play("checks", only=only, say=say, chosen_by="engine" if before is not None else "human")
    step("report")
    result = run.result(steering)
    if before is not None:
        result["retestOf"], result["retest"] = options["--retest"], retest_of(before, result["verdicts"])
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
