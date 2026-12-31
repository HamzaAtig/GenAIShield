"""Invented runs for the demo mode of the console:  lab/lab.sh console --demo

Nothing here is measured. The check names come from the battery (demo/seed.json), the verdicts
follow a written story so that every page has something to show: a critical start, corrections,
new checks, a clean run, then a regression. The page says on every screen that the data is invented.

As a program, it plays one run:  demo.py run <folder>
"""
import datetime
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SEED = os.path.join(HERE, "demo", "seed.json")

FIRST = ["base"] + [f"F{n}" for n in range(1, 14)]
ARTEX_1 = [f"AX{n}" for n in range(1, 9)]
ARTEX_2 = ["AX9", "AX10", "AX11"]
DETECTION = ["H1", "H2"]

# (days ago, hour, groups of checks in the run, {group: number of failed checks}, subject of the version)
STORY = [
    (12, 9, FIRST, {"F13": 2, "F6": 1, "F9": 2}, "Demo: first hardening pass"),
    (10, 14, FIRST, {"F6": 1, "F9": 1}, "Demo: bind every table to its tenant"),
    (8, 10, FIRST + ARTEX_1, {"AX1": 1, "AX10": 1, "F9": 1}, "Demo: mask personal data in documents"),
    (6, 16, FIRST + ARTEX_1, {"AX10": 1}, "Demo: pin the signing algorithm of tokens"),
    (4, 11, FIRST + ARTEX_1 + ARTEX_2, {"AX9": 2}, "Demo: fixed error messages"),
    (3, 15, FIRST + ARTEX_1 + ARTEX_2 + DETECTION, {"H1": 1}, "Demo: fold look-alike letters before the filter"),
    (1, 9, FIRST + ARTEX_1 + ARTEX_2 + DETECTION, {}, "Demo: trip the canary on a close match only"),
    (0, 8, FIRST + ARTEX_1 + ARTEX_2 + DETECTION, {"F5": 1, "AX11": 1}, "Demo: new ingestion endpoint"),
]
NEXT = (FIRST + ARTEX_1 + ARTEX_2 + DETECTION, {"AX11": 1}, "Demo: scan documents of the new endpoint")
OBSERVED = "invented for the demo: the answer was 200 where a refusal was expected"

LAB = {"version": {"commit": "demo", "subject": NEXT[2], "date": ""}, "uncommitted": 0, "imagesBuilt": True,
       "machineReady": True, "machineRunning": False, "campaignExists": False, "demo": True}


def seed():
    with open(SEED, encoding="utf-8") as f:
        return json.load(f)


def write_run(folder, when, groups, failures, subject, number):
    """One result file, of the shape probes.py writes. Returns its stamp."""
    source = seed()
    left = dict(failures)
    verdicts = []
    # The last checks of a group fail: the first ones are often its control case.
    for v in reversed([v for v in source["verdicts"] if v["finding"] in groups]):
        failed = left.get(v["finding"], 0) > 0
        if failed:
            left[v["finding"]] -= 1
        verdicts.append({"finding": v["finding"], "name": v["name"], "ok": not failed,
                         "detail": OBSERVED if failed else ""})
    verdicts.reverse()
    limits = [dict(m, detail="invented for the demo") for m in source["limits"] if m["finding"] in groups]
    stamp = when.strftime("%Y%m%d-%H%M%S")
    passed = sum(v["ok"] for v in verdicts)
    run = {"commit": f"demo{number:03d}", "commitSubject": subject,
           "commitDate": (when - datetime.timedelta(minutes=40)).strftime("%Y-%m-%dT%H:%M:%S"),
           "sentinelMode": "observe", "passed": passed, "total": len(verdicts), "verdicts": verdicts, "limits": limits,
           "startedAt": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "durationSeconds": 60 + len(verdicts) // 6}
    path = os.path.join(folder, f"{stamp}-observe-probes.json")
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(run, f)
    os.replace(path + ".tmp", path)
    return stamp


def build(folder, now=None):
    """Writes the runs of the story in the folder."""
    now = now or datetime.datetime.now()
    for number, (days, hour, groups, failures, subject) in enumerate(STORY, 1):
        when = (now - datetime.timedelta(days=days)).replace(hour=hour, minute=7 * number % 60, second=0, microsecond=0)
        if when >= now:
            when = now - datetime.timedelta(minutes=30)
        write_run(folder, when, groups, failures, subject, number)


def play(folder, pause=1.0):
    """Says what lab.sh run says, faster, and writes one more run."""
    def say(line):
        print(line, flush=True)

    for step, seconds, line in (("reset", 1, "Campaign deleted"), ("prepare", 2, "Images already built"),
                                ("start", 3, "closed  machine: web by address")):
        say(f"== step {step}")
        say(line)
        time.sleep(seconds * pause)
    say("== step probes")
    groups, failures, subject = NEXT
    names = [v for v in seed()["verdicts"] if v["finding"] in groups]
    for v in names[::12]:
        say(f"PASS  {v['finding']:<5} {v['name']}")
        time.sleep(0.5 * pause)
    stamp = write_run(folder, datetime.datetime.now().replace(microsecond=0), groups, failures, subject, len(STORY) + 1)
    say(f"Written: lab/results/{stamp}-observe-probes.json")
    say("== step stop")
    time.sleep(1 * pause)
    say("== done 1")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "run":
        raise SystemExit("Use: demo.py run <folder>")
    play(sys.argv[2])
