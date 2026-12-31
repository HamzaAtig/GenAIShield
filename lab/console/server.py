"""Web console of the lab. Runs on this Mac, never in the lab machine.

    lab/lab.sh console [--port 8790] [--no-open] [--demo]

It serves the pages built in lab/console/web/dist and a small API:
  the results of lab/results, with search, dates and pages
  one run compared with the one before
  the start and the stop of a run (lab.sh run), with its progress
  the test targets a person describes, made of the closed lists of stack.json
  the campaigns played on such a target (campaign.py), with their plan and their progress

Only the standard library. It listens on 127.0.0.1 only. Every API call needs the token printed
at start: another program of this Mac, or a page of another site, cannot start a run. The token is
given to the page after a '#', which a browser never sends to a server and never logs.

The result files stay the source of truth. The index (lab/results/console.db) is rebuilt from
them and can be deleted at any time.

With --demo it shows invented runs (demo.py) and never touches the lab: a way to look at the pages
on a Mac that has no lab machine.
"""
import collections
import contextlib
import hmac
import http.server
import importlib.util
import json
import mimetypes
import os
import re
import secrets
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
REPO = os.path.dirname(LAB)
RESULTS = os.path.join(LAB, "results")
DIST = os.path.join(HERE, "web", "dist")
GUIDE = os.path.join(LAB, "guest", "guide.json")
GUIDE_FR = os.path.join(LAB, "guest", "guide.fr.json")
STACK = os.path.join(HERE, "stack.json")
sys.path.insert(0, HERE)        # started with -I: the folder of this program is not on the path

import campaign  # noqa: E402

# A run of the battery in the lab machine, or a campaign on a declared target.
RESULT_FILE = re.compile(r"^(\d{8})-(\d{6})-(?:([a-z]+)-probes|campaign)\.json$")
WRITTEN = re.compile(r"Written: lab/results/(\d{8}-\d{6})-(?:[a-z]+-probes|campaign)\.json")
LAB_SUBJECT = "lab"
STEPS = ("reset", "prepare", "start", "probes", "stop")
RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
PAGE_MAX = 50


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def guides():
    """The guide of the battery and the one of the campaigns, as one, in English and in French."""
    fr = read_json(GUIDE_FR) if os.path.exists(GUIDE_FR) else {"groups": {}, "checks": {}, "families": {}, "severities": {}}
    en, more = read_json(GUIDE), campaign.guide()
    en["references"].update(more["references"])
    en["frameworks"] = more["frameworks"]
    en["layers"] = {layer: text["en"] for layer, text in more["layers"].items()}
    fr["layers"] = {layer: text["fr"] for layer, text in more["layers"].items()}
    # The campaign adds a survey family (read-only fingerprinting and what it reveals).
    en.setdefault("families", {})["survey"] = "Survey and disclosure"
    fr.setdefault("families", {})["survey"] = "Reconnaissance et fuite d'information"
    en["families"]["hardening"] = "Server hardening"
    fr["families"]["hardening"] = "Durcissement serveur"
    for tag, group in more["groups"].items():
        for lang, into in (("en", en), ("fr", fr)):
            texts = {field: group[field][lang] for field in ("title", "goal", "how", "attack", "control", "fix", "limits")
                     if field in group}
            texts["fixBy"] = {tech: text[lang] for tech, text in group["fixBy"].items()}
            into["groups"][tag] = texts
        en["groups"][tag].update({field: group[field] for field in ("family", "severity", "read", "layer", "maps")})
        fr["checks"].update({text["en"]: text["fr"] for text in group["checks"].values()})
    return en, fr


def worst_of(failed, guide):
    """The highest severity among the groups of the failed checks, or None."""
    levels = [guide["groups"].get(v["finding"], {}).get("severity", "medium") for v in failed]
    return max(levels, key=RANK.get) if levels else None


def commit_facts(commit):
    """Subject and date of a commit, from the repository. Empty when git does not know it."""
    if not re.fullmatch(r"[0-9a-f]{7,40}", commit or ""):
        return "", ""
    try:
        out = subprocess.run(["git", "-C", REPO, "log", "-1", "--format=%s%x00%cI", commit],
                             capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return "", ""
    subject, _, date = out.stdout.strip().partition("\x00")
    return (subject, date) if out.returncode == 0 else ("", "")


class Index:
    """The list of runs, in SQLite, built from the result files."""

    def __init__(self, results=RESULTS, path=None):
        self.results = results
        self.path = path or os.path.join(results, "console.db")
        self.lock = threading.Lock()
        os.makedirs(results, exist_ok=True)
        with self.db() as db:
            # The index is only a copy of the files: an older shape of it is thrown away and built again.
            if "retest_of" not in [row["name"] for row in db.execute("PRAGMA table_info(run)")]:
                db.execute("DROP TABLE IF EXISTS run")
            db.execute("""CREATE TABLE IF NOT EXISTS run (
                id TEXT PRIMARY KEY, file TEXT NOT NULL, mtime REAL NOT NULL, at TEXT NOT NULL,
                commit_id TEXT, subject TEXT, commit_date TEXT, mode TEXT, passed INTEGER, total INTEGER,
                failed INTEGER, limits INTEGER, worst TEXT, duration INTEGER, search TEXT,
                kind TEXT, target_id TEXT, target_name TEXT, environment TEXT, retest_of TEXT)""")

    @contextlib.contextmanager
    def db(self):
        """One connection for one piece of work: committed, then closed."""
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def sync(self):
        """Reads the result files that are new or changed, forgets the ones that are gone."""
        guide, fr = guides()
        with self.lock, self.db() as db:
            known = {row["file"]: row["mtime"] for row in db.execute("SELECT file, mtime FROM run")}
            present = set()
            for name in sorted(os.listdir(self.results)):
                match = RESULT_FILE.match(name)
                if not match:
                    continue
                path = os.path.join(self.results, name)
                mtime = os.path.getmtime(path)
                present.add(name)
                if known.get(name) == mtime:
                    continue
                try:
                    run = read_json(path)
                    verdicts = run["verdicts"]
                except (ValueError, KeyError, TypeError, OSError):
                    continue  # an older kind of file, or one still being written
                day, clock, mode = match.groups()
                failed = [v for v in verdicts if not v.get("ok")]
                limits = [m for m in run.get("limits", []) if not m.get("held")]
                # A demo run names its version itself: its commit does not exist.
                target = run.get("target") if run.get("kind") == "campaign" else None
                if target:
                    subject, commit_date, mode = "", "", run.get("steering", "self")
                elif run.get("commitSubject"):
                    subject, commit_date = run["commitSubject"], run.get("commitDate", "")
                else:
                    subject, commit_date = commit_facts(run.get("commit"))
                words = [subject, run.get("commit", ""), target["name"] if target else ""]
                for v in failed:
                    words += [v["name"], fr["checks"].get(v["name"], ""),
                              guide["groups"].get(v["finding"], {}).get("title", ""),
                              fr["groups"].get(v["finding"], {}).get("title", "")]
                db.execute("INSERT OR REPLACE INTO run VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
                    f"{day}-{clock}", name, mtime,
                    f"{day[:4]}-{day[4:6]}-{day[6:]}T{clock[:2]}:{clock[2:4]}:{clock[4:]}",
                    run.get("commit", ""), subject, commit_date, run.get("sentinelMode", mode),
                    len(verdicts) - len(failed), len(verdicts), len(failed), len(limits), worst_of(failed, guide),
                    run.get("durationSeconds"), " ".join(words).lower(),
                    "campaign" if target else "battery", target["id"] if target else LAB_SUBJECT,
                    target["name"] if target else "", target.get("environment", "") if target else "",
                    run.get("retestOf") if target else None))
            for name in set(known) - present:
                db.execute("DELETE FROM run WHERE file = ?", (name,))

    @staticmethod
    def summary(row):
        return {"id": row["id"], "at": row["at"], "mode": row["mode"], "passed": row["passed"], "total": row["total"],
                "failed": row["failed"], "limits": row["limits"], "worst": row["worst"], "duration": row["duration"],
                "version": {"commit": row["commit_id"], "subject": row["subject"], "date": row["commit_date"]},
                "kind": row["kind"], "retestOf": row["retest_of"],
                "target": {"id": row["target_id"], "name": row["target_name"], "environment": row["environment"]}
                if row["kind"] == "campaign" else None}

    def subjects(self):
        """What has results: the lab copy, and each target a campaign was played on. The newest first."""
        self.sync()
        with self.db() as db:
            rows = db.execute("SELECT target_id, kind, max(at) AS at, count(*) AS runs FROM run GROUP BY target_id "
                              "ORDER BY at DESC").fetchall()
            names = {row["target_id"]: row["target_name"] for row in
                     db.execute("SELECT target_id, target_name FROM run ORDER BY at ASC")}
        return [{"id": row["target_id"], "kind": row["kind"], "name": names.get(row["target_id"], ""), "runs": row["runs"],
                 "latestAt": row["at"]} for row in rows]

    def runs(self, q="", since="", until="", status="all", page=1, size=10, subject=""):
        """One page of runs, newest first. since and until are days (YYYY-MM-DD), both included."""
        self.sync()
        where, args = [], []
        for word in q.lower().split():
            where.append("search LIKE ? ESCAPE '\\'")
            args.append("%" + word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", since):
            where.append("at >= ?")
            args.append(since + "T00:00:00")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", until):
            where.append("at <= ?")
            args.append(until + "T23:59:59")
        if subject:
            where.append("target_id = ?")
            args.append(subject)
        if status == "failing":
            where.append("failed > 0")
        elif status == "clean":
            where.append("failed = 0")
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        size = max(1, min(PAGE_MAX, size))
        with self.db() as db:
            total = db.execute("SELECT count(*) FROM run" + clause, args).fetchone()[0]
            pages = max(1, -(-total // size))
            page = max(1, min(pages, page))
            rows = db.execute("SELECT * FROM run" + clause + " ORDER BY at DESC LIMIT ? OFFSET ?",
                              args + [size, (page - 1) * size]).fetchall()
        return {"total": total, "page": page, "pages": pages, "size": size, "items": [self.summary(r) for r in rows]}

    def run(self, run_id):
        """One run in full, with what changed since the run before."""
        self.sync()
        with self.db() as db:
            row = db.execute("SELECT * FROM run WHERE id = ?", (run_id,)).fetchone()
            if row is None:
                return None
            # A run is compared with the full run before it on the same subject: the lab copy, or the same
            # target. A retest plays a part of the checks, so it is compared with the run it plays again.
            if row["retest_of"]:
                before = db.execute("SELECT * FROM run WHERE id = ? AND target_id = ?", (row["retest_of"], row["target_id"])).fetchone()
            else:
                before = db.execute("SELECT * FROM run WHERE at < ? AND target_id = ? AND retest_of IS NULL ORDER BY at DESC LIMIT 1",
                                    (row["at"], row["target_id"])).fetchone()
            after = db.execute("SELECT id FROM run WHERE at > ? AND target_id = ? ORDER BY at ASC LIMIT 1",
                               (row["at"], row["target_id"])).fetchone()
        data = read_json(os.path.join(self.results, row["file"]))
        out = self.summary(row)
        out["verdicts"] = data["verdicts"]
        out["limits"] = data.get("limits", [])
        if row["kind"] == "campaign":
            out["campaign"] = {field: data.get(field, default) for field, default in (
                ("steering", "self"), ("layers", []), ("plan", []), ("stack", {"declared": [], "discovered": []}),
                ("facts", []), ("notes", []), ("capabilities", []), ("chains", []), ("requests", 0), ("evidence", []),
                ("decisions", []), ("retest", None))}
        out["previous"] = self.summary(before) if before else None
        out["next"] = after["id"] if after else None
        out["changes"] = None
        if before:
            old = read_json(os.path.join(self.results, before["file"]))
            out["changes"] = compare(old["verdicts"], data["verdicts"])
            if row["retest_of"]:
                out["changes"]["removed"] = []      # a retest leaves checks aside on purpose: none was removed
        return out

    def ledger(self, subject, last=200):
        """What the runs of one subject say of each check that ever failed: open or fixed, since when,
        how many runs it failed in, how many times it came back. The memory a single run does not have."""
        self.sync()
        with self.db() as db:
            rows = db.execute("SELECT id, at, file FROM run WHERE target_id = ? ORDER BY at DESC LIMIT ?", (subject, last)).fetchall()
        entries = {}
        for row in reversed(rows):
            try:
                verdicts = read_json(os.path.join(self.results, row["file"]))["verdicts"]
            except (OSError, ValueError, KeyError):
                continue
            for verdict in verdicts:
                key = (verdict["finding"], verdict["name"])
                entry = entries.get(key)
                if verdict.get("ok"):
                    if entry and entry["state"] == "open":
                        entry.update(state="fixed", since=row["at"], sinceRun=row["id"])
                    continue
                if entry is None:
                    entry = entries[key] = {"finding": key[0], "name": key[1], "state": "fixed", "firstFailed": row["at"],
                                            "failedRuns": 0, "comebacks": -1}
                if entry["state"] == "fixed":
                    entry.update(state="open", since=row["at"], sinceRun=row["id"], comebacks=entry["comebacks"] + 1)
                entry["failedRuns"] += 1
        return sorted(entries.values(), key=lambda e: (e["state"] != "open", e["since"]))

    def overview(self, subject="", last=30):
        """The latest run of one subject and its trend. With no subject: the one with the newest result."""
        subjects = self.subjects()
        if subject not in [s["id"] for s in subjects]:
            subject = subjects[0]["id"] if subjects else LAB_SUBJECT
        with self.db() as db:
            rows = db.execute("SELECT * FROM run WHERE target_id = ? ORDER BY at DESC LIMIT ?", (subject, last)).fetchall()
        trend = [self.summary(r) for r in reversed(rows)]
        return {"latest": self.run(rows[0]["id"]) if rows else None, "trend": trend, "subject": subject, "subjects": subjects,
                "ledger": self.ledger(subject)}


def compare(old, new):
    """What changed between two lists of verdicts. A check is known by its group and its name."""
    def keyed(verdicts):
        return {(v["finding"], v["name"]): bool(v.get("ok")) for v in verdicts}

    def shown(keys):
        return [{"finding": finding, "name": name} for finding, name in sorted(keys)]

    a, b = keyed(old), keyed(new)
    return {"regressed": shown(k for k in b if k in a and a[k] and not b[k]),
            "fixed": shown(k for k in b if k in a and not a[k] and b[k]),
            "added": shown(k for k in b if k not in a),
            "removed": shown(k for k in a if k not in b)}


def combos_of(stack, catalogue):
    """The chains a set of technologies makes possible: one technology of each group must be there."""
    return [combo["id"] for combo in catalogue["combos"]
            if all(any(tech in stack for tech in group) for group in combo["needs"])]


class Targets:
    """What a test may run against, as the person described it. One JSON file, rewritten whole.

    A target is made of closed lists (stack.json) and of a few texts. Any other value is refused:
    what the pages show and what a test would read are then the same words.
    """
    TEXTS = {"name": 120, "description": 300, "appUrls": 2000, "apiBase": 300, "openapi": 300, "apiInclude": 2000,
             "apiExclude": 2000, "hosts": 2000, "ports": 200, "adminEndpoints": 300, "ranges": 2000, "window": 200,
             "maxRate": 6, "contact": 200, "authorizationRef": 200, "issuer": 300, "clientId": 120, "redirectUri": 300,
             "probePath": 300, "decoyPaths": 1000}
    ROWS = {"partners": ("name", "url"), "accounts": ("name", "role", "tenant", "secretRef")}
    ID = re.compile(r"^t[a-z0-9]{1,20}$")
    # Where a secret is kept, never the secret: a token typed here would be written to a file.
    SECRET = re.compile(r"^(|env:[A-Za-z_][A-Za-z0-9_]*|file:[^\n]+)$")

    def __init__(self, path, catalogue=None):
        self.path = path
        self.catalogue = catalogue or campaign.catalogue()
        self.known = {tech["id"] for tech in self.catalogue["technologies"]}
        self.lock = threading.Lock()

    def read(self):
        try:
            found = read_json(self.path)
        except (OSError, ValueError):
            return []
        return found if isinstance(found, list) else []

    def all(self):
        """The targets, each with what its technologies would add to a test."""
        with self.lock:
            return [dict(target, proposed={"combos": combos_of(target["stack"], self.catalogue)}) for target in self.read()]

    def clean(self, target_id, raw):
        """The target as it is kept, or ValueError with the name of the field that is wrong."""
        if not self.ID.match(target_id) or not isinstance(raw, dict):
            raise ValueError("id")
        out = {"id": target_id}
        for field, most in self.TEXTS.items():
            value = raw.get(field, "")
            if not isinstance(value, str) or len(value) > most:
                raise ValueError(field)
            out[field] = value.strip()
        for field, allowed in self.catalogue["enums"].items():
            if raw.get(field, allowed[0]) not in allowed:
                raise ValueError(field)
            out[field] = raw.get(field, allowed[0])
        stack = raw.get("stack", [])
        if not isinstance(stack, list) or any(tech not in self.known for tech in stack):
            raise ValueError("stack")
        out["stack"] = sorted(set(stack))
        for field, columns in self.ROWS.items():
            rows = raw.get(field, [])
            if not isinstance(rows, list) or len(rows) > 30:
                raise ValueError(field)
            out[field] = []
            for row in rows:
                if not isinstance(row, dict) or any(not isinstance(row.get(c, ""), str) or len(row.get(c, "")) > 200
                                                    for c in columns):
                    raise ValueError(field)
                kept = {c: row.get(c, "").strip() for c in columns}
                if field == "accounts":
                    kept["role"] = kept["role"] or self.catalogue["accountRoles"][0]
                    if kept["role"] not in self.catalogue["accountRoles"] or not self.SECRET.match(kept["secretRef"]):
                        raise ValueError(field)
                if field == "partners":
                    # A partner is out of scope unless the person says it agreed.
                    kept["allowed"] = row.get("allowed") is True
                out[field].append(kept)
        for field in ("destructive", "authorized"):
            out[field] = raw.get(field) is True
        return out

    def write(self, targets):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(targets, f, indent=1, ensure_ascii=False)
        os.replace(self.path + ".tmp", self.path)

    def save(self, target_id, raw):
        target = self.clean(target_id, raw)
        with self.lock:
            targets = self.read()
            if not any(t["id"] == target_id for t in targets) and len(targets) >= 50:
                raise ValueError("too_many")
            self.write([t for t in targets if t["id"] != target_id] + [target])
        return target

    def one(self, target_id):
        with self.lock:
            return next((t for t in self.read() if t.get("id") == target_id), None)

    def delete(self, target_id):
        with self.lock:
            targets = self.read()
            left = [t for t in targets if t["id"] != target_id]
            if len(left) != len(targets):
                self.write(left)
            return len(left) != len(targets)


class Launcher:
    """Starts lab.sh run, or a campaign on a target. Follows its steps, stops it. One at a time."""

    def __init__(self, command=None, turn_off=True):
        self.command = command or [os.path.join(LAB, "lab.sh"), "run"]
        self.turn_off = turn_off
        self.lock = threading.Lock()
        self.process = None
        self.state = self.fresh("idle")

    @staticmethod
    def fresh(state, kind="battery", target=None, steps=STEPS):
        return {"state": state, "kind": kind, "target": target, "startedAt": None, "endedAt": None, "resultId": None,
                "exitCode": None, "steps": [{"name": name, "state": "pending", "seconds": None} for name in steps],
                "plan": None, "log": collections.deque(maxlen=300)}

    def snapshot(self):
        with self.lock:
            state = dict(self.state)
            state["steps"] = [dict(step) for step in self.state["steps"]]
            state["log"] = list(self.state["log"])
            for step in state["steps"]:
                if step["state"] == "running":
                    step["seconds"] = round(time.time() - step.pop("since", time.time()))
                step.pop("since", None)
            return state

    def start(self, command=None, target=None, pipe_stdin=False):
        """Starts the battery, or the given campaign command on the named target.
        pipe_stdin: the human mode writes the operator's decision to the process on its input."""
        with self.lock:
            if self.process is not None and self.process.poll() is None:
                return False
            self.state = self.fresh("running", "campaign", target, campaign.STEPS) if command else self.fresh("running")
            self.state["startedAt"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            # Its own process group: stopping the run stops lab.sh and what it started.
            self.process = subprocess.Popen(command or self.command, cwd=LAB, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                            stdin=subprocess.PIPE if pipe_stdin else subprocess.DEVNULL, text=True,
                                            start_new_session=True)
            threading.Thread(target=self.follow, args=(self.process,), daemon=True).start()
            return True

    def decide(self, checks):
        """Human mode: send the operator's chosen checks to the waiting process, which then plays them."""
        with self.lock:
            if self.state["state"] != "waiting" or self.process is None or self.process.stdin is None:
                return False
            try:
                self.process.stdin.write(json.dumps({"checks": list(checks)}) + "\n")
                self.process.stdin.flush()
            except (BrokenPipeError, ValueError, OSError):
                return False
            self.state["state"], self.state["plan"] = "running", None
            return True

    def close_step(self, state):
        for step in self.state["steps"]:
            if step["state"] == "running":
                step["state"] = state
                step["seconds"] = round(time.time() - step.pop("since"))

    def follow(self, process):
        finished = False
        for line in process.stdout:
            line = line.rstrip("\n")
            with self.lock:
                self.state["log"].append(line)
                if line.startswith("== steps "):
                    self.state["steps"] = [{"name": name, "state": "pending", "seconds": None}
                                           for name in line[9:].strip().split(",") if name]
                elif line.startswith("== wait plan "):
                    # Human mode: the process paused with a plan. Read it and wait for the operator.
                    self.state["state"] = "waiting"
                    self.state["plan"] = read_json(line[len("== wait plan "):].strip())
                elif line.startswith("== step "):
                    if self.state["state"] == "waiting":
                        self.state["state"] = "running"
                    self.close_step("done")
                    for step in self.state["steps"]:
                        if step["name"] == line[8:].strip():
                            step["state"], step["since"] = "running", time.time()
                elif line.startswith("== done"):
                    self.close_step("done")
                    finished = True
                else:
                    written = WRITTEN.search(line)
                    if written:
                        self.state["resultId"] = written.group(1)
        process.stdout.close()
        code = process.wait()
        with self.lock:
            if self.state["state"] == "running":
                # lab.sh run ends with the result of the battery: a failed check is still a finished run.
                self.state["state"] = "done" if finished else "failed"
                self.close_step("done" if finished else "failed")
            self.state["exitCode"] = code
            self.state["endedAt"] = time.strftime("%Y-%m-%dT%H:%M:%S")

    def stop(self):
        with self.lock:
            process = self.process
            if process is None or process.poll() is not None:
                return False
            self.state["state"] = "stopped"
            self.close_step("stopped")
            battery = self.state["kind"] == "battery"
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        # The machine is turned off whatever lab.sh was doing when it was stopped. A campaign started no machine.
        if self.turn_off and battery:
            subprocess.run([os.path.join(LAB, "lab.sh"), "stop"], cwd=LAB, capture_output=True, timeout=120)
        return True


def lab_state():
    """What a run would test, and what it would delete."""
    def git(*args):
        try:
            return subprocess.run(["git", "-C", REPO, *args], capture_output=True, text=True, timeout=10).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return ""

    vm = os.path.join(LAB, ".vm")
    head = git("rev-parse", "--short", "HEAD")
    subject, date = commit_facts(head)
    prepared = ""
    if os.path.exists(os.path.join(vm, "prepared")):
        with open(os.path.join(vm, "prepared")) as f:
            prepared = f.read().strip()
    running = False
    try:
        with open(os.path.join(vm, "pid")) as f:
            os.kill(int(f.read().strip()), 0)
        running = True
    except (OSError, ValueError):
        pass
    return {"version": {"commit": head, "subject": subject, "date": date},
            "uncommitted": len([line for line in git("status", "--porcelain").splitlines() if line.strip()]),
            "imagesBuilt": bool(prepared) and prepared == head,
            "machineReady": os.path.exists(os.path.join(vm, "isolated")),
            "machineRunning": running,
            "campaignExists": os.path.exists(os.path.join(vm, "campaign.qcow2")), "demo": False}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "lab-console"
    sys_version = ""
    token = ""
    port = 0
    index = None
    launcher = None
    targets = None
    results = RESULTS
    lab = staticmethod(lab_state)
    before_campaign = staticmethod(lambda: None)

    def log_message(self, *args):
        pass

    def send(self, status, body, kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        if kind.startswith("text/html"):
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                             "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(data)

    def allowed_host(self):
        # A page of another site that resolves its own name to 127.0.0.1 still sends its own name here.
        return self.headers.get("Host", "") in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")

    def authorized(self):
        given = self.headers.get("Authorization", "")
        return given.startswith("Bearer ") and hmac.compare_digest(given[7:].encode(), self.token.encode())

    def do_GET(self):
        if not self.allowed_host():
            return self.send(403, {"error": "forbidden"})
        url = urllib.parse.urlsplit(self.path)
        if not url.path.startswith("/api/"):
            return self.static(url.path)
        if not self.authorized():
            return self.send(401, {"error": "unauthorized"})
        query = urllib.parse.parse_qs(url.query)

        def one(name, default=""):
            return query.get(name, [default])[0]

        def number(name, default):
            try:
                return int(one(name, str(default)))
            except ValueError:
                return default

        try:
            if url.path == "/api/guide":
                en, fr = guides()
                return self.send(200, {"en": en, "fr": fr})
            if url.path == "/api/overview":
                return self.send(200, self.index.overview(one("subject")[:40]))
            if url.path == "/api/subjects":
                return self.send(200, {"items": self.index.subjects()})
            if url.path == "/api/runs":
                return self.send(200, self.index.runs(one("q")[:200], one("from"), one("to"), one("status", "all"),
                                                      number("page", 1), number("size", 10), one("subject")[:40]))
            if url.path.startswith("/api/runs/"):
                run_id = url.path[len("/api/runs/"):]
                found = self.index.run(run_id) if re.fullmatch(r"\d{8}-\d{6}", run_id) else None
                return self.send(200, found) if found else self.send(404, {"error": "not_found"})
            if url.path == "/api/launch":
                return self.send(200, {"run": self.launcher.snapshot(), "lab": self.lab()})
            if url.path == "/api/stack":
                return self.send(200, self.targets.catalogue)
            if url.path == "/api/targets":
                return self.send(200, {"items": self.targets.all()})
            plan = re.fullmatch(r"/api/targets/(t[a-z0-9]{1,20})/plan", url.path)
            if plan:
                target = self.targets.one(plan.group(1))
                return self.send(200, campaign.preview(target)) if target else self.send(404, {"error": "not_found"})
        except (OSError, ValueError, KeyError, sqlite3.Error) as e:
            print(f"console: {url.path}: {type(e).__name__}: {e}", file=sys.stderr)
            return self.send(500, {"error": "internal_error"})
        self.send(404, {"error": "not_found"})

    def do_POST(self):
        if not self.allowed_host():
            return self.send(403, {"error": "forbidden"})
        if not self.authorized():
            return self.send(401, {"error": "unauthorized"})
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 4096)) or b"{}")
        except ValueError:
            return self.send(400, {"error": "bad_request"})
        if self.path == "/api/launch" and body.get("mode") == "campaign":
            return self.launch_campaign(body)
        if self.path == "/api/launch":
            lab = self.lab()
            if not lab["machineReady"]:
                return self.send(409, {"error": "machine_missing"})
            if lab["machineRunning"]:
                return self.send(409, {"error": "machine_running"})
            # A run starts from a new campaign: the one that exists is deleted, with its traces.
            if lab["campaignExists"] and body.get("deleteCampaign") is not True:
                return self.send(409, {"error": "campaign_exists"})
            if not self.launcher.start():
                return self.send(409, {"error": "already_running"})
            return self.send(202, {"run": self.launcher.snapshot()})
        if self.path == "/api/launch/stop":
            return self.send(200, {"stopped": self.launcher.stop(), "run": self.launcher.snapshot()})
        if self.path == "/api/launch/decide":
            checks = body.get("checks")
            if not isinstance(checks, list) or not all(isinstance(c, str) for c in checks):
                return self.send(400, {"error": "bad_request"})
            if not self.launcher.decide(checks):
                return self.send(409, {"error": "not_waiting"})
            return self.send(200, {"run": self.launcher.snapshot()})
        self.send(404, {"error": "not_found"})

    def launch_campaign(self, body):
        """Starts the checks of the engine on a declared target. The target itself says whether it may be tested."""
        target = self.targets.one(body.get("target")) if isinstance(body.get("target"), str) else None
        if target is None:
            return self.send(404, {"error": "not_found"})
        reason = campaign.blocked(target)
        if reason:
            return self.send(409, {"error": reason})
        self.before_campaign()
        steering = body.get("steering") if body.get("steering") in campaign.STEERINGS else "pseudo"
        command = [sys.executable, "-I", os.path.join(HERE, "campaign.py"), self.targets.path, target["id"], self.results,
                   "--steering", steering]
        retest = body.get("retestOf")
        if retest is not None:
            # Only a campaign of this same target can be played again.
            found = self.index.run(retest) if isinstance(retest, str) and re.fullmatch(r"\d{8}-\d{6}", retest) else None
            if not found or found["kind"] != "campaign" or found["target"]["id"] != target["id"]:
                return self.send(404, {"error": "not_found"})
            if not found["failed"]:
                return self.send(409, {"error": "nothing_to_retest"})
            command += ["--retest", retest]
            steering = "pseudo"
        if not self.launcher.start(command, {"id": target["id"], "name": target["name"]}, pipe_stdin=steering == "human"):
            return self.send(409, {"error": "already_running"})
        return self.send(202, {"run": self.launcher.snapshot()})

    def target_id(self):
        """The id in /api/targets/<id>, after the checks every call that changes something goes through."""
        if not self.allowed_host():
            self.send(403, {"error": "forbidden"})
        elif not self.authorized():
            self.send(401, {"error": "unauthorized"})
        elif not self.path.startswith("/api/targets/"):
            self.send(404, {"error": "not_found"})
        else:
            return self.path[len("/api/targets/"):]
        return None

    def do_PUT(self):
        target_id = self.target_id()
        if target_id is None:
            return
        try:
            size = int(self.headers.get("Content-Length", 0))
            if size > 65536:
                return self.send(413, {"error": "too_large"})
            saved = self.targets.save(target_id, json.loads(self.rfile.read(size) or b"{}"))
        except ValueError as e:
            # json.loads says where the text broke: only a field name of ours is given back.
            field = str(e) if str(e) in (*Targets.TEXTS, *Targets.ROWS, "id", "stack", "too_many",
                                         *self.targets.catalogue["enums"]) else "body"
            return self.send(400, {"error": "invalid_target", "field": field})
        self.send(200, saved)

    def do_DELETE(self):
        target_id = self.target_id()
        if target_id is not None:
            self.send(200, {"deleted": self.targets.delete(target_id)})

    def static(self, path):
        if not os.path.isdir(DIST):
            return self.send(503, b"The pages are not built. Run: cd lab/console/web && npm ci && npm run build\n",
                             "text/plain; charset=utf-8")
        wanted = os.path.realpath(os.path.join(DIST, path.lstrip("/")))
        inside = wanted == DIST or wanted.startswith(DIST + os.sep)
        if not inside or not os.path.isfile(wanted):
            wanted = os.path.join(DIST, "index.html")   # a page of the application: the browser routes it
        kind = mimetypes.guess_type(wanted)[0] or "application/octet-stream"
        if kind.startswith("text/") or kind in ("application/javascript", "application/json"):
            kind += "; charset=utf-8"
        with open(wanted, "rb") as f:
            self.send(200, f.read(), kind)


def practice_target(folder, targets):
    """Starts the practice target of training.py and declares it. Campaigns of the demo are real: they are
    played by the engine, on a target that lives in this process and holds nothing.
    Returns what to call before each campaign: the practice tokens live five minutes."""
    import training
    practice, _ = training.start(["redirect", "cookies", "admin-user", "weak-secret"])
    files = [os.path.join(folder, name) for name in ("practice-token", "practice-other-token")]

    def refresh():
        for path, token in zip(files, (practice.mint(), practice.mint("bob", audience=training.OTHER))):
            with open(path, "w", encoding="utf-8") as f:
                f.write(token)
    refresh()
    target = training.target_of(practice, *files)
    targets.save(target["id"], {**target, "maxRate": "20"})
    return refresh


def load_demo():
    """demo.py, by its path: this program runs with -I, which leaves its own folder out of the imports."""
    spec = importlib.util.spec_from_file_location("lab_console_demo", os.path.join(HERE, "demo.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    port, show, demo = 8790, True, False
    args = sys.argv[1:]
    while args:
        arg = args.pop(0)
        if arg == "--port" and args:
            port = int(args.pop(0))
        elif arg == "--no-open":
            show = False
        elif arg == "--demo":
            demo = True
        else:
            raise SystemExit("Use: lab.sh console [--port 8790] [--no-open] [--demo]")
    Handler.token = secrets.token_urlsafe(24)
    Handler.port = port
    if demo:
        # Invented runs in a folder of their own: the results of the lab are neither read nor changed.
        module, folder = load_demo(), tempfile.mkdtemp(prefix="lab-console-demo-")
        module.build(folder)
        Handler.index = Index(folder)
        Handler.targets = Targets(os.path.join(folder, "targets.json"))
        Handler.results = folder
        Handler.before_campaign = staticmethod(practice_target(folder, Handler.targets))
        Handler.launcher = Launcher([sys.executable, "-I", os.path.join(HERE, "demo.py"), "run", folder], turn_off=False)
        Handler.lab = staticmethod(lambda: module.LAB)
    else:
        Handler.index = Index()
        Handler.launcher = Launcher()
        Handler.targets = Targets(os.path.join(RESULTS, "targets.json"))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/#token={Handler.token}"
    print(f"Lab console{' (demo, invented data)' if demo else ''}: {url}\n"
          "It listens on this Mac only. Ctrl-C to stop it.", flush=True)
    if show and sys.platform == "darwin":
        subprocess.run(["open", url], check=False)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nConsole stopped." if demo else
              "\nConsole stopped. A run that was started goes on: use lab.sh stop to turn the machine off.")


if __name__ == "__main__":
    main()
