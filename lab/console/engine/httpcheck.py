"""A check described as data: one read-only request, and rules about its answer.

    {"id": "server.methods", "group": "srv.methods", "needs": ["base"], "kind": "http",
     "request": {"method": "TRACE", "at": "base", "note": "a TRACE request"},
     "rules": [{"key": "trace", "statusNot": "2xx"}]}

request   method, the known address it goes to (at), an optional path, a note for the record.
          pathsBy: paths by technology, one request each, for the technologies of the target.
rules     each writes one verdict (key) or one observation (limit) of the group. A rule holds when:
            header       the header is there (and holds `contains`, when given)
            any          one of several header conditions holds
            statusIs     the status is in the class ("2xx") or is the number ("405")
            statusNot    the status is not
            noAnswer     none of the pathsBy requests got a status of the class
          when: "https" or "http" keeps a rule for one transport. grants: what failing it gives.
          held, failed: the detail, with {status}, {method}, {header}, {value}, {paths}.
unreachable  the observation written, alone, when the target did not answer.

Only the methods below are allowed: a check written as data reads, it never changes the target."""
from .core import OutOfScope, PackError

METHODS = ("GET", "HEAD", "OPTIONS", "TRACE")
REQUEST_KEYS = {"method", "at", "path", "note", "pathsBy"}
RULE_KEYS = {"key", "limit", "when", "header", "contains", "any", "statusIs", "statusNot", "noAnswer", "grants", "held", "failed"}
CONDITIONS = ("header", "any", "statusIs", "statusNot", "noAnswer")


def in_class(status, spec):
    """Whether a status is in "2xx", or is "405"."""
    spec = str(spec)
    return status // 100 == int(spec[0]) if spec.endswith("xx") else status == int(spec)


def valid_class(spec):
    spec = str(spec)
    return (len(spec) == 3 and spec[0] in "12345" and spec.endswith("xx")) or (spec.isdigit() and 100 <= int(spec) <= 599)


def validate(entry, group_keys, technologies, where):
    """Refuses a description the runner could not play as written. group_keys: the check texts of its group."""
    request = entry.get("request")
    if not isinstance(request, dict) or set(request) - REQUEST_KEYS:
        raise PackError(f"{where}: request must hold only {sorted(REQUEST_KEYS)}")
    if request.get("method") not in METHODS:
        raise PackError(f"{where}: method must be one of {METHODS}")
    if request.get("at") not in entry.get("needs", ()):
        raise PackError(f"{where}: request.at must be one of the needs of the check")
    paths_by = request.get("pathsBy", {})
    if set(paths_by) - technologies:
        raise PackError(f"{where}: pathsBy names an unknown technology")
    for paths in [*paths_by.values(), [request.get("path", "/")]]:
        if not isinstance(paths, list) or not all(isinstance(p, str) and p.startswith("/") for p in paths):
            raise PackError(f"{where}: a path starts with /")
    rules = entry.get("rules")
    if not isinstance(rules, list) or not rules:
        raise PackError(f"{where}: at least one rule")
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) - RULE_KEYS:
            raise PackError(f"{where}: a rule must hold only {sorted(RULE_KEYS)}")
        name = rule.get("key") or rule.get("limit")
        if ("key" in rule) == ("limit" in rule) or name not in group_keys:
            raise PackError(f"{where}: a rule names one key or one limit that has its text in the group")
        if rule.get("when") not in (None, "https", "http"):
            raise PackError(f"{where}.{name}: when is https or http")
        given = [c for c in CONDITIONS if c in rule]
        if len(given) > 1 or (not given and "key" in rule):
            raise PackError(f"{where}.{name}: one condition among {CONDITIONS}")
        for spec in (rule.get(c) for c in ("statusIs", "statusNot", "noAnswer")):
            if spec is not None and not valid_class(spec):
                raise PackError(f"{where}.{name}: a status is a class (2xx) or a number")
        if ("noAnswer" in rule) != bool(paths_by) and "noAnswer" in rule:
            raise PackError(f"{where}.{name}: noAnswer needs pathsBy")
        for condition in [rule] if "header" in rule else rule.get("any", []):
            if not isinstance(condition, dict) or not isinstance(condition.get("header"), str) \
                    or condition["header"] != condition["header"].lower():
                raise PackError(f"{where}.{name}: a header is named in lower case")
    if "unreachable" in entry and entry["unreachable"] not in group_keys:
        raise PackError(f"{where}: unreachable names a text of the group")


def join(base, path):
    return base.rstrip("/") + "/" + path.lstrip("/") if path else base


def header_holds(headers, condition):
    value = headers.get(condition["header"], "")
    return bool(value) and condition.get("contains", "").lower() in value.lower()


def runner(entry):
    """The function the engine plays for one described check."""
    request, group = entry["request"], entry["group"]

    def play(run):
        base = run.known[request["at"]]
        secure = base.lower().startswith("https")
        paths_by = request.get("pathsBy")
        if paths_by:
            # A check played on request, out of its context, tries every technology it knows.
            techs = sorted(set(paths_by) & run.stack()) or (sorted(paths_by) if entry["id"] in run.forced else [])
            answers = []
            for tech in techs:
                for path in paths_by[tech]:
                    try:
                        answers.append((path, run.client.send(request["method"], join(base, path), note=request.get("note", ""))))
                    except OutOfScope:
                        continue
            answer = None
        else:
            answer = run.client.send(request["method"], join(base, request.get("path", "")), note=request.get("note", ""))
            answers = [("", answer)]
            if answer.status == 0 and "unreachable" in entry:
                run.limit(group, entry["unreachable"], False, answer.body, [answer.evidence])
                return
        for rule in entry["rules"]:
            if rule.get("when") and (rule["when"] == "https") != secure:
                continue
            shown = [a.evidence for _, a in answers][:4]
            words = {"method": request["method"], "status": answer.status if answer else "", "header": "", "value": "", "paths": ""}
            if "header" in rule:
                ok = header_holds(answer.headers, rule)
                words.update(header=rule["header"], value=answer.headers.get(rule["header"]) or "absent")
                default = "{header}: {value}"
            elif "any" in rule:
                ok = any(header_holds(answer.headers, condition) for condition in rule["any"])
                default = ""
            elif "statusIs" in rule or "statusNot" in rule:
                inside = in_class(answer.status, rule.get("statusIs", rule.get("statusNot")))
                ok = inside if "statusIs" in rule else not inside
                default = "status {status} to {method}"
            elif "noAnswer" in rule:
                answered = {path: a.status for path, a in answers if in_class(a.status, rule["noAnswer"])}
                ok = not answered
                shown = [a.evidence for path, a in answers if path in answered][:4]
                words["paths"] = str(answered)
                default = "paths that answer: {paths}"
            else:
                ok, default = False, ""          # an observation with no condition: said whenever its transport matches
            detail = (rule.get("held" if ok else "failed") or default).format(**words)
            if "limit" in rule:
                run.limit(group, rule["limit"], ok, detail, shown)
            else:
                run.verdict(group, rule["key"], ok, detail, shown, grants=rule.get("grants"))
    return play
