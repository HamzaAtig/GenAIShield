"""What every check goes through: the scope, the rate, the record of exchanges, the facts, the verdicts.

Three rules hold for every request, whatever the check:
  it goes only to an address the person declared (Scope), never further by a redirect;
  it waits its turn (the declared rate);
  it is recorded with its answer, without any secret (Client.evidence).
"""
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
KEPT_HEADERS = ("server", "x-powered-by", "www-authenticate", "location", "content-type", "set-cookie", "x-frame-options",
                "content-security-policy", "strict-transport-security", "cache-control", "access-control-allow-origin",
                "via", "x-application-context", "x-content-type-options", "referrer-policy", "permissions-policy", "allow")
BODY_KEPT = 600
# What an answer may hold that must not be copied into a result file: a value next to a name that says
# it is a secret, and anything shaped like a signed token. The name is kept, the value is not.
SECRET_VALUE = re.compile(r"""((?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|[a-z_]*_key)[a-z_]*"?'?\s*[:=]\s*
                              (?:\{\s*"value"\s*:\s*)?"?'?)([^"'\s,;}&]{6,})""", re.I | re.X)
TOKEN_SHAPE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def lines(text):
    return [line.strip() for line in re.split(r"[\n,]", text or "") if line.strip()]


def port_of(url):
    return url.port or {"https": 443, "http": 80}.get(url.scheme, 0)


class OutOfScope(Exception):
    """A check asked for an address the person did not declare."""


class Scope:
    """The addresses a test may send to. Nothing else is ever contacted."""

    def __init__(self, target):
        self.urls, self.hosts = set(), set()
        declared = lines(target.get("appUrls")) + lines(target.get("apiBase")) + lines(target.get("issuer")) \
            + lines(target.get("openapi")) + lines(target.get("redirectUri"))
        for line in declared:
            url = urllib.parse.urlsplit(line)
            if url.scheme in ("http", "https") and url.hostname:
                self.urls.add((url.hostname.lower(), port_of(url)))
        for line in lines(target.get("hosts")):
            self.hosts.add(line.lower())
        self.ports = {int(p) for p in re.findall(r"\d+", target.get("ports") or "")}

    def allows(self, address):
        url = urllib.parse.urlsplit(address)
        if url.scheme not in ("http", "https") or not url.hostname:
            return False
        host, port = url.hostname.lower(), port_of(url)
        if (host, port) in self.urls:
            return True
        # A bare host is open on the declared ports, or on every port when none is declared.
        return host in self.hosts and (not self.ports or port in self.ports)

    def empty(self):
        return not self.urls and not self.hosts


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None     # a redirect is an answer to read, never a place to go


class Answer:
    def __init__(self, status, headers, body, evidence):
        self.status, self.headers, self.body, self.evidence = status, headers, body, evidence

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None


class Client:
    """Sends the requests of the checks. Each one is checked against the scope, paced, and recorded."""

    def __init__(self, scope, rate=5.0, limit=2000, timeout=20):
        self.scope, self.gap, self.limit, self.timeout = scope, 1.0 / max(0.2, min(50.0, rate)), limit, timeout
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))
        self.evidence, self.secrets, self.last = [], {}, 0.0

    def hide(self, secret, label):
        """From now on this value is written as its label in everything that is kept."""
        if secret and len(secret) >= 8:
            self.secrets[secret] = label

    def clean(self, text):
        text = str(text)
        for secret, label in self.secrets.items():
            text = text.replace(secret, f"<{label}>")
        return text

    def kept_body(self, text):
        """The start of an answer, as it is kept: one line, known secrets named, anything that looks like one masked."""
        text = TOKEN_SHAPE.sub("<token>", self.clean(" ".join(text.split())))
        return SECRET_VALUE.sub(lambda m: m.group(1) + "<masked>", text)[:BODY_KEPT]

    def send(self, method, url, headers=None, body=None, shown=None, note=""):
        """One request. shown replaces the value of a header in the record, for a token built by a check."""
        if not self.scope.allows(url):
            raise OutOfScope(url)
        if len(self.evidence) >= self.limit:
            raise OutOfScope("request limit reached")
        wait = self.last + self.gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.last = time.monotonic()
        headers = {"User-Agent": "lab-console-check", "Accept": "*/*", **(headers or {})}
        data = body.encode() if isinstance(body, str) else body
        started = time.monotonic()
        try:
            with self.opener.open(urllib.request.Request(url, data, headers, method=method), timeout=self.timeout) as r:
                status, got, text = r.status, r.headers, r.read(200000).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            status, got, text = e.code, e.headers, e.read(200000).decode("utf-8", "replace")
            e.close()
        except (OSError, ValueError) as e:
            status, got, text = 0, {}, f"{type(e).__name__}: {e}"
        found = {}
        for name in (got.keys() if got else []):
            values = got.get_all(name) or []
            found[name.lower()] = "\n".join(values)
        kept = {name: self.clean(self.mask_cookies(value) if name == "set-cookie" else value)[:400]
                for name, value in found.items() if name in KEPT_HEADERS}
        sent = {name: (shown or {}).get(name, self.clean(value)) for name, value in headers.items()
                if name not in ("User-Agent", "Accept")}
        record = {"id": f"e{len(self.evidence) + 1}", "note": note, "method": method, "url": self.clean(url), "sent": sent,
                  "sentBody": self.clean(data.decode("utf-8", "replace"))[:300] if data else "", "status": status,
                  "headers": kept, "body": self.kept_body(text),
                  "ms": round((time.monotonic() - started) * 1000)}
        self.evidence.append(record)
        return Answer(status, found, text, record["id"])

    @staticmethod
    def mask_cookies(value):
        """Cookie names and flags are kept, their values are not."""
        return "\n".join(re.sub(r"^([^=;]+)=[^;]*", r"\1=<value>", cookie) for cookie in value.split("\n"))


def secret_of(reference):
    """The secret an account points to: env:NAME or file:/path. Returns (value, problem)."""
    kind, _, where = (reference or "").partition(":")
    value = None
    if kind == "env" and where:
        value = os.environ.get(where.strip())
    elif kind == "file" and where:
        try:
            with open(os.path.expanduser(where.strip()), encoding="utf-8") as f:
                value = f.read()
        except OSError:
            return None, "secret_unreadable"
    else:
        return None, "secret_reference"
    value = (value or "").strip()
    if value.lower().startswith("bearer "):
        value = value[7:].strip()
    return (value, None) if value else (None, "secret_empty")


class PackError(ValueError):
    """A pack that does not hold the shape the engine reads."""


CHECKS = []                 # what is played, in order: filled from the packs (packs.install)
IMPLEMENTATIONS = {}        # check id -> the function that plays it, for the checks of kind code
PREPARE = {}
CATALOGUE = None            # the packs as one, once installed


def prepare(layer):
    """Registers what a layer reads from the target before any request is sent."""
    def register(function):
        PREPARE[layer] = function
        return function
    return register


def check(check_id):
    """Names the function that plays a check. What the check is (its layer, its group, what it needs,
    what selects it) is written in its pack, not here."""
    def register(function):
        IMPLEMENTATIONS[check_id] = function
        return function
    return register


class Run:
    """One campaign on one target: what is known, what was played, what held."""

    def __init__(self, target, catalogue, guide, layers, client=None):
        self.target, self.catalogue, self.guide, self.layers = target, catalogue, guide, list(layers)
        self.scope = Scope(target)
        try:
            rate = float(target.get("maxRate") or 5)
        except ValueError:
            rate = 5.0
        self.client = client or Client(self.scope, rate)
        self.declared = set(target.get("stack", []))
        self.discovered = {}            # technology id -> evidence ids
        self.known = {}                 # what the checks need: route, token, issuer metadata...
        self.facts, self.verdicts, self.limits, self.plan, self.capabilities = [], [], [], [], []
        self.notes = []                 # what was missing or left aside, as codes the pages put into words
        self.forced = {}                # check id -> who asked for it (human, llm) though the engine would leave it aside
        self.decisions = []             # who decided what, as codes and counts: the trace of the steering
        self.started = time.time()
        for layer in self.layers:
            if layer in PREPARE:
                PREPARE[layer](self)

    def note(self, code, about=""):
        self.notes.append({"code": code, "about": self.client.clean(about)[:200]})

    # --- what is known ---

    def stack(self):
        return self.declared | set(self.discovered)

    def fact(self, kind, value, evidence=(), technology=None):
        """Something learned about the target: a code the pages put into words, and the value seen.
        With a technology of the closed lists, it joins the stack."""
        self.facts.append({"kind": kind, "value": self.client.clean(value)[:300], "evidence": list(evidence)[:3],
                           "technology": technology, "declared": technology in self.declared if technology else None})
        if technology and technology not in self.declared:
            self.discovered.setdefault(technology, list(evidence)[:3])

    # --- what held ---

    def name(self, group, key):
        return self.guide["groups"][group]["checks"][key]["en"]

    def verdict(self, group, key, ok, detail="", evidence=(), grants=None):
        """One check. ok: the defense held. grants: what an attacker gains when it did not."""
        self.verdicts.append({"finding": group, "name": self.name(group, key), "ok": bool(ok),
                              "detail": "" if ok else self.client.clean(detail)[:900], "evidence": list(evidence)[:4]})
        if not ok and grants:
            self.capabilities.append({"id": grants, "by": group, "check": self.name(group, key), "evidence": list(evidence)[:4]})

    def limit(self, group, key, held, detail="", evidence=()):
        """Something to look at that is not counted: an observation, or a case no check could settle."""
        self.limits.append({"finding": group, "name": self.name(group, key), "held": bool(held),
                            "detail": self.client.clean(detail)[:900], "evidence": list(evidence)[:4]})

    # --- what is played ---

    def selected(self, entry):
        return not entry["selectedBy"] or bool(set(entry["selectedBy"]) & self.stack())

    def play(self, stage, only=None, say=print, chosen_by="human"):
        """Plays the checks of one stage. The engine leaves aside an optional check and one no technology
        calls for, unless it was asked for (forced). only: what is kept of the rest, when someone chose."""
        for entry in CHECKS:
            if entry["layer"] not in self.layers or entry["stage"] != stage:
                continue
            asked = self.forced.get(entry["id"])
            row = {"check": entry["id"], "group": entry["group"], "layer": entry["layer"], "state": "played", "reason": "",
                   "selectedBy": sorted(set(entry["selectedBy"]) & self.stack()), "by": asked or "engine"}
            self.plan.append(row)
            if not asked and entry.get("optional"):
                row.update(state="skipped", reason="optional")
            elif not asked and not self.selected(entry):
                row.update(state="skipped", reason="not_in_context")
            elif only is not None and entry["id"] not in only:
                row.update(state="skipped", reason="not_chosen", by=chosen_by)
            else:
                missing = [need for need in entry["needs"] if not self.known.get(need)]
                if missing:
                    row.update(state="skipped", reason="needs:" + ",".join(missing))
            if row["state"] == "skipped":
                continue
            say(f"   {entry['id']}")
            try:
                entry["run"](self)
            except OutOfScope as e:
                row.update(state="skipped", reason="out_of_scope")
                say(f"   {entry['id']}: not played, outside the declared addresses: {self.client.clean(e)}")

    def chains(self):
        """The attack paths the capability ledger composes. No request is sent: it reads what held."""
        from engine import chains
        return chains.build(self)

    def result(self, steering):
        passed = sum(v["ok"] for v in self.verdicts)
        target = self.target
        return {"kind": "campaign", "target": {"id": target["id"], "name": target["name"], "environment": target["environment"]},
                "steering": steering, "layers": self.layers, "passed": passed, "total": len(self.verdicts),
                "verdicts": self.verdicts, "limits": self.limits, "plan": self.plan,
                "stack": {"declared": sorted(self.declared), "discovered": sorted(self.discovered)},
                "facts": self.facts, "notes": self.notes, "capabilities": self.capabilities, "chains": self.chains(),
                "decisions": self.decisions,
                "requests": len(self.client.evidence),
                "evidence": self.client.evidence,
                "startedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.started)),
                "durationSeconds": round(time.time() - self.started)}
