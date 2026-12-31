"""Server layer: the transport hardening a server owes any caller. All read-only.

Three groups. The response headers that keep a browser safe. The methods a server should refuse.
The default management application a server ships with, which must not be reachable. The first two
hold for any server; the third is played only for the servers that ship such an application, named
in the declared stack or found by the survey.

No request here attacks. Headers are read from one answer. TRACE is sent once and the answer read.
A default management path is read once, to see whether it answers at all."""
import re

from .core import check, prepare, lines, OutOfScope

LAYER = "server"

# A security header, and the check key it answers. Presence is the check; a real one would read the value.
SECURITY_HEADERS = (
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "referrer"),
    ("permissions-policy", "permissions"),
)
# The default management application a server ships with. It should be removed, so it should not answer.
DEFAULT_APPS = {
    "tomcat": ("/manager/html", "/host-manager/html"),
    "jboss": ("/admin-console/", "/management"),
    "websphere": ("/ibm/console", "/admin"),
}


def join(base, path):
    return path if re.match(r"https?://", path) else base.rstrip("/") + "/" + path.lstrip("/")


@prepare(LAYER)
def read_base(run):
    """The address the server checks read: the same base the survey used, or the declared base."""
    if not run.known.get("base"):
        bases = lines(run.target.get("apiBase")) + lines(run.target.get("appUrls"))
        if bases:
            paths = lines(run.target.get("probePath"))
            run.known["base"] = join(bases[0], paths[0]) if paths else bases[0]
            run.known["root"] = bases[0]


@check("server.headers", LAYER, "srv.headers", needs=("base",))
def headers(run):
    """The response headers that keep a browser from guessing a type, leaking a referrer, or framing a page."""
    answer = run.client.send("GET", run.known["base"], note="reading the response headers")
    if answer.status == 0:
        run.limit("srv.headers", "reachable", False, answer.body, [answer.evidence])
        return
    present = answer.headers
    for header, key in SECURITY_HEADERS:
        run.verdict("srv.headers", key, bool(present.get(header)),
                    f"{header}: {present.get(header) or 'absent'}", [answer.evidence])
    # A page is kept out of a frame by X-Frame-Options or by frame-ancestors in the content security policy.
    framed_out = bool(present.get("x-frame-options")) or "frame-ancestors" in present.get("content-security-policy", "").lower()
    run.verdict("srv.headers", "frame", framed_out,
                "a frame rule is set" if framed_out else "no X-Frame-Options and no frame-ancestors", [answer.evidence])
    # Strict transport security only has meaning over https: on http a browser ignores it.
    if run.known["base"].lower().startswith("https"):
        run.verdict("srv.headers", "hsts", bool(present.get("strict-transport-security")),
                    f"strict-transport-security: {present.get('strict-transport-security') or 'absent'}", [answer.evidence])
    else:
        run.limit("srv.headers", "http", False, "the server is reached over http, so transport security cannot apply",
                  [answer.evidence])


@check("server.methods", LAYER, "srv.methods", needs=("base",))
def methods(run):
    """TRACE echoes the request back. A server that answers it opens a cross-site tracing path."""
    answer = run.client.send("TRACE", run.known["base"], note="a TRACE request")
    run.verdict("srv.methods", "trace", not 200 <= answer.status < 300,
                f"status {answer.status} to TRACE" + (" (the request was echoed)" if 200 <= answer.status < 300 else ""),
                [answer.evidence])


@check("server.manage", LAYER, "srv.manage", selected_by=tuple(DEFAULT_APPS), needs=("root",))
def manage(run):
    """The management application a server ships with, reachable where it should have been removed."""
    exposed, shown = {}, []
    for tech in sorted(set(DEFAULT_APPS) & run.stack()):
        for path in DEFAULT_APPS[tech]:
            try:
                answer = run.client.send("GET", join(run.known["root"], path), note="a default management path")
            except OutOfScope:
                continue
            if 200 <= answer.status < 300:
                exposed[path] = answer.status
                shown.append(answer.evidence)
    run.verdict("srv.manage", "default", not exposed,
                f"default management paths that answer: {exposed}" if exposed else "no default management path answers",
                shown[:4])
