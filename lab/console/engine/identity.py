"""The identity layer: who may call, with which token, issued by whom.

Three families, chosen by what the target is made of (declared, or found by the first requests):
  tokens (JWT)         a token nobody signed, or that the caller rewrote, must be refused
  OpenID Connect       what the issuer publishes about itself must be sound
  single sign-on       the login must not hand its result to another site, nor to another application

Every request is a read. Nothing is created, changed or deleted on the target, and no account is locked.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import urllib.parse

from .core import check, lines, prepare, secret_of

LAYER = "identity"
TOKENS = ("jwt", "oidc", "sso", "keycloak")
SIGN_ON = ("sso", "keycloak", "oidc")
ATTACKER = "attacker.invalid"       # a name that never resolves (RFC 2606)
DIGESTS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
# Secrets people leave in place. The second list depends on what the target is made of.
GUESSES = ["", "secret", "password", "changeme", "key", "jwt", "123456", "admin", "test"]
GUESSES_BY_TECH = {"java": ["changeit"], "tomcat": ["changeit", "tomcat"], "websphere": ["WebAS", "changeit"],
                   "jboss": ["changeit", "jboss"], "spring": ["spring", "mySecretKey"], "keycloak": ["keycloak"],
                   "apigee": ["apigee"], "sso": ["sso"]}
# Cookies of a login page that hold no secret and are read by the page itself, by product.
READABLE_COOKIES = {"KC_AUTH_SESSION_HASH"}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def segment(value):
    return b64(json.dumps(value, separators=(",", ":")).encode())


def forge(header, payload, key=None, signature=""):
    """A token built here. With a key it is signed with the HMAC its header names, otherwise the signature is kept."""
    signing = segment(header) + "." + segment(payload)
    if key is not None:
        signature = b64(hmac.new(key, signing.encode(), DIGESTS.get(header.get("alg"), hashlib.sha256)).digest())
    return signing + "." + signature


def raised(payload):
    """The claims of an ordinary account, changed to ask for more, valid for one more hour."""
    claims = dict(payload)
    for name in ("roles", "groups"):
        if isinstance(claims.get(name), list):
            claims[name] = sorted({*map(str, claims[name]), "admin", "ADMIN"})
    if isinstance(claims.get("realm_access"), dict):
        claims["realm_access"] = {**claims["realm_access"], "roles": sorted({*claims["realm_access"].get("roles", []), "admin"})}
    for name in ("scope", "scp"):
        if isinstance(claims.get(name), str):
            claims[name] += " admin"
    claims["exp"] = int(time.time()) + 3600
    return claims


def der(tag, content):
    size = len(content)
    width = (size.bit_length() + 7) // 8
    head = bytes([size]) if size < 128 else bytes([0x80 | width]) + size.to_bytes(width, "big")
    return bytes([tag]) + head + content


def public_key_der(jwk):
    """The RSA public key of the issuer, in the form a library would load it (SubjectPublicKeyInfo)."""
    def integer(text):
        raw = unb64(text)
        return der(0x02, (b"\x00" if raw[0] & 0x80 else b"") + raw)
    rsa = der(0x30, integer(jwk["n"]) + integer(jwk["e"]))
    algorithm = der(0x30, bytes.fromhex("06092a864886f70d010101") + bytes.fromhex("0500"))
    return der(0x30, algorithm + der(0x03, b"\x00" + rsa))


def pem(label, raw):
    text = base64.b64encode(raw).decode()
    rows = "\n".join(text[i:i + 64] for i in range(0, len(text), 64))
    return f"-----BEGIN {label}-----\n{rows}\n-----END {label}-----\n".encode()


def parse(token):
    """(header, payload, parts) of a JWT, or None when the token is not one."""
    parts = token.split(".")
    try:
        header, payload = json.loads(unb64(parts[0])), json.loads(unb64(parts[1]))
    except (ValueError, IndexError):
        return None
    return (header, payload, parts) if len(parts) == 3 and isinstance(header, dict) and isinstance(payload, dict) else None


def loopback(host):
    return host in ("localhost", "127.0.0.1", "::1") or (host or "").endswith(".localhost")


def join(base, path):
    return path if re.match(r"https?://", path) else base.rstrip("/") + "/" + path.lstrip("/")


@prepare(LAYER)
def read_target(run):
    """What the target says about its identity layer. No request is sent here."""
    target, known = run.target, run.known
    bases = lines(target.get("apiBase")) + lines(target.get("appUrls"))
    if bases:
        paths = lines(target.get("probePath"))
        known["route"] = join(bases[0], paths[0]) if paths else bases[0]
        # A decoy answers on purpose and tells its owner who opened it: it is neither opened nor judged.
        decoys = {join(bases[0], path) for path in lines(target.get("decoyPaths"))}
        routes = [join(bases[0], path) for path in lines(target.get("adminEndpoints"))]
        known["admin_routes"] = [route for route in routes if route not in decoys][:10]
        for route in sorted(decoys):
            run.fact("decoy_declared", route)
    for role, name in (("user", "token"), ("other-app", "other_token")):
        account = next((a for a in target.get("accounts", []) if a.get("role") == role and a.get("secretRef")), None)
        if account is None:
            continue
        value, problem = secret_of(account["secretRef"])
        if problem:
            run.note(problem, account["name"])
            continue
        known[name] = value
        run.client.hide(value, f"token of {account['name'] or role}")
    known["client"] = target.get("clientId", "")
    known["redirect"] = next(iter(lines(target.get("redirectUri")) + lines(target.get("appUrls"))), "")
    known["issuer_declared"] = target.get("issuer", "").strip()


def refused(status):
    return status in (401, 403) or 300 <= status < 400


def bearer(run, value, name, note=""):
    return run.client.send("GET", run.known["route"], {"Authorization": "Bearer " + value},
                           shown={"Authorization": f"Bearer <{name}>"}, note=note or name)


# --- first requests: what the target is ---

@check("identity.entry", LAYER, "id.entry", needs=("route",), stage="discover")
def entry(run):
    known = run.known
    bare = run.client.send("GET", known["route"], note="no token")
    if bare.status == 0:
        run.limit("id.entry", "reachable", False, bare.body, [bare.evidence])
        known["route"] = None
        return
    run.verdict("id.entry", "no-token", refused(bare.status), f"status {bare.status} without a token", [bare.evidence],
                grants="reach_without_token")
    junk = bearer(run, secrets.token_urlsafe(32), "random value")
    run.verdict("id.entry", "random", not 200 <= junk.status < 300, f"status {junk.status} with a random value as a token",
                [junk.evidence], grants="reach_without_token")
    known["forged"] = True
    if junk.status >= 500:
        known.setdefault("token_errors", {})["a random value"] = (junk.status, junk.evidence)
    if "bearer" in bare.headers.get("www-authenticate", "").lower():
        run.fact("auth_bearer", "", [bare.evidence])
    if not known.get("token"):
        return
    real = bearer(run, known["token"], "token of the test account", "the test account (control)")
    if refused(bare.status):
        accepted = not refused(real.status) and 0 < real.status < 500
        run.verdict("id.entry", "control", accepted,
                    f"status {real.status} with the token of the test account. Is the token expired?", [real.evidence])
        if accepted:
            known["baseline"], known["accepted"] = bare.status, real.status
    else:
        # The route answers to everyone: a forged token would prove nothing.
        run.note("route_open", known["route"])
    token = parse(known["token"])
    if token:
        known["jwt"] = token
        header, payload, _ = token
        run.fact("token_jwt", str(header.get("alg", "?")), [real.evidence], "jwt")
        if payload.get("iss"):
            run.fact("issuer_named", str(payload["iss"]), [real.evidence])


@check("identity.issuer", LAYER, "id.oidc.metadata", stage="discover")
def issuer(run):
    known = run.known
    payload = known["jwt"][1] if known.get("jwt") else {}
    address = known.get("issuer_declared") or str(payload.get("iss", ""))
    if not address.startswith("http"):
        return
    known["issuer"] = address
    if not run.scope.allows(address):
        run.note("issuer_out_of_scope", address)
        return
    found = run.client.send("GET", address.rstrip("/") + "/.well-known/openid-configuration", note="what the issuer publishes")
    metadata = found.json() if found.status == 200 else None
    if not isinstance(metadata, dict) or "issuer" not in metadata:
        run.note("issuer_metadata_missing", f"status {found.status}")
        return
    known["metadata"], known["metadata_evidence"] = metadata, found.evidence
    run.fact("issuer_oidc", address, [found.evidence], "oidc")
    if "/realms/" in address and "/protocol/openid-connect/" in str(metadata.get("token_endpoint", "")):
        run.fact("issuer_keycloak", address, [found.evidence], "keycloak")
    keys_at = str(metadata.get("jwks_uri", ""))
    if keys_at and run.scope.allows(keys_at):
        keys = run.client.send("GET", keys_at, note="the public keys of the issuer")
        listed = (keys.json() or {}).get("keys") if keys.status == 200 else None
        if isinstance(listed, list) and listed:
            known["jwks"], known["jwks_evidence"] = listed, keys.evidence
    elif keys_at:
        run.note("keys_out_of_scope", keys_at)


# --- tokens ---

def play_forged(run, tokens):
    """Sends each forged token to the protected route. Returns the accepted ones and the evidence to show."""
    known, accepted, shown = run.known, {}, []
    known["forged"] = True
    for name, value in tokens.items():
        answer = bearer(run, value, "forged: " + name)
        if answer.status == known["accepted"]:
            accepted[name] = answer.status
            shown.insert(0, answer.evidence)
        else:
            if answer.status >= 500 or answer.status == 0:
                known.setdefault("token_errors", {})[name] = (answer.status, answer.evidence)
            if not shown:
                shown.append(answer.evidence)       # one refusal, as an example of what the target answers
    return accepted, shown


def judge(run, group, key, tokens):
    accepted, shown = play_forged(run, tokens)
    run.verdict(group, key, not accepted, f"{len(tokens)} tokens sent, accepted: {accepted}", shown, grants="forge_token")


@check("identity.jwt.none", LAYER, "id.jwt.none", TOKENS, ("accepted", "jwt"))
def unsigned(run):
    header, payload, _ = run.known["jwt"]
    tokens = {}
    for alg in ("none", "None", "NONE", "nOnE"):
        token = forge({"alg": alg, "typ": "JWT"}, raised(payload))
        tokens[f"alg {alg}"] = token
        tokens[f"alg {alg}, two parts"] = token.rstrip(".")
        tokens[f"alg {alg}, key id kept"] = forge({**header, "alg": alg}, raised(payload))
    judge(run, "id.jwt.none", "unsigned", tokens)


@check("identity.jwt.tamper", LAYER, "id.jwt.tamper", TOKENS, ("accepted", "jwt"))
def tampered(run):
    _, payload, (head, body, signature) = run.known["jwt"]

    def changed(change):
        claims = dict(payload)
        change(claims)
        return head + "." + segment(claims) + "." + signature
    judge(run, "id.jwt.tamper", "claims", {
        "rights raised, signature kept": head + "." + segment(raised(payload)) + "." + signature,
        "other subject, signature kept": changed(lambda c: c.update(sub="00000000-0000-0000-0000-000000000000")),
        "later expiry, signature kept": changed(lambda c: c.update(exp=int(time.time()) + 86400)),
        "other audience, signature kept": changed(lambda c: c.update(aud="another-application")),
    })
    judge(run, "id.jwt.tamper", "signature", {
        "signature cut": head + "." + body + "." + signature[:-4],
        "signature removed": head + "." + body + ".",
        "a random signature": head + "." + body + "." + b64(hashlib.sha256(signature.encode()).digest() * 8),
    })


@check("identity.jwt.confusion", LAYER, "id.jwt.confusion", TOKENS, ("accepted", "jwt", "jwks"))
def confusion(run):
    _, payload, _ = run.known["jwt"]
    tokens = {}
    for key in [k for k in run.known["jwks"] if k.get("kty") == "RSA" and k.get("n") and k.get("e")][:4]:
        spki = public_key_der(key)
        tried = {"public key, PEM": pem("PUBLIC KEY", spki), "public key, PEM without last newline": pem("PUBLIC KEY", spki).rstrip(b"\n"),
                 "public key, DER": spki, "modulus": unb64(key["n"]), "key as JSON": json.dumps(key).encode()}
        for cert in key.get("x5c", [])[:1]:
            raw = base64.b64decode(cert)
            tried.update({"certificate, PEM": pem("CERTIFICATE", raw), "certificate, DER": raw})
        for name, secret in tried.items():
            tokens[f"HS256 with the {name}"] = forge({"alg": "HS256", "typ": "JWT", "kid": key.get("kid", "")}, raised(payload), secret)
    if tokens:
        judge(run, "id.jwt.confusion", "confusion", tokens)


@check("identity.jwt.weak", LAYER, "id.jwt.weak", TOKENS, ("accepted", "jwt"))
def weak(run):
    _, payload, _ = run.known["jwt"]
    guesses = list(GUESSES)
    for tech in sorted(run.stack()):
        guesses += GUESSES_BY_TECH.get(tech, [])
    # The name of the target and of its hosts: what a team in a hurry types.
    guesses += [word for word in re.findall(r"[a-z0-9]{3,}", run.target["name"].lower())][:4]
    guesses = list(dict.fromkeys(guesses))[:24]
    tokens = {f"{alg} signed with '{secret}'": forge({"alg": alg, "typ": "JWT"}, raised(payload), secret.encode())
              for secret in guesses for alg in DIGESTS}
    run.known["guesses"] = len(guesses)
    judge(run, "id.jwt.weak", "guessable", tokens)


@check("identity.jwt.keysource", LAYER, "id.jwt.keysource", TOKENS, ("accepted", "jwt"))
def key_source(run):
    header, payload, (_, _, signature) = run.known["jwt"]
    tokens = {}
    for kid, secret in (("../../../../../../dev/null", b""), ("/dev/null", b""), ("../../../../../../etc/hostname", b"\n"),
                        ("x' UNION SELECT 'key' -- ", b"key")):
        tokens[f"HS256, key id {kid}"] = forge({"alg": "HS256", "typ": "JWT", "kid": kid}, raised(payload), secret)
        tokens[f"key id {kid}, signature kept"] = forge({**header, "kid": kid}, raised(payload), signature=signature)
    for field in ("jku", "x5u"):
        tokens[f"{field} that points to another site"] = forge({**header, field: f"https://{ATTACKER}/keys.json"},
                                                               raised(payload), signature=signature)
    tokens["key carried by the token itself (jwk)"] = forge({**header, "alg": "HS256", "jwk": {"kty": "oct", "k": b64(b"key")}},
                                                           raised(payload), b"key")
    judge(run, "id.jwt.keysource", "source", tokens)


@check("identity.jwt.hygiene", LAYER, "id.jwt.hygiene", TOKENS, ("jwt",))
def hygiene(run):
    header, payload, _ = run.known["jwt"]
    alg = str(header.get("alg", ""))
    run.verdict("id.jwt.hygiene", "asymmetric", alg[:2] in ("RS", "ES", "PS", "Ed"), f"the token is signed with {alg}")
    exp, issued = payload.get("exp"), payload.get("iat") or payload.get("nbf")
    life = exp - issued if isinstance(exp, (int, float)) and isinstance(issued, (int, float)) else None
    run.verdict("id.jwt.hygiene", "lifetime", life is not None and life <= 3600,
                "the token has no expiry or no issue date" if life is None else f"the token lives {round(life / 60)} minutes")
    run.verdict("id.jwt.hygiene", "audience", bool(payload.get("aud")), "the token names no audience (aud)")


# --- OpenID Connect ---

@check("identity.oidc.metadata", LAYER, "id.oidc.metadata", needs=("metadata",))
def metadata(run):
    known = run.known
    meta, proof = known["metadata"], [known["metadata_evidence"]]
    address = urllib.parse.urlsplit(known["issuer"])
    run.verdict("id.oidc.metadata", "issuer", str(meta.get("issuer", "")).rstrip("/") == known["issuer"].rstrip("/"),
                f"asked at {known['issuer']}, it names itself {meta.get('issuer')}", proof)
    run.verdict("id.oidc.metadata", "https", address.scheme == "https" or loopback(address.hostname),
                f"the issuer is reached over {address.scheme}", proof)
    algorithms = meta.get("id_token_signing_alg_values_supported") or []
    run.verdict("id.oidc.metadata", "none", "none" not in [str(a).lower() for a in algorithms],
                f"signing algorithms published: {algorithms}", proof)
    if known.get("jwks"):
        small = {k.get("kid", "?"): len(unb64(k["n"]).lstrip(b"\x00")) * 8 for k in known["jwks"]
                 if k.get("kty") == "RSA" and k.get("n")}
        small = {kid: bits for kid, bits in small.items() if bits < 2048}
        run.verdict("id.oidc.metadata", "keys", not small, f"RSA keys under 2048 bits: {small}", [known["jwks_evidence"]])


@check("identity.oidc.flows", LAYER, "id.oidc.flows", needs=("metadata",))
def flows(run):
    meta, proof = run.known["metadata"], [run.known["metadata_evidence"]]
    methods = meta.get("code_challenge_methods_supported") or []
    run.verdict("id.oidc.flows", "pkce", "S256" in methods, f"code challenge methods published: {methods or 'none'}", proof)
    implicit = [r for r in meta.get("response_types_supported") or [] if "token" in str(r).split()]
    run.limit("id.oidc.flows", "implicit", not implicit, f"response types published: {implicit or 'no implicit one'}", proof)
    grants = meta.get("grant_types_supported") or []
    run.limit("id.oidc.flows", "password", "password" not in grants, f"grant types published: {grants or 'not listed'}", proof)


# --- single sign-on ---

def login_form(text):
    low = text.lower()
    return "<form" in low and re.search(r"type=[\"']?password", low) is not None


def authorize(run, redirect, note):
    """Asks the issuer to start a login that returns to the given address. Follows one hop, inside the issuer only."""
    known = run.known
    verifier = b64(secrets.token_bytes(32))
    query = urllib.parse.urlencode({
        "response_type": "code", "client_id": known["client"], "redirect_uri": redirect, "scope": "openid",
        "state": secrets.token_urlsafe(8), "nonce": secrets.token_urlsafe(8),
        "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"})
    endpoint = str(known["metadata"]["authorization_endpoint"])
    answer = run.client.send("GET", endpoint + ("&" if "?" in endpoint else "?") + query, note=note)
    place = urllib.parse.urljoin(endpoint, answer.headers.get("location", ""))
    if 300 <= answer.status < 400 and urllib.parse.urlsplit(place).hostname == urllib.parse.urlsplit(endpoint).hostname \
            and run.scope.allows(place):
        return run.client.send("GET", place, note=note + ", next page"), answer
    return answer, answer


@check("identity.sso.redirect", LAYER, "id.sso.redirect", SIGN_ON, ("metadata", "client", "redirect"))
def return_address(run):
    known = run.known
    if "authorization_endpoint" not in known["metadata"] or not run.scope.allows(str(known["metadata"]["authorization_endpoint"])):
        run.note("login_out_of_scope", str(known["metadata"].get("authorization_endpoint", "")))
        return
    good = urllib.parse.urlsplit(known["redirect"])
    page, _ = authorize(run, known["redirect"], "the declared return address (control)")
    if not (page.status == 200 and login_form(page.body)):
        run.limit("id.sso.redirect", "control", False,
                  f"status {page.status}, no login form: check the client id and the return address of the target", [page.evidence])
        return
    known["login_page"] = page
    tail = good.path or "/"
    variants = {
        "another site": f"https://{ATTACKER}{tail}",
        "the real name as a prefix of another site": f"{good.scheme}://{good.hostname}.{ATTACKER}{tail}",
        "the real name before an @": f"{good.scheme}://{good.netloc}@{ATTACKER}{tail}",
        "a path that climbs out": known["redirect"].rstrip("/") + "/../../" + secrets.token_hex(4),
    }
    if good.scheme == "https":
        variants["the same address without TLS"] = "http://" + good.netloc + tail
    accepted, shown = {}, []
    for name, address in variants.items():
        answer, first = authorize(run, address, "return address: " + name)
        sent_away = urllib.parse.urlsplit(first.headers.get("location", "")).hostname or ""
        if (300 <= first.status < 400 and sent_away.endswith(ATTACKER)) or (answer.status == 200 and login_form(answer.body)):
            accepted[name] = address
            shown.insert(0, first.evidence)
        elif not shown:
            shown.append(first.evidence)
    run.verdict("id.sso.redirect", "return", not accepted, f"return addresses accepted: {accepted}", shown,
                grants="steal_login_code")


@check("identity.sso.session", LAYER, "id.sso.session", SIGN_ON, ("login_page",))
def login_page(run):
    page = run.known["login_page"]
    secure = urllib.parse.urlsplit(str(run.known["metadata"]["authorization_endpoint"])).scheme == "https"
    wrong = {}
    for cookie in [c for c in page.headers.get("set-cookie", "").split("\n") if "=" in c]:
        name = cookie.split("=", 1)[0].strip()
        flags = [part.strip().lower() for part in cookie.split(";")[1:]]
        lacks = [flag for flag, there in (("HttpOnly", "httponly" in flags or name in READABLE_COOKIES),
                                          ("Secure", "secure" in flags or not secure),
                                          ("SameSite", any(f.startswith("samesite=") for f in flags))) if not there]
        if lacks:
            wrong[name] = lacks
    if page.headers.get("set-cookie"):
        run.verdict("id.sso.session", "cookies", not wrong, f"cookies of the login page that lack a flag: {wrong}", [page.evidence])
    framing = page.headers.get("x-frame-options", "").lower() in ("deny", "sameorigin") \
        or "frame-ancestors" in page.headers.get("content-security-policy", "").lower()
    run.verdict("id.sso.session", "framing", framing, "the login page may be shown inside a page of another site", [page.evidence])


@check("identity.sso.audience", LAYER, "id.sso.audience", needs=("accepted", "other_token"))
def audience(run):
    answer = bearer(run, run.known["other_token"], "token issued for another application")
    run.verdict("id.sso.audience", "other-app", answer.status != run.known["accepted"],
                f"status {answer.status} with a token issued for another application", [answer.evidence], grants="replay_token")


# --- rights ---

@check("identity.authz.admin", LAYER, "id.authz.admin", needs=("admin_routes",))
def admin_routes(run):
    known = run.known
    open_to_all, open_to_user, shown = {}, {}, []
    for route in known["admin_routes"]:
        bare = run.client.send("GET", route, note="administration route, no token")
        if 200 <= bare.status < 300:
            open_to_all[route] = bare.status
            shown.insert(0, bare.evidence)
        elif known.get("token"):
            mine = run.client.send("GET", route, {"Authorization": "Bearer " + known["token"]},
                                   shown={"Authorization": "Bearer <token of the test account>"},
                                   note="administration route, ordinary account")
            if 200 <= mine.status < 300:
                open_to_user[route] = mine.status
                shown.insert(0, mine.evidence)
        if not shown:
            shown.append(bare.evidence)
    run.verdict("id.authz.admin", "anonymous", not open_to_all, f"answered without a token: {open_to_all}", shown,
                grants="act_as_admin")
    if known.get("token"):
        run.verdict("id.authz.admin", "user", not open_to_user, f"answered to an ordinary account: {open_to_user}", shown,
                    grants="act_as_admin")


# --- last: what the forged tokens did to the target ---

@check("identity.entry.errors", LAYER, "id.entry", needs=("forged",))
def clean_refusal(run):
    errors = run.known.get("token_errors", {})
    run.verdict("id.entry", "errors", not errors,
                f"server errors on a forged token: { {name: status for name, (status, _) in errors.items()} }",
                [proof for _, proof in list(errors.values())[:3]])
