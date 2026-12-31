"""A practice target for the campaign engine: an application and its token issuer, on this Mac only.

    python3 lab/console/training.py [--port 8795] [--weak none,redirect,...]

It is deliberately breakable. Each name given to --weak opens one known weakness, so that a check
can be seen failing for the right reason, and holding when the weakness is closed. With no name it
is the hardened version: every check of the engine must hold.

It listens on 127.0.0.1 only and holds no real data. Never put it on a network.
"""
import base64
import hashlib
import hmac
import http.server
import json
import secrets
import sys
import threading
import time
import urllib.parse

WEAKNESSES = {
    "open": "the protected route answers without a token",
    "none": "tokens that say they are not signed are accepted",
    "tamper": "the signature of a token is not checked",
    "confusion": "HS256 is accepted with the public key as its secret",
    "weak-secret": "HS256 is accepted with the secret 'changeit'",
    "kid": "the key id of a token is used as a file path",
    "errors": "a token that cannot be read gives a server error",
    "lifetime": "tokens live for a day",
    "no-audience": "tokens name no audience",
    "audience": "a token issued for another application is accepted",
    "small-key": "the issuer signs with a 1024-bit key",
    "none-offered": "the issuer says it can issue unsigned tokens",
    "no-pkce": "the issuer does not offer PKCE",
    "redirect": "any return address that starts like the registered one is accepted",
    "cookies": "the cookies of the login page have no flag",
    "framing": "the login page can be framed",
    "admin-user": "the administration route answers to an ordinary account",
    "admin-open": "the administration route answers without a token",
    "banner": "the headers name the server and the application code, with a version",
    "stacktrace": "an error page names the framework and shows a stack trace",
    "headers": "the answers carry no X-Content-Type-Options, Referrer-Policy or Permissions-Policy",
    "trace": "the server answers a TRACE request",
    "manager": "a default management application answers at /manager/html",
}
CLIENT, AUDIENCE, OTHER = "practice-app", "practice-app", "other-app"
REGISTERED = "http://127.0.0.1/callback"
KEYS = {}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def probable_prime(n, rounds=24):
    if n < 4 or n % 2 == 0:
        return n in (2, 3)
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def prime(bits):
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if all(n % p for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)) and probable_prime(n):
            return n


def rsa_key(bits):
    """An RSA key made at start, kept for the life of the process. It signs practice tokens only."""
    if bits not in KEYS:
        e = 65537
        while True:
            p, q = prime(bits // 2), prime(bits // 2)
            if p != q and (p - 1) % e and (q - 1) % e:
                break
        n = p * q
        KEYS[bits] = {"n": n, "e": e, "d": pow(e, -1, (p - 1) * (q - 1)), "kid": f"practice-{bits}", "bits": bits}
    return KEYS[bits]


SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def padded(message, size):
    digest = SHA256_PREFIX + hashlib.sha256(message).digest()
    return int.from_bytes(b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest, "big")


def der(tag, content):
    size = len(content)
    width = (size.bit_length() + 7) // 8
    return bytes([tag]) + (bytes([size]) if size < 128 else bytes([0x80 | width]) + size.to_bytes(width, "big")) + content


def public_pem(key):
    def integer(value):
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return der(0x02, (b"\x00" if raw[0] & 0x80 else b"") + raw)
    rsa = der(0x30, integer(key["n"]) + integer(key["e"]))
    spki = der(0x30, der(0x30, bytes.fromhex("06092a864886f70d010101") + bytes.fromhex("0500")) + der(0x03, b"\x00" + rsa))
    text = base64.b64encode(spki).decode()
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(text[i:i + 64] for i in range(0, len(text), 64))
            + "\n-----END PUBLIC KEY-----\n").encode()


class Practice:
    """The state of one practice target: its weaknesses, its key, its address."""

    def __init__(self, weak=()):
        unknown = set(weak) - set(WEAKNESSES)
        if unknown:
            raise SystemExit(f"Unknown weakness: {sorted(unknown)}. Known: {sorted(WEAKNESSES)}")
        self.weak = set(weak)
        self.key = rsa_key(1024 if "small-key" in self.weak else 2048)
        self.base = ""

    @property
    def issuer(self):
        return self.base + "/issuer"

    def mint(self, user="alice", roles=("user",), audience=AUDIENCE):
        """A token as the issuer would sign it."""
        now = int(time.time())
        claims = {"iss": self.issuer, "sub": user, "roles": list(roles), "iat": now,
                  "exp": now + (86400 if "lifetime" in self.weak else 300)}
        if "no-audience" not in self.weak:
            claims["aud"] = audience
        signing = b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": self.key["kid"]}).encode()) + "." \
            + b64(json.dumps(claims).encode())
        size = self.key["bits"] // 8
        signature = pow(padded(signing.encode(), size), self.key["d"], self.key["n"]).to_bytes(size, "big")
        return signing + "." + b64(signature)

    def claims_of(self, token):
        """The claims of a token the application accepts, None otherwise. Raises ValueError on a token it cannot read."""
        parts = token.split(".")
        if len(parts) == 2:
            parts.append("")
        if len(parts) != 3:
            raise ValueError("shape")
        header, claims = json.loads(unb64(parts[0])), json.loads(unb64(parts[1]))
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise ValueError("shape")
        alg, signing = str(header.get("alg", "")), (parts[0] + "." + parts[1]).encode()
        if alg.lower() == "none":
            signed = "none" in self.weak
        elif alg in ("HS256", "HS384", "HS512"):
            digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
            keys = []
            if "confusion" in self.weak:
                keys.append(public_pem(self.key))
            if "weak-secret" in self.weak:
                keys.append(b"changeit")
            if "kid" in self.weak and "dev/null" in str(header.get("kid", "")):
                keys.append(b"")
            signed = any(hmac.compare_digest(b64(hmac.new(k, signing, digest).digest()), parts[2]) for k in keys)
        elif alg == "RS256":
            if "tamper" in self.weak:
                signed = True
            else:
                size = self.key["bits"] // 8
                raw = unb64(parts[2])
                signed = len(raw) == size and pow(int.from_bytes(raw, "big"), self.key["e"], self.key["n"]) == padded(signing, size)
        else:
            signed = False
        if not signed or claims.get("iss") != self.issuer or not isinstance(claims.get("exp"), (int, float)) \
                or claims["exp"] < time.time():
            return None
        if "audience" not in self.weak and "no-audience" not in self.weak and claims.get("aud") != AUDIENCE:
            return None
        return claims

    def metadata(self):
        out = {"issuer": self.issuer, "authorization_endpoint": self.issuer + "/authorize",
               "token_endpoint": self.issuer + "/token", "jwks_uri": self.issuer + "/jwks",
               "response_types_supported": ["code"], "grant_types_supported": ["authorization_code", "refresh_token"],
               "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"],
               "code_challenge_methods_supported": ["S256"]}
        if "none-offered" in self.weak:
            out["id_token_signing_alg_values_supported"].append("none")
        if "no-pkce" in self.weak:
            del out["code_challenge_methods_supported"]
        return out

    def jwks(self):
        key = self.key
        return {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": key["kid"],
                          "n": b64(key["n"].to_bytes(key["bits"] // 8, "big")), "e": b64(key["e"].to_bytes(3, "big"))}]}

    def return_allowed(self, address):
        if "redirect" in self.weak:
            return address.startswith(REGISTERED.rsplit("/", 1)[0])     # a prefix match: the classic mistake
        return address == REGISTERED


def handler(practice):
    class Handler(http.server.BaseHTTPRequestHandler):
        # The Server header. With the banner weakness it names the product and a version.
        server_version = "Apache-Coyote/1.1" if "banner" in practice.weak else "practice"
        sys_version = ""

        def log_message(self, *args):
            pass

        def reply(self, status, body, kind="application/json", headers=()):
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            if "banner" in practice.weak:
                self.send_header("X-Powered-By", "Servlet/4.0; JSP/2.3")
            # Transport hardening headers, on every answer unless the weakness opens them.
            if "headers" not in practice.weak:
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Permissions-Policy", "geolocation=(), camera=()")
            if "framing" not in practice.weak:
                self.send_header("X-Frame-Options", "DENY")
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def caller(self):
            """The claims of the caller, None without a valid token. Raises ValueError on an unreadable token."""
            given = self.headers.get("Authorization", "")
            if not given.startswith("Bearer "):
                return None
            try:
                return practice.claims_of(given[7:])
            except (ValueError, TypeError, KeyError) as e:
                if "errors" in practice.weak:
                    raise ValueError(str(e)) from e
                return None

        def do_TRACE(self):
            # A hardened server refuses TRACE. The weakness answers it, echoing the request.
            if "trace" in practice.weak:
                return self.reply(200, "TRACE " + self.path, "message/http")
            self.reply(405, {"error": "method_not_allowed"})

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            query = urllib.parse.parse_qs(url.query)
            if url.path in ("/manager/html", "/host-manager/html"):
                if "manager" in practice.weak:
                    return self.reply(200, "<html><title>Tomcat Manager</title></html>", "text/html; charset=utf-8")
                return self.reply(404, {"error": "not_found"})
            if url.path == "/issuer/.well-known/openid-configuration":
                return self.reply(200, practice.metadata())
            if url.path == "/issuer/jwks":
                return self.reply(200, practice.jwks())
            if url.path == "/issuer/authorize":
                return self.authorize(query)
            try:
                claims = self.caller()
            except ValueError:
                return self.reply(500, {"error": "Internal Server Error", "trace": "TokenParser.parse(TokenParser.java:42)"})
            if url.path == "/api/me":
                if claims is None and "open" not in practice.weak:
                    return self.reply(401, {"error": "unauthorized"}, headers=[("WWW-Authenticate", "Bearer")])
                return self.reply(200, {"user": (claims or {}).get("sub", "anonymous")})
            if url.path == "/admin/status":
                if "admin-open" in practice.weak:
                    return self.reply(200, {"status": "up", "settings": "practice"})
                if claims is None:
                    return self.reply(401, {"error": "unauthorized"}, headers=[("WWW-Authenticate", "Bearer")])
                if "admin" not in claims.get("roles", []) and "admin-user" not in practice.weak:
                    return self.reply(403, {"error": "forbidden"})
                return self.reply(200, {"status": "up", "settings": "practice"})
            if "stacktrace" in practice.weak:
                return self.reply(404, "<html><body><h1>Whitelabel Error Page</h1><div>type=Not Found, status=404</div>"
                                       "<pre>org.springframework.web.servlet.NoHandlerFoundException: No endpoint "
                                       "GET " + url.path + "</pre></body></html>", "text/html; charset=utf-8")
            self.reply(404, {"error": "not_found"})

        def authorize(self, query):
            address = query.get("redirect_uri", [""])[0]
            if query.get("client_id", [""])[0] != CLIENT or not practice.return_allowed(address):
                return self.reply(400, "<h1>Invalid request</h1>", "text/html; charset=utf-8")
            flags = "" if "cookies" in practice.weak else "; HttpOnly; SameSite=Lax"
            headers = [("Set-Cookie", f"PRACTICE_LOGIN={secrets.token_hex(8)}; Path=/issuer{flags}")]
            if "framing" not in practice.weak:
                headers += [("Content-Security-Policy", "frame-ancestors 'none'")]
            self.reply(200, "<html><title>Sign in</title><form method='post'><input name='username'>"
                            "<input type='password' name='password'><button>Sign in</button></form></html>",
                       "text/html; charset=utf-8", headers)

    return Handler


def start(weak=(), port=0):
    """Starts a practice target in this process. Returns (practice, server): server.shutdown() stops it."""
    practice = Practice(weak)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler(practice))
    practice.base = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return practice, server


def target_of(practice, token_file, other_file="", stack=("jwt", "oidc", "sso", "java", "tomcat")):
    """The practice target, described the way a person would describe it on the Targets page."""
    accounts = [{"name": "alice", "role": "user", "tenant": "", "secretRef": "file:" + token_file}]
    if other_file:
        accounts.append({"name": "bob (other application)", "role": "other-app", "tenant": "", "secretRef": "file:" + other_file})
    return {"id": "tpractice", "name": "Practice target", "environment": "test", "description": "Runs on this Mac only.",
            "appType": "api", "appUrls": "", "apiBase": practice.base, "probePath": "/api/me", "openapi": "", "apiInclude": "",
            "apiExclude": "", "hosts": "", "ports": "", "adminEndpoints": "/admin/status", "decoyPaths": "", "issuer": practice.issuer,
            "clientId": CLIENT, "redirectUri": REGISTERED, "stack": sorted(stack), "ranges": "", "origin": "inside",
            "partners": [], "accounts": accounts, "window": "", "maxRate": "50", "destructive": False, "contact": "",
            "authorized": True, "authorizationRef": "practice"}


def main():
    port, weak, args = 8795, [], sys.argv[1:]
    while args:
        arg = args.pop(0)
        if arg == "--port" and args:
            port = int(args.pop(0))
        elif arg == "--weak" and args:
            weak = [w for w in args.pop(0).split(",") if w]
        else:
            raise SystemExit("Use: training.py [--port 8795] [--weak a,b]\n" +
                             "\n".join(f"  {name:<13} {text}" for name, text in WEAKNESSES.items()))
    practice, server = start(weak, port)
    print(f"Practice target: {practice.base}  (issuer {practice.issuer})\nWeaknesses open: {sorted(practice.weak) or 'none'}\n"
          f"A token for alice, valid five minutes:\n{practice.mint()}\nCtrl-C to stop it.", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
