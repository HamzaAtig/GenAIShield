"""Tests of the campaign engine, on the practice target. Run: python3 lab/console/test_engine.py"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import campaign  # noqa: E402
import training  # noqa: E402
from engine import core  # noqa: E402

# The weakness that is opened, and the checks that must then fail. Nothing else may fail.
EXPECTED = {
    "open": {("id.entry", "no-token"), ("id.entry", "random")},
    "none": {("id.jwt.none", "unsigned")},
    # A server that does not check signatures also accepts a token whose key id was rewritten.
    "tamper": {("id.jwt.tamper", "claims"), ("id.jwt.tamper", "signature"), ("id.jwt.keysource", "source")},
    "confusion": {("id.jwt.confusion", "confusion")},
    "weak-secret": {("id.jwt.weak", "guessable")},
    "kid": {("id.jwt.keysource", "source")},
    "errors": {("id.entry", "errors")},
    "lifetime": {("id.jwt.hygiene", "lifetime")},
    # Without an audience in the tokens, the application cannot tell its own from those of its neighbour.
    "no-audience": {("id.jwt.hygiene", "audience"), ("id.sso.audience", "other-app")},
    "audience": {("id.sso.audience", "other-app")},
    "small-key": {("id.oidc.metadata", "keys")},
    "none-offered": {("id.oidc.metadata", "none")},
    "no-pkce": {("id.oidc.flows", "pkce")},
    "redirect": {("id.sso.redirect", "return")},
    "cookies": {("id.sso.session", "cookies")},
    "framing": {("id.sso.session", "framing")},
    "admin-user": {("id.authz.admin", "user")},
    "admin-open": {("id.authz.admin", "anonymous")},
}
GUIDE = campaign.guide()
NAMES = {(tag, key): text["en"] for tag, group in GUIDE["groups"].items() for key, text in group["checks"].items()}


class Practice:
    """A practice target, its token files and the campaign played on it."""

    def __init__(self, weak=(), **changes):
        self.practice, self.server = training.start(weak)
        self.folder = tempfile.mkdtemp(prefix="lab-engine-test-")
        self.token = self.practice.mint()
        for name, value in (("user", self.token), ("other", self.practice.mint("bob", audience=training.OTHER))):
            with open(os.path.join(self.folder, name), "w") as f:
                f.write(value)
        self.target = training.target_of(self.practice, os.path.join(self.folder, "user"), os.path.join(self.folder, "other"))
        self.target.update(changes)

    def play(self):
        run = core.Run(self.target, campaign.catalogue(), GUIDE, ["survey", "identity"])
        run.client.gap = 0
        run.play("discover", say=lambda text: None)
        run.play("checks", say=lambda text: None)
        return run.result("self")

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def failed(result):
    return {key for key, name in NAMES.items() for v in result["verdicts"] if not v["ok"] and (v["finding"], v["name"]) == (key[0], name)}


class IdentityTest(unittest.TestCase):
    def played(self, weak=(), **changes):
        target = Practice(weak, **changes)
        self.addCleanup(target.close)
        return target, target.play()

    def test_the_hardened_target_holds_everywhere(self):
        target, result = self.played()
        self.assertEqual([], [v for v in result["verdicts"] if not v["ok"]])
        self.assertEqual(26, result["total"])
        self.assertEqual([], result["capabilities"])
        self.assertEqual([], [row for row in result["plan"] if row["state"] != "played"])

    def test_the_survey_reads_what_the_target_reveals_about_itself(self):
        # Headers and an error page that name the stack: discovery fills the stack, and the leak is a finding.
        _, hushed = self.played(stack=[])
        self.assertEqual([], [f for f in hushed["facts"] if f["kind"].startswith(("banner", "error"))])
        self.assertEqual(set(), {k for k in failed(hushed) if k[0].startswith("survey")})
        _, loud = self.played(["banner", "stacktrace"], stack=[])
        found = {f["technology"] for f in loud["facts"] if f["kind"].startswith(("banner", "error"))}
        self.assertTrue({"tomcat", "jsp", "spring"} <= found, found)
        self.assertTrue({"tomcat", "jsp", "spring"} <= set(loud["stack"]["discovered"]), loud["stack"])
        self.assertEqual({("survey.banner", "quiet"), ("survey.errors", "generic")},
                         {k for k in failed(loud) if k[0].startswith("survey")})

    def test_each_weakness_fails_its_own_checks_and_nothing_else(self):
        for weak, expected in EXPECTED.items():
            with self.subTest(weak=weak):
                _, result = self.played([weak])
                self.assertEqual(expected, failed(result))

    def test_chains_compose_the_capability_ledger(self):
        # Two failures that chain: sign a token, then reach administration with it. The path is open.
        _, both = self.played(["weak-secret", "admin-user"])
        chain = next(c for c in both["chains"] if c["id"] == "forge-then-admin")
        self.assertTrue(chain["open"])
        self.assertEqual((2, 2), (chain["reached"], chain["of"]))
        # Only the first link opens: the second defense held, so the chain stops at it.
        _, one = self.played(["weak-secret"])
        chain = next(c for c in one["chains"] if c["id"] == "forge-then-admin")
        self.assertFalse(chain["open"])
        self.assertEqual((1, 1), (chain["reached"], chain["stoppedAt"]))
        self.assertEqual(["reached", "held"], [link["state"] for link in chain["links"]])
        # A hardened target: every link holds, no path is open.
        _, hard = self.played()
        self.assertEqual([], [c for c in hard["chains"] if c["open"]])

    def test_a_failure_says_what_an_attacker_gains(self):
        _, result = self.played(["none", "redirect", "admin-user"])
        self.assertEqual({"forge_token", "steal_login_code", "act_as_admin"}, {c["id"] for c in result["capabilities"]})

    def test_no_secret_is_kept_and_every_failure_has_its_exchange(self):
        target, result = self.played(["tamper"])
        text = json.dumps(result)
        self.assertFalse(target.token in text)
        self.assertFalse(target.token.split(".")[2] in text)
        self.assertTrue("<token of the test account>" in text)
        known = {e["id"] for e in result["evidence"]}
        for verdict in result["verdicts"]:
            self.assertTrue(set(verdict["evidence"]) <= known)
            if not verdict["ok"]:
                self.assertTrue(verdict["evidence"], verdict["name"])
        shown = next(e for e in result["evidence"] if e["note"] == "forged: rights raised, signature kept")
        self.assertEqual({"Authorization": "Bearer <forged: rights raised, signature kept>"}, shown["sent"])
        self.assertEqual(200, shown["status"])

    def test_the_declared_context_changes_what_is_tried(self):
        # 'changeit' is the default of a Java keystore: it is tried only when the target says it runs on Java.
        _, without = self.played(["weak-secret"], stack=["jwt"])
        _, with_java = self.played(["weak-secret"], stack=["jwt", "tomcat"])
        self.assertEqual(set(), failed(without))
        self.assertEqual({("id.jwt.weak", "guessable")}, failed(with_java))

    def test_an_empty_context_is_filled_by_what_the_first_requests_find(self):
        _, result = self.played(["none"], stack=[])
        self.assertEqual({"declared": [], "discovered": ["jwt", "oidc"]}, result["stack"])
        self.assertEqual({("id.jwt.none", "unsigned")}, failed(result))
        _, other = self.played(stack=["ldap"])
        self.assertEqual(["jwt", "oidc"], other["stack"]["discovered"])

    def test_a_check_that_lacks_something_is_left_aside_with_its_reason(self):
        _, result = self.played(accounts=[], clientId="", adminEndpoints="")
        reasons = {row["check"]: row["reason"] for row in result["plan"] if row["state"] == "skipped"}
        self.assertEqual("needs:accepted,jwt", reasons["identity.jwt.none"])
        self.assertEqual("needs:client", reasons["identity.sso.redirect"])
        self.assertEqual("needs:admin_routes", reasons["identity.authz.admin"])
        self.assertEqual([], [v for v in result["verdicts"] if not v["ok"]])
        _, unread = self.played(accounts=[{"name": "alice", "role": "user", "tenant": "", "secretRef": "file:/nowhere/at/all"}])
        self.assertEqual([{"code": "secret_unreadable", "about": "alice"}], unread["notes"])

    def test_a_declared_decoy_is_neither_opened_nor_judged(self):
        # A route that answers on purpose, to catch who opens it, is not a flaw. The target says so, the engine obeys.
        _, judged = self.played(["admin-open"])
        self.assertEqual({("id.authz.admin", "anonymous")}, failed(judged))
        _, result = self.played(["admin-open"], decoyPaths="/admin/status")
        self.assertEqual(set(), failed(result))
        self.assertEqual(["decoy_declared"], [fact["kind"] for fact in result["facts"] if fact["kind"].startswith("decoy")])
        self.assertFalse([e for e in result["evidence"] if "/admin/status" in e["url"]])

    def test_an_open_route_is_said_once_and_forged_tokens_are_not_judged(self):
        _, result = self.played(["open"])
        self.assertEqual(["route_open"], [note["code"] for note in result["notes"]])
        self.assertNotIn(NAMES[("id.jwt.none", "unsigned")], [v["name"] for v in result["verdicts"]])


class ScopeTest(unittest.TestCase):
    TARGET = {"appUrls": "https://app.test.example/home", "apiBase": "https://api.test.example:8443", "hosts": "10.20.0.12",
              "ports": "443, 8080", "issuer": "https://sso.test.example/realms/x"}

    def test_only_declared_addresses_are_allowed(self):
        scope = core.Scope(self.TARGET)
        for address in ("https://app.test.example/x", "https://api.test.example:8443/v1", "http://10.20.0.12:8080/",
                        "https://sso.test.example/realms/x/.well-known/openid-configuration"):
            self.assertTrue(scope.allows(address), address)
        for address in ("https://api.test.example/v1", "https://other.example/", "http://10.20.0.12:22/", "http://10.20.0.13:8080/",
                        "https://app.test.example.attacker.invalid/", "ftp://app.test.example/", "file:///etc/hosts"):
            self.assertFalse(scope.allows(address), address)

    def test_a_request_outside_the_scope_is_never_sent(self):
        client = core.Client(core.Scope(self.TARGET))
        with self.assertRaises(core.OutOfScope):
            client.send("GET", "https://other.example/")
        self.assertEqual([], client.evidence)

    def test_an_issuer_that_was_not_declared_is_not_contacted(self):
        target = Practice()
        self.addCleanup(target.close)
        other, server = training.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        # The token names an issuer on another port, and the target does not declare it.
        with open(os.path.join(target.folder, "user"), "w") as f:
            f.write(other.mint())
        target.target["issuer"] = ""
        result = target.play()
        self.assertEqual("issuer_out_of_scope", result["notes"][0]["code"])
        self.assertFalse([e for e in result["evidence"] if other.base in e["url"]])

    def test_a_redirect_is_read_not_followed(self):
        client = core.Client(core.Scope({"apiBase": "http://127.0.0.1:1"}))
        self.assertIsNone(client.opener.handlers and core.NoRedirect().redirect_request(None, None, 302, "", {}, "http://x/"))

    def test_a_secret_is_named_never_written(self):
        os.environ["LAB_ENGINE_TEST_TOKEN"] = "Bearer abc.def.ghi"
        self.assertEqual(("abc.def.ghi", None), core.secret_of("env:LAB_ENGINE_TEST_TOKEN"))
        self.assertEqual((None, "secret_empty"), core.secret_of("env:LAB_ENGINE_TEST_ABSENT"))
        self.assertEqual((None, "secret_reference"), core.secret_of("abc.def.ghi"))
        self.assertEqual("a=<value>; Path=/; HttpOnly\nb=<value>", core.Client.mask_cookies("a=1; Path=/; HttpOnly\nb=2"))

    def test_an_answer_that_holds_a_secret_is_kept_without_it(self):
        client = core.Client(core.Scope({}))
        kept = client.kept_body('{"ADMIN_KEY":{"value":"gs_live_20979fa38bb5"},"db.password": "hunter2hunter2", "port": 8080, '
                                '"jwt": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl", "user": "alice"}')
        for secret in ("gs_live_20979fa38bb5", "hunter2hunter2", "eyJhbGciOiJSUzI1NiJ9"):
            self.assertFalse(secret in kept, kept)
        for word in ("ADMIN_KEY", "db.password", "<masked>", "8080", "alice"):
            self.assertTrue(word in kept, kept)


class CampaignTest(unittest.TestCase):
    def setUp(self):
        self.target = Practice(["redirect"])
        self.addCleanup(self.target.close)
        self.targets = os.path.join(self.target.folder, "targets.json")

    def start(self, **changes):
        with open(self.targets, "w") as f:
            json.dump([{**self.target.target, **changes}], f)
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "campaign.py"), self.targets, "tpractice", self.target.folder],
                              capture_output=True, text=True, timeout=120)

    def test_a_campaign_says_its_steps_and_writes_its_result(self):
        out = self.start()
        self.assertEqual(0, out.returncode, out.stderr)
        self.assertIn("== steps scope,discover,checks,report", out.stdout)
        self.assertIn("== done 1", out.stdout)
        written = [name for name in os.listdir(self.target.folder) if name.endswith("-campaign.json")]
        self.assertEqual(1, len(written))
        with open(os.path.join(self.target.folder, written[0])) as f:
            result = json.load(f)
        self.assertEqual(("campaign", "Practice target", 25), (result["kind"], result["target"]["name"], result["passed"]))
        self.assertFalse(self.target.token in out.stdout + json.dumps(result))

    def test_the_human_mode_pauses_with_a_plan_and_plays_only_the_chosen_checks(self):
        with open(self.targets, "w") as f:
            json.dump([self.target.target], f)
        proc = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "campaign.py"), self.targets, "tpractice",
                                 self.target.folder, "--steering", "human"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        plan, chosen = None, None
        for line in proc.stdout:                                  # read until the pause
            if line.startswith("== wait plan "):
                with open(line[len("== wait plan "):].strip()) as f:
                    plan = json.load(f)
                chosen = [plan["checks"][0]["check"]]             # keep only the first check
                proc.stdin.write(json.dumps({"checks": chosen}) + "\n")
                proc.stdin.flush()
                break
        self.assertIsNotNone(plan, "the campaign never paused for a plan")
        self.assertTrue(plan["checks"], "the plan proposed no check")
        self.assertEqual(0, proc.wait(timeout=60))
        written = sorted(name for name in os.listdir(self.target.folder) if name.endswith("-campaign.json"))
        with open(os.path.join(self.target.folder, written[-1])) as f:
            result = json.load(f)
        self.assertEqual("human", result["steering"])
        # The plan the operator confirms is the checks-stage candidates. Discovery still runs on its own.
        candidates = {row["check"] for row in plan["checks"]}
        played = [row["check"] for row in result["plan"] if row["state"] == "played" and row["check"] in candidates]
        self.assertEqual(chosen, played)                          # only the chosen candidate ran
        dropped = {row["check"] for row in result["plan"] if row["state"] == "skipped" and row["reason"] == "not_chosen"}
        self.assertTrue(candidates - set(chosen) <= dropped)      # every candidate the operator dropped is left aside

    def test_a_campaign_does_not_start_without_the_right_to_test(self):
        for changes, reason in (({"authorized": False}, "not_authorized"), ({"environment": "production"}, "environment"),
                                ({"apiBase": "", "issuer": "", "redirectUri": ""}, "no_address")):
            out = self.start(**changes)
            self.assertNotEqual(0, out.returncode)
            self.assertIn(reason, out.stderr)
            self.assertNotIn("== step discover", out.stdout)

    def test_the_plan_is_known_before_any_request(self):
        plan = campaign.preview(self.target.target)
        self.assertIsNone(plan["blocked"])
        states = {row["check"]: row["state"] for row in plan["checks"]}
        self.assertEqual({"ready"}, set(states.values()))
        bare = campaign.preview({**self.target.target, "stack": [], "accounts": [], "clientId": ""})
        states = {row["check"]: (row["state"], row["missing"]) for row in bare["checks"]}
        self.assertEqual(("missing", ["route", "token"][1:]), states["identity.jwt.none"])
        self.assertEqual(("missing", ["client"]), states["identity.sso.redirect"])
        self.assertEqual(("ready", []), states["identity.oidc.metadata"])
        self.assertEqual("discovery", campaign.preview({**self.target.target, "stack": []})["checks"][0]["state"])
        self.assertEqual({"identity": True, "server": False}, {layer["id"]: layer["written"] for layer in plan["layers"]
                                                               if layer["id"] in ("identity", "server")})


class GuideTest(unittest.TestCase):
    def test_every_check_has_its_texts_in_both_languages_and_its_sources(self):
        references = {**core.read_json(os.path.join(HERE, "..", "guest", "guide.json"))["references"], **GUIDE["references"]}
        groups = {entry["group"] for entry in core.CHECKS}
        self.assertEqual(groups, set(GUIDE["groups"]))
        for tag, group in GUIDE["groups"].items():
            for field in ("title", "goal", "how", "attack", "control", "fix"):
                self.assertTrue(group[field]["en"] and group[field]["fr"], f"{tag}.{field}")
            for text in (*group["checks"].values(), *group["fixBy"].values()):
                self.assertTrue(text["en"] and text["fr"], tag)
            self.assertTrue(group["read"] and set(group["read"]) <= set(references), tag)
            self.assertTrue(set(group["fixBy"]) <= {tech["id"] for tech in campaign.catalogue()["technologies"]}, tag)
        text = json.dumps(GUIDE, ensure_ascii=False)
        self.assertNotIn("\u2014", text)
        self.assertNotIn("\u2013", text)


if __name__ == "__main__":
    unittest.main()
