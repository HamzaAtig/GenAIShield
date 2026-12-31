"""Tests of the console server. Run:  python3 lab/console/test_server.py"""
import http.client
import http.server
import json
import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server  # noqa: E402


def verdict(finding, name, ok=True):
    return {"finding": finding, "name": name, "ok": ok, "detail": ""}


def write(folder, stamp, verdicts, limits=(), commit="0000000"):
    with open(os.path.join(folder, f"{stamp}-observe-probes.json"), "w") as f:
        json.dump({"commit": commit, "sentinelMode": "observe", "verdicts": verdicts, "limits": list(limits),
                   "passed": sum(v["ok"] for v in verdicts), "total": len(verdicts), "durationSeconds": 61}, f)


class IndexTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        write(self.folder, "20260101-090000", [verdict("base", "no token: 401"), verdict("F9", "ROT13 is refused")])
        write(self.folder, "20260102-090000", [verdict("base", "no token: 401", False), verdict("F9", "ROT13 is refused"),
                                               verdict("AX10", "no header names the server or its version")],
              limits=[{"finding": "H2", "name": "x", "held": False, "detail": ""}])
        write(self.folder, "20260103-090000", [verdict("base", "no token: 401"), verdict("F9", "ROT13 is refused", False)])
        # Files of another kind are left out, they do not break the list.
        with open(os.path.join(self.folder, "20260104-090000-observe-probes.json"), "w") as f:
            json.dump({"mode": "OBSERVE", "detection": {}}, f)
        with open(os.path.join(self.folder, "notes.md"), "w") as f:
            f.write("not a result")
        self.index = server.Index(self.folder)

    def test_lists_runs_newest_first_with_their_counts(self):
        page = self.index.runs()
        self.assertEqual(3, page["total"])
        self.assertEqual(["20260103-090000", "20260102-090000", "20260101-090000"], [r["id"] for r in page["items"]])
        second = page["items"][1]
        self.assertEqual((2, 3, 1, 1), (second["passed"], second["total"], second["failed"], second["limits"]))
        self.assertEqual("2026-01-02T09:00:00", second["at"])
        self.assertEqual(61, second["duration"])

    def test_the_worst_severity_of_a_run_comes_from_its_failed_groups(self):
        by_id = {r["id"]: r for r in self.index.runs()["items"]}
        self.assertIsNone(by_id["20260101-090000"]["worst"])
        self.assertEqual("critical", by_id["20260102-090000"]["worst"])   # base
        self.assertEqual("high", by_id["20260103-090000"]["worst"])       # F9

    def test_filters_by_day_status_and_words(self):
        self.assertEqual(["20260102-090000"], [r["id"] for r in self.index.runs(since="2026-01-02", until="2026-01-02")["items"]])
        self.assertEqual(2, self.index.runs(status="failing")["total"])
        self.assertEqual(1, self.index.runs(status="clean")["total"])
        # A failed check is found by its name, in English and in French.
        self.assertEqual(["20260103-090000"], [r["id"] for r in self.index.runs(q="rot13")["items"]])
        self.assertEqual(["20260102-090000"], [r["id"] for r in self.index.runs(q="sans jeton")["items"]])
        self.assertEqual(0, self.index.runs(q="100%")["total"])
        self.assertEqual(3, self.index.runs(since="not a day")["total"])

    def test_pages_are_bounded(self):
        page = self.index.runs(page=2, size=2)
        self.assertEqual((3, 2, 2, 1), (page["total"], page["page"], page["pages"], len(page["items"])))
        self.assertEqual(2, self.index.runs(page=99, size=2)["page"])
        self.assertEqual(server.PAGE_MAX, self.index.runs(size=100000)["size"])

    def test_a_run_says_what_changed_since_the_one_before(self):
        run = self.index.run("20260102-090000")
        self.assertEqual("20260101-090000", run["previous"]["id"])
        self.assertEqual("20260103-090000", run["next"])
        self.assertEqual([{"finding": "base", "name": "no token: 401"}], run["changes"]["regressed"])
        self.assertEqual(1, len(run["changes"]["added"]))
        last = self.index.run("20260103-090000")
        self.assertEqual([{"finding": "base", "name": "no token: 401"}], last["changes"]["fixed"])
        self.assertEqual([{"finding": "F9", "name": "ROT13 is refused"}], last["changes"]["regressed"])
        self.assertEqual(1, len(last["changes"]["removed"]))
        self.assertIsNone(self.index.run("20260101-090000")["changes"])
        self.assertIsNone(self.index.run("20991231-000000"))

    def test_the_ledger_remembers_each_failure_across_the_runs(self):
        ledger = {(e["finding"], e["name"]): e for e in self.index.ledger("lab")}
        base, rot = ledger[("base", "no token: 401")], ledger[("F9", "ROT13 is refused")]
        # Failed in the second run, held again in the third: fixed, and it says since which run.
        self.assertEqual(("fixed", "20260103-090000", 1, 0), (base["state"], base["sinceRun"], base["failedRuns"], base["comebacks"]))
        self.assertEqual(("open", "20260103-090000", 1), (rot["state"], rot["sinceRun"], rot["failedRuns"]))
        self.assertEqual(2, len(ledger))                          # a check that never failed is not in it
        write(self.folder, "20260105-090000", [verdict("base", "no token: 401", False), verdict("F9", "ROT13 is refused", False)])
        ledger = {(e["finding"], e["name"]): e for e in self.index.ledger("lab")}
        self.assertEqual(("open", 1, 2), tuple(ledger[("base", "no token: 401")][k] for k in ("state", "comebacks", "failedRuns")))
        self.assertEqual(("20260103-090000", 2), tuple(ledger[("F9", "ROT13 is refused")][k] for k in ("sinceRun", "failedRuns")))
        self.assertEqual(["open", "open"], [e["state"] for e in self.index.overview("lab")["ledger"]])

    def test_a_retest_is_compared_with_the_run_it_plays_again(self):
        def campaign_file(stamp, verdicts, **more):
            with open(os.path.join(self.folder, f"{stamp}-campaign.json"), "w") as f:
                json.dump({"kind": "campaign", "target": {"id": "tone", "name": "One", "environment": "test"}, "steering": "pseudo",
                           "verdicts": verdicts, "limits": [], "durationSeconds": 3, **more}, f)
        campaign_file("20260201-090000", [verdict("id.entry", "a", False), verdict("id.jwt.none", "b", False), verdict("srv.headers", "c")])
        campaign_file("20260202-090000", [verdict("id.entry", "a"), verdict("id.jwt.none", "b", False)], retestOf="20260201-090000",
                      retest={"fixed": [{"finding": "id.entry", "name": "a"}], "open": [{"finding": "id.jwt.none", "name": "b"}],
                              "notReplayed": []})
        campaign_file("20260203-090000", [verdict("id.entry", "a"), verdict("id.jwt.none", "b"), verdict("srv.headers", "c")])
        retest = self.index.run("20260202-090000")
        self.assertEqual(("20260201-090000", "20260201-090000"), (retest["retestOf"], retest["previous"]["id"]))
        self.assertEqual(([{"finding": "id.entry", "name": "a"}], []), (retest["changes"]["fixed"], retest["changes"]["removed"]))
        self.assertEqual(1, len(retest["campaign"]["retest"]["open"]))
        # The next full run is compared with the full run before it, not with the part a retest played.
        full = self.index.run("20260203-090000")
        self.assertEqual("20260201-090000", full["previous"]["id"])
        self.assertEqual(2, len(full["changes"]["fixed"]))
        self.assertEqual([], full["changes"]["added"])
        self.assertEqual({"fixed"}, {e["state"] for e in self.index.ledger("tone")})

    def test_a_new_file_appears_and_a_removed_one_goes(self):
        write(self.folder, "20260105-090000", [verdict("base", "no token: 401")])
        os.remove(os.path.join(self.folder, "20260101-090000-observe-probes.json"))
        self.assertEqual(["20260105-090000", "20260103-090000", "20260102-090000"], [r["id"] for r in self.index.runs()["items"]])
        overview = self.index.overview()
        self.assertEqual("20260105-090000", overview["latest"]["id"])
        self.assertEqual(["20260102-090000", "20260103-090000", "20260105-090000"], [r["id"] for r in overview["trend"]])


class LauncherTest(unittest.TestCase):
    def run_script(self, script):
        launcher = server.Launcher(["/bin/sh", "-c", script])
        self.assertTrue(launcher.start())
        for _ in range(100):
            state = launcher.snapshot()
            if state["state"] != "running":
                return state
            time.sleep(0.05)
        self.fail("the run did not end")

    def test_follows_the_steps_and_finds_the_result(self):
        state = self.run_script("echo '== step reset'; echo '== step prepare'; echo '== step start'; echo '== step probes'; "
                                "echo 'Written: lab/results/20260101-090000-observe-probes.json'; echo '== step stop'; "
                                "echo '== done 1'; exit 1")
        self.assertEqual("done", state["state"])   # a failed check is a finished run
        self.assertEqual(["done"] * 5, [s["state"] for s in state["steps"]])
        self.assertEqual("20260101-090000", state["resultId"])
        self.assertEqual(1, state["exitCode"])

    def test_a_step_that_breaks_marks_the_run_as_failed(self):
        state = self.run_script("echo '== step reset'; echo '== step prepare'; echo 'Commit your changes first'; exit 1")
        self.assertEqual("failed", state["state"])
        self.assertEqual(["done", "failed", "pending", "pending", "pending"], [s["state"] for s in state["steps"]])
        self.assertIn("Commit your changes first", state["log"])

    def test_only_one_run_at_a_time(self):
        launcher = server.Launcher(["/bin/sh", "-c", "echo '== step reset'; sleep 5"])
        self.assertTrue(launcher.start())
        self.assertFalse(launcher.start())
        launcher.process.kill()
        launcher.process.wait()


class Served(unittest.TestCase):
    """A console server on a folder of its own, and a way to call it."""

    @classmethod
    def setUpClass(cls):
        folder = tempfile.mkdtemp()
        write(folder, "20260101-090000", [verdict("base", "no token: 401")])
        server.Handler.token = "test-token"
        server.Handler.index = server.Index(folder)
        server.Handler.launcher = server.Launcher(["/bin/sh", "-c", "true"])
        server.Handler.targets = server.Targets(os.path.join(folder, "targets.json"))
        server.Handler.results = folder
        cls.folder = folder
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        server.Handler.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def call(self, method, path, token="test-token", host=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", server.Handler.port, timeout=5)
        headers = {"Host": host or f"127.0.0.1:{server.Handler.port}"}
        if token:
            headers["Authorization"] = "Bearer " + token
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        answer = response.status, response.read(), dict(response.getheaders())
        connection.close()
        return answer

class HttpTest(Served):
    def test_the_api_needs_the_token(self):
        self.assertEqual(401, self.call("GET", "/api/runs", token=None)[0])
        self.assertEqual(401, self.call("GET", "/api/runs", token="wrong")[0])
        self.assertEqual(401, self.call("POST", "/api/launch", token=None, body="{}")[0])
        status, body, headers = self.call("GET", "/api/runs")
        self.assertEqual(200, status)
        self.assertEqual(1, json.loads(body)["total"])
        self.assertEqual("nosniff", headers["X-Content-Type-Options"])
        self.assertEqual("no-store", headers["Cache-Control"])

    def test_another_host_name_is_refused(self):
        self.assertEqual(403, self.call("GET", "/api/runs", host="evil.example")[0])
        self.assertEqual(403, self.call("POST", "/api/launch", host="evil.example:80", body="{}")[0])

    def test_unknown_runs_and_routes_are_404(self):
        self.assertEqual(404, self.call("GET", "/api/runs/20991231-000000")[0])
        self.assertEqual(404, self.call("GET", "/api/runs/..%2f..%2fetc")[0])
        self.assertEqual(404, self.call("GET", "/api/nothing")[0])
        self.assertEqual(200, self.call("GET", "/api/runs/20260101-090000")[0])

    def test_the_guide_comes_in_both_languages(self):
        guide = json.loads(self.call("GET", "/api/guide")[1])
        self.assertEqual(set(guide["en"]["groups"]), set(guide["fr"]["groups"]))
        for tag, group in guide["en"]["groups"].items():
            self.assertIn(group["severity"], server.RANK, tag)
            self.assertIn(group["family"], guide["en"]["families"], tag)
            self.assertIn(group["family"], guide["fr"]["families"], tag)

    def test_a_page_path_never_leaves_the_built_folder(self):
        status, body, _ = self.call("GET", "/../../lab.conf", token=None)
        self.assertNotIn(b"ARTEX_COMMIT", body)
        self.assertIn(status, (200, 503))


    def test_a_target_is_kept_with_the_chains_its_technologies_allow(self):
        target = {"name": " Test app ", "apiBase": "https://api.test.example", "stack": ["jwt", "apigee", "oracle", "jwt"],
                  "partners": [{"name": "IdP", "url": "https://idp.test.example", "allowed": "yes"}],
                  "accounts": [{"name": "alice", "role": "user", "tenant": "a", "secretRef": "env:ALICE_TOKEN", "password": "x"}],
                  "authorized": True, "unknown": "dropped"}
        status, body, _ = self.call("PUT", "/api/targets/t1abc", body=json.dumps(target))
        self.assertEqual(status, 200)
        saved = json.loads(body)
        self.assertEqual((saved["name"], saved["stack"], saved["environment"]), ("Test app", ["apigee", "jwt", "oracle"], "test"))
        self.assertNotIn("unknown", saved)
        self.assertEqual(saved["partners"][0]["allowed"], False)     # only a real true counts as an agreement
        self.assertNotIn("password", saved["accounts"][0])           # a secret is named, never kept
        listed = json.loads(self.call("GET", "/api/targets")[1])["items"]
        self.assertEqual(listed[0]["proposed"]["combos"], ["gateway-then-token"])
        self.assertEqual(json.loads(self.call("DELETE", "/api/targets/t1abc")[1]), {"deleted": True})
        self.assertEqual(json.loads(self.call("GET", "/api/targets")[1])["items"], [])

    def test_a_value_outside_the_lists_is_refused(self):
        for wrong, field in (({"stack": ["websphere", "cobol"]}, "stack"), ({"environment": "production"}, "environment"),
                             ({"origin": "moon"}, "origin"), ({"name": "x" * 121}, "name"), ({"accounts": "alice"}, "accounts"),
                             ({"accounts": [{"name": "a", "role": "boss"}]}, "accounts"),
                             # A token typed where its place is expected would be written to a file: refused.
                             ({"accounts": [{"name": "a", "role": "user", "secretRef": "eyJhbGciOi.eyJzdWIi.c2ln"}]}, "accounts")):
            status, body, _ = self.call("PUT", "/api/targets/t2", body=json.dumps(wrong))
            self.assertEqual((status, json.loads(body)), (400, {"error": "invalid_target", "field": field}))
        self.assertEqual(400, self.call("PUT", "/api/targets/..%2Fx", body="{}")[0])
        self.assertEqual(400, self.call("PUT", "/api/targets/t2", body="{not json")[0])
        self.assertEqual(json.loads(self.call("GET", "/api/targets")[1])["items"], [])

    def test_changing_a_target_needs_the_token_and_the_right_host(self):
        self.assertEqual(401, self.call("PUT", "/api/targets/t3", token=None, body="{}")[0])
        self.assertEqual(401, self.call("DELETE", "/api/targets/t3", token="wrong")[0])
        self.assertEqual(403, self.call("PUT", "/api/targets/t3", host="evil.example", body="{}")[0])
        self.assertEqual(404, self.call("PUT", "/api/launch", body="{}")[0])

    def test_the_lists_are_whole_in_both_languages(self):
        stack = json.loads(self.call("GET", "/api/stack")[1])
        layers = {layer["id"] for layer in stack["layers"]}
        ids = [tech["id"] for tech in stack["technologies"]]
        self.assertEqual(len(ids), len(set(ids)))
        for tech in stack["technologies"]:
            self.assertIn(tech["layer"], layers)
            self.assertTrue(tech["adds"]["en"] and tech["adds"]["fr"])
        for combo in stack["combos"]:
            self.assertTrue(combo["title"]["fr"] and combo["why"]["fr"])
            for group in combo["needs"]:
                self.assertTrue(set(group) <= set(ids))
        self.assertNotRegex(json.dumps(stack, ensure_ascii=False), "[\u2013\u2014]")
        self.assertEqual(server.combos_of(["apache", "tomcat", "struts"], stack),
                         ["path-mismatch", "upload-then-run", "admin-around-front"])



class CampaignHttpTest(Served):
    """A campaign on a declared target, from the plan to the report, through the API."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.refresh = staticmethod(server.practice_target(cls.folder, server.Handler.targets))

    def wait(self):
        deadline = time.time() + 60
        while time.time() < deadline:
            run = json.loads(self.call("GET", "/api/launch")[1])["run"]
            if run["state"] != "running":
                return run
            time.sleep(0.3)
        self.fail("the campaign did not end")

    def test_the_plan_of_a_target_is_given_before_any_request(self):
        plan = json.loads(self.call("GET", "/api/targets/tpractice/plan")[1])
        self.assertIsNone(plan["blocked"])
        self.assertEqual({"ready"}, {row["state"] for row in plan["checks"]})
        self.assertEqual(404, self.call("GET", "/api/targets/tnone/plan")[0])
        self.assertEqual(401, self.call("GET", "/api/targets/tpractice/plan", token=None)[0])

    def test_a_campaign_runs_and_its_report_holds_the_proof(self):
        self.refresh()
        status, body, _ = self.call("POST", "/api/launch", body=json.dumps({"mode": "campaign", "target": "tpractice"}))
        self.assertEqual(202, status, body)
        started = json.loads(body)["run"]
        self.assertEqual(("campaign", "Practice target"), (started["kind"], started["target"]["name"]))
        self.assertEqual(409, self.call("POST", "/api/launch", body=json.dumps({"mode": "campaign", "target": "tpractice"}))[0])
        run = self.wait()
        self.assertEqual("done", run["state"], run["log"])
        self.assertEqual(["scope", "discover", "checks", "report"], [step["name"] for step in run["steps"]])
        report = json.loads(self.call("GET", "/api/runs/" + run["resultId"])[1])
        self.assertEqual(("campaign", "tpractice"), (report["kind"], report["target"]["id"]))
        guide = json.loads(self.call("GET", "/api/guide")[1])
        failed = {v["finding"] for v in report["verdicts"] if not v["ok"]}
        self.assertEqual({"id.sso.redirect", "id.sso.session", "id.authz.admin", "id.jwt.weak"}, failed)
        self.assertEqual("critical", report["worst"])
        for tag in failed:
            # What failed has its correction in both languages, and its exchange with the target.
            self.assertTrue(guide["en"]["groups"][tag]["fix"] and guide["fr"]["groups"][tag]["fix"])
        proof = {e["id"] for e in report["campaign"]["evidence"]}
        for v in report["verdicts"]:
            if not v["ok"]:
                self.assertTrue(v["evidence"] and set(v["evidence"]) <= proof)
            self.assertIn(v["name"], guide["fr"]["checks"])
        # The battery and the campaign do not mix: each subject has its own history and its own comparison.
        subjects = {s["id"]: s for s in json.loads(self.call("GET", "/api/subjects")[1])["items"]}
        self.assertEqual({"lab", "tpractice"}, set(subjects))
        self.assertIsNone(report["previous"])
        self.assertEqual(1, json.loads(self.call("GET", "/api/runs?subject=lab")[1])["total"])
        self.assertEqual("tpractice", json.loads(self.call("GET", "/api/overview")[1])["subject"])
        self.assertEqual("lab", json.loads(self.call("GET", "/api/overview?subject=lab")[1])["subject"])
        self.assertEqual(1, json.loads(self.call("GET", "/api/runs?q=practice")[1])["total"])

    def test_a_retest_is_started_only_for_a_failed_campaign_of_the_same_target(self):
        self.refresh()
        launch = lambda **body: self.call("POST", "/api/launch", body=json.dumps({"mode": "campaign", "target": "tpractice", **body}))  # noqa: E731
        self.assertEqual(404, launch(retestOf="20200101-000000")[0])
        self.assertEqual(404, launch(retestOf="../../etc/passwd")[0])
        self.assertEqual(202, launch()[0])
        first = self.wait()
        self.assertEqual("done", first["state"], first["log"])
        time.sleep(1.1)
        self.assertEqual(202, launch(retestOf=first["resultId"], steering="llm")[0])
        second = self.wait()
        self.assertEqual("done", second["state"], second["log"])
        report = json.loads(self.call("GET", "/api/runs/" + second["resultId"])[1])
        self.assertEqual((first["resultId"], first["resultId"]), (report["retestOf"], report["previous"]["id"]))
        self.assertEqual("retest", report["campaign"]["decisions"][0]["action"])
        self.assertTrue(report["campaign"]["retest"]["open"])
        self.assertTrue(0 < report["total"] < json.loads(self.call("GET", "/api/runs/" + first["resultId"])[1])["total"])
        ledger = json.loads(self.call("GET", "/api/overview?subject=tpractice")[1])["ledger"]
        self.assertTrue(ledger and {"open"} == {entry["state"] for entry in ledger})
        self.assertTrue(all(entry["failedRuns"] >= 2 for entry in ledger))   # the first campaign, then its retest

    def test_the_guide_carries_the_frameworks_of_each_group(self):
        guide = json.loads(self.call("GET", "/api/guide")[1])["en"]
        self.assertIn("8.5", guide["groups"]["id.jwt.none"]["maps"]["iso27002"])
        self.assertEqual("Secure authentication", guide["frameworks"]["iso27002"]["entries"]["8.5"]["title"])

    def test_a_campaign_is_refused_on_a_target_that_may_not_be_tested(self):
        target = {"name": "Not confirmed", "apiBase": "https://api.test.example", "authorized": False}
        self.assertEqual(200, self.call("PUT", "/api/targets/tnoright", body=json.dumps(target))[0])
        status, body, _ = self.call("POST", "/api/launch", body=json.dumps({"mode": "campaign", "target": "tnoright"}))
        self.assertEqual((409, {"error": "not_authorized"}), (status, json.loads(body)))
        self.assertEqual(404, self.call("POST", "/api/launch", body=json.dumps({"mode": "campaign", "target": "tnone"}))[0])
        self.assertEqual(401, self.call("POST", "/api/launch", token=None, body=json.dumps({"mode": "campaign", "target": "tpractice"}))[0])
        self.call("DELETE", "/api/targets/tnoright")


class DemoTest(unittest.TestCase):
    """The demo mode: invented runs in a folder of their own, and a played run."""

    def setUp(self):
        self.demo = server.load_demo()
        self.folder = tempfile.mkdtemp()
        self.demo.build(self.folder)
        self.index = server.Index(self.folder)

    def test_the_story_fills_every_page(self):
        page = self.index.runs(size=50)
        self.assertEqual(page["total"], len(self.demo.STORY))
        latest = self.index.overview()["latest"]
        self.assertEqual((latest["failed"], latest["worst"]), (2, "high"))
        self.assertEqual(len(latest["changes"]["regressed"]), 2)
        self.assertTrue(latest["version"]["subject"].startswith("Demo:"))
        self.assertIn("critical", {run["worst"] for run in page["items"]})
        self.assertIn(0, {run["failed"] for run in page["items"]})

    def test_a_played_run_ends_with_a_new_result(self):
        launcher = server.Launcher([sys.executable, "-I", os.path.join(os.path.dirname(server.__file__), "demo.py"),
                                    "run", self.folder], turn_off=False)
        self.assertTrue(launcher.start())
        deadline = time.time() + 30
        while launcher.snapshot()["state"] == "running" and time.time() < deadline:
            time.sleep(0.2)
        state = launcher.snapshot()
        self.assertEqual(state["state"], "done")
        self.assertEqual([step["state"] for step in state["steps"]], ["done"] * 5)
        self.assertIsNotNone(self.index.run(state["resultId"]))
        self.assertEqual(self.index.runs(size=50)["total"], len(self.demo.STORY) + 1)

    def test_the_demo_never_names_the_lab(self):
        self.assertTrue(self.demo.LAB["demo"])
        self.assertFalse(self.demo.LAB["campaignExists"])


if __name__ == "__main__":
    unittest.main()
