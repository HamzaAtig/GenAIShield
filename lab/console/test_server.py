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


class HttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.mkdtemp()
        write(folder, "20260101-090000", [verdict("base", "no token: 401")])
        server.Handler.token = "test-token"
        server.Handler.index = server.Index(folder)
        server.Handler.launcher = server.Launcher(["/bin/sh", "-c", "true"])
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


if __name__ == "__main__":
    unittest.main()
