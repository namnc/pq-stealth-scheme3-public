#!/usr/bin/env python3
"""Exercise the NIST workflow's Python steps with local fixtures and a fake GitHub API."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import re
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parent.parent
ACVP = ROOT / "crates/kem/tests/acvp"
WORKFLOW = (ROOT / ".github/workflows/ml-kem-acvp.yml").read_text()
CHECK, REPORT = [textwrap.dedent(block) for block in re.findall(
    r"        shell: python\n        run: \|\n((?:          [^\n]*\n|\n)+)", WORKFLOW)]
PINNED = (ACVP / "SHA256SUMS").read_text().splitlines()[0].split("/tree/")[1].split("/")[0]
UPSTREAM = "b" * 40
SOURCE = "gen-val/src/crypto/src/NIST.CVP.ACVTS.Libraries.Crypto/MLKEM/MLKEM.cs"
MARKER = "<!-- nist-mlkem1024-monitor -->"
STATE = "<!-- nist-mlkem1024-state:" + "c" * 64 + " -->"


class NistWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.files = {
            "ML-KEM-keyGen-FIPS203": "keyGen.json",
            "ML-KEM-encapDecap-FIPS203": "encapDecap.json",
            "ML-KEM-encapDecap-FIPS203-tr1": "encapDecap-tr1.json",
        }
        self.docs = {}
        self.http_error = None
        for name in self.files.values():
            data = (ACVP / name).read_bytes()
            (self.root / name).write_bytes(data)
            self.docs[name] = json.loads(data)
        (self.root / "SHA256SUMS").write_bytes((ACVP / "SHA256SUMS").read_bytes())
        self.tree = {"truncated": False, "tree": [
            {"type": "blob", "path": SOURCE, "sha": "a" * 40},
            {"type": "blob", "path": "gen-val/src/crypto/SHA/sha3.cs", "sha": "a" * 40},
        ]}
        self.new_tree = copy.deepcopy(self.tree)
        self.env = {
            "GITHUB_STEP_SUMMARY": str(self.root / "summary"),
            "GITHUB_OUTPUT": str(self.root / "output"),
        }

    def check(self, revision=UPSTREAM) -> dict:
        def nist(url, timeout):
            self.assertIsInstance(url, str)  # The read job sends no token to NIST.
            api = "https://api.github.com/repos/usnistgov/ACVP-Server/"
            if url == api + "commits/master":
                data = {"sha": revision}
            elif url == api + f"git/trees/{PINNED}?recursive=1":
                data = self.tree
            elif url == api + f"git/trees/{revision}?recursive=1":
                data = self.new_tree
            else:
                base = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{revision}/gen-val/json-files/"
                self.assertTrue(url.startswith(base) and url.endswith("/internalProjection.json"), url)
                name = self.files[url.removeprefix(base).split("/")[0]]
                if self.http_error is not None:
                    raise HTTPError(url, self.http_error, "NIST response", {}, None)
                data = self.docs[name]
            return io.BytesIO(json.dumps(data).encode())

        previous = Path.cwd()
        try:
            os.chdir(self.root)
            with patch.dict(os.environ, self.env), patch("urllib.request.urlopen", side_effect=nist):
                exec(compile(CHECK, "NIST check step", "exec"), {})
        finally:
            os.chdir(previous)
        output = self.root / "output"
        fields = {}
        if output.exists():
            lines = iter(output.read_text().splitlines())
            for line in lines:
                if "<<" in line:
                    key, delimiter = line.split("<<", 1)
                    value = []
                    for line in lines:
                        if line == delimiter:
                            break
                        value.append(line)
                    fields[key] = "\n".join(value)
                else:
                    key, value = line.split("=", 1)
                    fields[key] = value
            output.unlink()
        return fields

    def mutate_vector(self, parameter="ML-KEM-1024") -> None:
        group = next(g for g in self.docs["encapDecap-tr1.json"]["testGroups"]
                     if g["parameterSet"] == parameter and g["keyFormat"] == "seed")
        group["tests"][0]["k"] = "00" * 32

    def report(self, pages, result="failure") -> list:
        env = {"GITHUB_API_URL": "https://api.github.com", "GITHUB_REPOSITORY": "owner/repo",
               "GITHUB_SERVER_URL": "https://github.com", "GITHUB_RUN_ID": "123",
               "GH_TOKEN": "temporary-test-token", "NIST_TEST_RESULT": result,
               "NIST_REPORT": "NIST cases changed.", "NIST_FINGERPRINT": "c" * 64}
        calls = []

        def github(request, timeout):
            self.assertTrue(request.full_url.startswith("https://api.github.com/repos/owner/repo/issues"))
            self.assertEqual(request.headers["Authorization"], "Bearer temporary-test-token")
            method = request.get_method()
            payload = json.loads(request.data) if request.data is not None else None
            calls.append((method, request.full_url, payload))
            if method == "GET":
                data = pages[int(request.full_url.rsplit("page=", 1)[1]) - 1]
            else:
                data = {"number": 42, "html_url": "https://github.com/owner/repo/issues/42"}
            return io.BytesIO(json.dumps(data).encode())

        with patch.dict(os.environ, env), patch("urllib.request.urlopen", side_effect=github):
            with contextlib.redirect_stdout(io.StringIO()) as log:
                exec(compile(REPORT, "NIST report step", "exec"), {})
        self.assertNotIn(env["GH_TOKEN"], log.getvalue())
        return calls

    def test_unchanged_and_other_parameter_sets_do_not_report(self):
        self.assertEqual(self.check(), {})
        for parameter in ("ML-KEM-512", "ML-KEM-768"):
            self.mutate_vector(parameter)
            self.assertEqual(self.check(), {})
        self.new_tree["tree"][1]["sha"] = "d" * 40
        self.assertEqual(self.check(), {})

    def test_vector_change_retests_and_ignores_unrelated_commit_ids(self):
        self.mutate_vector()
        first = self.check()
        self.assertEqual(first["vectors_changed"], "true")
        self.assertIn("1 changed in place", first["report"])
        before = self.root / "encapDecap-tr1.json"
        self.assertEqual(json.loads(before.read_bytes()), self.docs[before.name])
        before.write_bytes((ACVP / before.name).read_bytes())
        second = self.check(revision="d" * 40)
        self.assertEqual(first["fingerprint"], second["fingerprint"])

    def test_source_only_change_reports_without_retesting_vectors(self):
        self.new_tree["tree"][0]["sha"] = "d" * 40
        result = self.check()
        self.assertEqual(result["changed"], "true")
        self.assertEqual(result["vectors_changed"], "false")
        self.assertIn(SOURCE, result["report"])
        for name in self.files.values():
            self.assertEqual((self.root / name).read_bytes(), (ACVP / name).read_bytes())

    def test_added_and_removed_ml_kem_paths_are_reported(self):
        for tree in ([], [{"type": "blob", "path": "gen-val/src/generation/ML-KEM/new.cs", "sha": "e" * 40}]):
            self.new_tree["tree"] = tree
            result = self.check()
            self.assertEqual(result["changed"], "true")
            self.assertIn(SOURCE, result["report"])

    def test_removing_all_1024_cases_is_reported(self):
        doc = self.docs["keyGen.json"]
        doc["testGroups"] = [g for g in doc["testGroups"] if g["parameterSet"] != "ML-KEM-1024"]
        result = self.check()
        self.assertEqual(result["vectors_changed"], "true")
        self.assertIn("25 removed", result["report"])

    def test_new_vector_directory_is_reported_for_review(self):
        path = "gen-val/json-files/ML-KEM-encapDecap-FIPS203-tr2"
        self.new_tree["tree"].append({"type": "tree", "path": path, "sha": "d" * 40})
        result = self.check()
        self.assertIn(path, result["report"])
        self.assertEqual(result["vectors_changed"], "false")

    def test_duplicate_case_ids_fail_before_reporting(self):
        group = next(g for g in self.docs["keyGen.json"]["testGroups"]
                     if g["parameterSet"] == "ML-KEM-1024")
        group["tests"].append(group["tests"][0])
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.check()
        self.assertFalse((self.root / "output").exists())

    def test_truncated_tree_fails_instead_of_silently_missing_changes(self):
        self.new_tree["truncated"] = True
        with self.assertRaisesRegex(ValueError, "truncated"):
            self.check()
        self.assertFalse((self.root / "output").exists())

    def test_missing_upstream_files_cannot_retest_the_old_data(self):
        self.http_error = 404
        result = self.check()
        self.assertEqual(result["vectors_changed"], "true")
        self.assertIn("HTTP 404", result["report"])
        for name in self.files.values():
            self.assertFalse((self.root / name).exists())

    def test_server_failure_is_not_reported_as_a_nist_change(self):
        self.http_error = 503
        with self.assertRaises(HTTPError):
            self.check()
        self.assertFalse((self.root / "output").exists())

    def test_failed_updated_vectors_still_create_an_issue(self):
        calls = self.report([[]])
        self.assertEqual([c[0] for c in calls], ["GET", "POST"])
        self.assertIn("test result: failure", calls[-1][2]["body"])
        self.assertIn(STATE, calls[-1][2]["body"])

    def test_closed_issue_on_second_page_prevents_duplicates(self):
        issue = {"number": 42, "user": {"login": "github-actions[bot]"},
                 "state": "closed", "body": MARKER + "\n" + STATE}
        unrelated = {"user": {"login": "human"}, "body": None}
        calls = self.report([[unrelated] * 100, [issue]])
        self.assertEqual([c[0] for c in calls], ["GET", "GET"])

    def test_new_changes_update_open_issue_and_keep_history(self):
        old_state = STATE.replace("c" * 64, "d" * 64)
        issue = {"number": 42, "user": {"login": "github-actions[bot]"},
                 "state": "open", "body": MARKER + "\n" + old_state}
        calls = self.report([[issue]], result="skipped")
        self.assertEqual([c[0] for c in calls], ["GET", "PATCH", "POST"])
        body = calls[1][2]["body"]
        self.assertIn(STATE, body)
        self.assertIn(old_state, body)
        self.assertTrue(calls[-1][1].endswith("/42/comments"))
        issue["body"] = body
        self.assertEqual([c[0] for c in self.report([[issue]])], ["GET"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
