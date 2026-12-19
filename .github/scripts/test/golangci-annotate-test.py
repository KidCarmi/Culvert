#!/usr/bin/env python3
"""Tests for .github/scripts/golangci-annotate.py.

Run: python3 .github/scripts/test/golangci-annotate-test.py
The Fast PR Gate's lint job runs this before it lints.
"""

import importlib.util
import json
import os
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location(
    "golangci_annotate", os.path.join(_HERE, "..", "golangci-annotate.py"))
ga = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ga)

# The shape golangci-lint v2.15.0 writes with --output.json.path (captured from
# a real run; Report trimmed).
REAL_ISSUE = {
    "FromLinter": "unused",
    "Text": "func velocityProbe is unused",
    "Severity": "",
    "SourceLines": ["func velocityProbe(n int) int { return n + 1 }"],
    "Pos": {"Filename": "admission.go", "Offset": 1043, "Line": 30, "Column": 6},
    "HunkPos": 6,
    "ExpectNoLint": False,
    "ExpectedNoLintLinter": "",
}


class RenderTests(unittest.TestCase):
    def write(self, content):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        self.addCleanup(os.remove, path)
        return path

    def test_real_issue_is_annotated_at_its_position(self):
        path = self.write(json.dumps({"Issues": [REAL_ISSUE], "Report": {}}))
        self.assertEqual(ga.render(path), [
            "::error file=admission.go,line=30,col=6,title=golangci-lint (unused)::func velocityProbe is unused",
        ])

    def test_no_issues_prints_nothing(self):
        path = self.write(json.dumps({"Issues": [], "Report": {}}))
        self.assertEqual(ga.render(path), [])

    def test_message_cannot_inject_a_second_command(self):
        issue = dict(REAL_ISSUE, Text="bad\n::error file=x.go::forged 100%")
        out = ga.render(self.write(json.dumps({"Issues": [issue]})))
        self.assertEqual(len(out), 1)
        self.assertNotIn("\n", out[0])
        self.assertTrue(out[0].endswith("::bad%0A::error file=x.go::forged 100%25"))

    def test_properties_escape_separators(self):
        issue = dict(REAL_ISSUE, FromLinter="a,b:c", Pos={"Filename": "d,i:r/f.go", "Line": 3, "Column": 0})
        out = ga.render(self.write(json.dumps({"Issues": [issue]})))
        self.assertEqual(out, [
            "::error file=d%2Ci%3Ar/f.go,line=3,title=golangci-lint (a%2Cb%3Ac)::func velocityProbe is unused",
        ])

    def test_issue_without_position_still_annotates(self):
        issue = {"FromLinter": "typecheck", "Text": "could not load"}
        out = ga.render(self.write(json.dumps({"Issues": [issue]})))
        self.assertEqual(out, ["::error title=golangci-lint (typecheck)::could not load"])

    def test_cap_is_explicit(self):
        issues = [dict(REAL_ISSUE, Text="issue %d" % i) for i in range(ga.MAX_ANNOTATIONS + 7)]
        out = ga.render(self.write(json.dumps({"Issues": issues})))
        self.assertEqual(len(out), ga.MAX_ANNOTATIONS + 1)
        self.assertTrue(out[-1].startswith("::notice::golangci-lint reported %d findings" % (ga.MAX_ANNOTATIONS + 7)))

    def test_unusable_reports_warn_and_never_error(self):
        missing = os.path.join(tempfile.gettempdir(), "golangci-annotate-does-not-exist.json")
        for path in (missing, self.write(""), self.write("{not json"), self.write(json.dumps([1, 2]))):
            out = ga.render(path)
            self.assertEqual(len(out), 1, path)
            self.assertTrue(out[0].startswith("::warning::golangci-lint annotations unavailable"), out[0])

    def test_main_exits_zero_even_without_a_report(self):
        missing = os.path.join(tempfile.gettempdir(), "golangci-annotate-does-not-exist.json")
        self.assertEqual(ga.main(["golangci-annotate.py", missing]), 0)
        self.assertEqual(ga.main(["golangci-annotate.py"]), 2)


if __name__ == "__main__":
    unittest.main()
