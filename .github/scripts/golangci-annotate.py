#!/usr/bin/env python3
"""Turn golangci-lint JSON output into GitHub workflow error annotations.

The Fast PR Gate's lint job is the blocking lint verdict (``--new-from-rev``).
It writes its findings twice from ONE analysis: text to the job log and JSON to
a file. This script reads that file and prints one ``::error`` workflow
command per finding, so each finding is shown on the PR diff at its file and
line. That inline view used to come from a second, advisory full-tree lint in
code-review.yml (reviewdog), which re-ran the whole analysis on every push
(roadmap/CI-REDESIGN.md §22).

It is presentation only and never decides anything: the lint step's exit code
is the verdict, and this step runs only after that step has already failed. A
missing, empty or unreadable file therefore produces a warning and exit 0, never
a pass or a second failure.

Usage: golangci-annotate.py <golangci-lint.json>
"""

import json
import sys

# GitHub shows a limited number of annotations per step; past that they are
# dropped silently. Cap explicitly and say so, so nobody mistakes the cap for
# the full list: the job log always has every finding.
MAX_ANNOTATIONS = 50


def escape_data(value):
    """Escape a workflow-command message (the text after ``::``)."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(value):
    """Escape a workflow-command property value (``file=``, ``title=``)."""
    return escape_data(value).replace(":", "%3A").replace(",", "%2C")


def annotation(issue):
    """Return the ``::error`` command for one golangci-lint issue."""
    linter = issue.get("FromLinter") or "unknown"
    text = issue.get("Text") or "(no message)"
    pos = issue.get("Pos") or {}
    props = []
    filename = pos.get("Filename")
    if filename:
        props.append("file=" + escape_property(filename))
        line = pos.get("Line")
        if isinstance(line, int) and line > 0:
            props.append("line=%d" % line)
            col = pos.get("Column")
            if isinstance(col, int) and col > 0:
                props.append("col=%d" % col)
    props.append("title=" + escape_property("golangci-lint (%s)" % linter))
    return "::error %s::%s" % (",".join(props), escape_data(text))


def render(path):
    """Return the lines to print for the JSON report at ``path``."""
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as exc:
        return ["::warning::golangci-lint annotations unavailable: cannot read %s (%s); "
                "the findings are in the lint step's log" % (escape_data(path), escape_data(exc.strerror or exc))]
    if not raw.strip():
        return ["::warning::golangci-lint annotations unavailable: %s is empty; "
                "the findings are in the lint step's log" % escape_data(path)]
    try:
        report = json.loads(raw)
    except ValueError as exc:
        return ["::warning::golangci-lint annotations unavailable: %s is not JSON (%s); "
                "the findings are in the lint step's log" % (escape_data(path), escape_data(exc))]
    issues = report.get("Issues") if isinstance(report, dict) else None
    if not isinstance(issues, list):
        return ["::warning::golangci-lint annotations unavailable: %s has no Issues list; "
                "the findings are in the lint step's log" % escape_data(path)]
    out = [annotation(i) for i in issues[:MAX_ANNOTATIONS] if isinstance(i, dict)]
    if len(issues) > MAX_ANNOTATIONS:
        out.append("::notice::golangci-lint reported %d findings; the first %d are annotated, "
                   "the lint step's log lists all of them" % (len(issues), MAX_ANNOTATIONS))
    return out


def main(argv):
    if len(argv) != 2:
        print("usage: golangci-annotate.py <golangci-lint.json>", file=sys.stderr)
        return 2
    for line in render(argv[1]):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
