"""Command line analyzer.

    python cli.py src/ app.py                       # text report
    python cli.py src/ --format sarif -o out.sarif  # SARIF 2.1.0 for GitHub code scanning
    python cli.py src/ --format json
    python cli.py src/ --fail-on high               # exit 1 if any HIGH finding (use in CI)

Exit codes: 0 clean (or below --fail-on), 1 findings at or above --fail-on, 2 usage error.
Files are only read as text; nothing is executed and nothing is sent anywhere.
"""

import argparse
import json
import os
import sys

from ml.bug_detector import RULES
from ml.preprocess import normalize_language
from pipeline import run_analysis

VERSION = "1.0"
EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".java": "java",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".h": "cpp", ".sql": "sql",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox", ".mypy_cache"}
MAX_FILE_BYTES = 200_000
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
SARIF_LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def collect_files(paths):
    """Expand files and folders into a sorted list of (path, language). Unsupported files are ignored."""
    found = set()
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for n in names:
                    lang = EXTENSIONS.get(os.path.splitext(n)[1].lower())
                    if lang:
                        found.add((os.path.join(root, n), lang))
        elif os.path.isfile(p):
            lang = EXTENSIONS.get(os.path.splitext(p)[1].lower())
            if lang:
                found.add((p, lang))
        else:
            raise FileNotFoundError(p)
    return sorted(found)


def analyze_files(files):
    """Run the analyzer over (path, language) pairs. Returns (findings, skipped)."""
    findings, skipped = [], []
    for path, lang in files:
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                skipped.append((path, "larger than %d bytes" % MAX_FILE_BYTES))
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as err:
            skipped.append((path, err.strerror or "unreadable"))
            continue
        if not text.strip():
            continue
        for bug in run_analysis(text, normalize_language(lang), run_ml=False)["bugs"]:
            findings.append({**bug, "path": path.replace(os.sep, "/")})
    findings.sort(key=lambda f: (f["path"], f["line"], f["rule_id"]))
    return findings, skipped


def to_sarif(findings):
    """SARIF 2.1.0 log. Rule metadata is included for the rules that fired."""
    fired = {f["rule_id"] for f in findings}
    rules = []
    for r in sorted((r for r in RULES if r.id in fired), key=lambda r: r.id):
        props = {"tags": [t for t in (r.category, r.cwe, r.owasp) if t]}
        rules.append({
            "id": str(r.id),
            "shortDescription": {"text": r.message},
            "help": {"text": r.fix or r.message},
            "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
            "properties": props,
        })
    results = [{
        "ruleId": str(f["rule_id"]),
        "level": SARIF_LEVEL[f["severity"]],
        "message": {"text": f["message"] + ((" Fix: " + f["fix"]) if f.get("fix") else "")},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": f["path"]},
            "region": {"startLine": max(1, int(f["line"]))},
        }}],
    } for f in findings]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AI Code Analyzer", "version": VERSION, "rules": rules}},
            "results": results,
        }],
    }


def to_text(findings, skipped, files_checked):
    lines = []
    for f in findings:
        lines.append("%s:%d  %-6s %s  %s" % (f["path"], f["line"], f["severity"], f.get("cwe") or "-", f["message"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("HIGH", "MEDIUM", "LOW")}
    lines.append("")
    lines.append("%d file(s) checked, %d finding(s): %d high, %d medium, %d low." % (
        files_checked, len(findings), counts["HIGH"], counts["MEDIUM"], counts["LOW"]))
    for path, why in skipped:
        lines.append("skipped %s (%s)" % (path, why))
    return "\n".join(lines) + "\n"


def exit_code(findings, fail_on):
    if fail_on == "never":
        return 0
    limit = SEVERITY_RANK[fail_on]
    return 1 if any(SEVERITY_RANK[f["severity"].lower()] >= limit for f in findings) else 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cli.py", description="Static security and quality analysis for source files.")
    ap.add_argument("paths", nargs="+", help="files or folders")
    ap.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    ap.add_argument("-o", "--output", help="write the report to this file instead of the screen")
    ap.add_argument("--fail-on", choices=("high", "medium", "low", "never"), default="never",
                    help="exit with 1 when a finding of this severity or worse exists (default: never)")
    args = ap.parse_args(argv)
    try:
        files = collect_files(args.paths)
    except FileNotFoundError as err:
        print("error: no such file or folder: %s" % err, file=sys.stderr)
        return 2
    findings, skipped = analyze_files(files)
    if args.format == "sarif":
        report = json.dumps(to_sarif(findings), indent=2) + "\n"
    elif args.format == "json":
        report = json.dumps({"files_checked": len(files), "findings": findings,
                             "skipped": [{"path": p, "reason": r} for p, r in skipped]}, indent=2) + "\n"
    else:
        report = to_text(findings, skipped, len(files))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        print("wrote %s (%d finding(s))" % (args.output, len(findings)), file=sys.stderr)
    else:
        sys.stdout.write(report)
    return exit_code(findings, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
