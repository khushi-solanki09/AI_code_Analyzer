"""Build a larger training corpus from real open-source code.

    python -m ml.corpus.build            # downloads repos, writes ml/corpus/data/

Steps
1. shallow-clone each repository in ml/corpus/repos.py
2. cut every source file into function-sized snippets (5 to 60 lines)
3. run OUR analyzer on each snippet and store how many HIGH / MEDIUM / LOW
   findings it has (snippets that do not parse are dropped)

The training label is decided later (ml/corpus/dataset.py): any finding means
"Needs Improvement", no finding means "Good Code". The label therefore means
"what our rule engine says", not "what a human reviewer says". The README
states this plainly.
"""

import ast
import json
import os
import random
import subprocess
import sys
import tempfile
import textwrap

from ml.bug_detector import detect_bugs
from ml.corpus.repos import REPOS, VULNERABLE
from ml.treesitter_engine import Parsed

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")
MIN_LINES, MAX_LINES = 5, 60
MAX_PER_REPO = 400
VULNERABLE_CAP = 1500  # intentionally vulnerable projects: the main source of 'needs improvement' code
EXTENSIONS = {"python": (".py",), "javascript": (".js", ".mjs"), "java": (".java",), "cpp": (".cpp", ".cc", ".h", ".hpp")}
DISPLAY = {"python": "Python", "javascript": "JavaScript", "java": "Java", "cpp": "C++"}
SKIP_DIRS = {".git", "node_modules", "vendor", "third_party", "dist", "build", "docs", "test", "tests", "__tests__", "bench"}
TS_FUNCTION_TYPES = {
    "javascript": {"function_declaration", "method_definition"},
    "java": {"method_declaration"},
    "cpp": {"function_definition"},
}


def clone(repo, dest):
    url = "https://github.com/%s.git" % repo
    subprocess.run(["git", "clone", "--depth", "1", "-q", url, dest], check=True, timeout=300,
                   env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    return subprocess.run(["git", "-C", dest, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def source_files(root, lang):
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
        for name in files:
            if name.endswith(EXTENSIONS[lang]) and not name.endswith(".min.js"):
                yield os.path.join(base, name)


def python_snippets(text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return
    lines = text.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            yield textwrap.dedent("\n".join(lines[start - 1:node.end_lineno]))


def treesitter_snippets(lang, text):
    parsed = Parsed(lang, text)
    wanted = TS_FUNCTION_TYPES[lang]
    stack = [parsed.tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in wanted and node.is_named:
            lines = text.splitlines()
            yield textwrap.dedent("\n".join(lines[node.start_point.row:node.end_point.row + 1]))
        stack.extend(node.children)


def snippets(lang, path):
    try:
        text = open(path, encoding="utf-8").read()
    except (UnicodeDecodeError, OSError):
        return
    if len(text) > 400_000:
        return
    gen = python_snippets(text) if lang == "python" else treesitter_snippets(lang, text)
    for s in gen:
        n = len(s.splitlines())
        if MIN_LINES <= n <= MAX_LINES:
            yield s


def count_findings(code, lang):
    """Findings per severity, or None when the snippet does not parse."""
    findings = detect_bugs(code, DISPLAY[lang])
    if any(f["message"].startswith("Syntax error") for f in findings):
        return None  # a cut-out piece that does not parse says nothing about quality
    return {sev: sum(1 for f in findings if f["severity"] == sev) for sev in ("HIGH", "MEDIUM", "LOW")}


def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    rng = random.Random(42)
    rows, manifest = [], []
    with tempfile.TemporaryDirectory() as tmp:
        for lang, repos in REPOS.items():
            for repo, licence in repos:
                cap = VULNERABLE_CAP if repo in VULNERABLE else MAX_PER_REPO
                dest = os.path.join(tmp, repo.replace("/", "__"))
                try:
                    commit = clone(repo, dest)
                except Exception as exc:  # network or missing repo: skip and say so
                    print("SKIP %s: %s" % (repo, exc), file=sys.stderr)
                    continue
                found = []
                for path in source_files(dest, lang):
                    for s in snippets(lang, path):
                        found.append(s)
                rng.shuffle(found)
                kept = 0
                for s in found:
                    if kept >= cap:
                        break
                    counts = count_findings(s, lang)
                    if counts is None:
                        continue
                    rows.append({"repo": repo, "language": lang, "code": s, "findings": counts})
                    kept += 1
                manifest.append({"repo": repo, "license": licence, "commit": commit, "language": lang, "snippets": kept})
                print("%-12s %-36s %4d snippets" % (lang, repo, kept))
    with open(os.path.join(DATA_DIR, "corpus.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    with open(os.path.join(HERE, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    print("total", len(rows))


if __name__ == "__main__":
    main()
