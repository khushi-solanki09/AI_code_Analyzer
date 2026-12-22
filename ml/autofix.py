"""Automatic fixes for the findings that have one safe, mechanical repair.

Python only. Each fixer edits the source text at the exact position given by
the `ast` (so comments, quotes and formatting elsewhere are untouched) and is
checked before it is kept:

  * the result must still parse
  * the number of findings for that rule must go down
  * the number of HIGH findings must not go up

A fix that fails a check is dropped and reported as skipped. Fixes are applied
one at a time from the bottom of the file upwards, then needed imports are
added, then unused imports are removed, so reported line numbers are the line
numbers of the code you submitted.

Fixes that change behaviour in a way the reader should know about say so in
their description (for example `eval` becoming `ast.literal_eval` only accepts
Python literals).
"""

import ast
import difflib
import re

from ml import python_ast
from ml.bug_detector import detect_bugs

MAX_FIXES = 200


# ── source positions ──────────────────────────────────────────────────

class Source:
    """The source text with helpers to turn ast positions into slices."""

    def __init__(self, text):
        self.text = text
        self.data = text.encode("utf-8")
        self.tree = ast.parse(text)
        self.starts = [0]
        for line in self.data.split(b"\n")[:-1]:
            self.starts.append(self.starts[-1] + len(line) + 1)

    def start(self, node):
        return self.starts[node.lineno - 1] + node.col_offset

    def end(self, node):
        return self.starts[node.end_lineno - 1] + node.end_col_offset

    def seg(self, node):
        return self.data[self.start(node):self.end(node)].decode("utf-8")

    def replace(self, edits):
        """edits: list of (start_byte, end_byte, text). Applied from the end."""
        data = self.data
        for s, e, text in sorted(edits, key=lambda x: x[0], reverse=True):
            data = data[:s] + text.encode("utf-8") + data[e:]
        return data.decode("utf-8")

    def line_span(self, node):
        """Whole lines of a statement, including the trailing newline."""
        s = self.starts[node.lineno - 1]
        e = self.starts[node.end_lineno] if node.end_lineno < len(self.starts) else len(self.data)
        return s, e

    def indent_of(self, node):
        line = self.data[self.starts[node.lineno - 1]:self.start(node)].decode("utf-8")
        return line if not line.strip() else ""

    def nodes(self, kind, line):
        return [n for n in ast.walk(self.tree) if isinstance(n, kind) and getattr(n, "lineno", None) == line]

    def parent_map(self):
        if not hasattr(self, "_parents"):
            self._parents = {c: p for p in ast.walk(self.tree) for c in ast.iter_child_nodes(p)}
        return self._parents


# ── fixers: (Source, line) -> (new_text, description, imports) or None ─

FIXERS = {}


def fixer(*rule_ids):
    def register(fn):
        for rid in rule_ids:
            FIXERS[rid] = fn
        return fn
    return register


@fixer(1)
def fix_eval(src, line):
    for call in src.nodes(ast.Call, line):
        if isinstance(call.func, ast.Name) and call.func.id == "eval" and len(call.args) == 1 and not call.keywords:
            text = src.replace([(src.start(call.func), src.end(call.func), "ast.literal_eval")])
            return (text, "eval(...) replaced by ast.literal_eval(...), which accepts only Python literals "
                    "(numbers, strings, lists, dicts...) and cannot run code", {"ast"})
    return None


@fixer(9)
def fix_bare_except(src, line):
    for h in src.nodes(ast.ExceptHandler, line):
        if h.type is None:
            m = re.match(rb"except\s*:", src.data[src.start(h):])
            if m:
                s = src.start(h)
                return (src.replace([(s, s + m.end(), "except Exception:")]),
                        "bare 'except:' changed to 'except Exception:' so Ctrl+C and sys.exit() still work", set())
    return None


def _wrap(src, node):
    text = src.seg(node)
    simple = (ast.Name, ast.Attribute, ast.Call, ast.Subscript, ast.Constant)
    return text if isinstance(node, simple) else "(%s)" % text


@fixer(21, 22, 23)
def fix_compare_constant(src, line):
    parents = src.parent_map()
    for cmp_ in src.nodes(ast.Compare, line):
        if len(cmp_.ops) != 1 or not isinstance(cmp_.ops[0], (ast.Eq, ast.NotEq)):
            continue
        left, right = cmp_.left, cmp_.comparators[0]
        if isinstance(right, ast.Constant) and right.value in (None, True, False) and not isinstance(left, ast.Constant):
            value, operand = right.value, left
        elif isinstance(left, ast.Constant) and left.value in (None, True, False) and not isinstance(right, ast.Constant):
            value, operand = left.value, right
        else:
            continue
        negated = isinstance(cmp_.ops[0], ast.NotEq)
        if value is None:
            new = "%s %s None" % (_wrap(src, operand), "is not" if negated else "is")
            what = "comparison to None uses 'is'"
        else:
            truthy = (value is True) != negated
            new = _wrap(src, operand) if truthy else "not %s" % _wrap(src, operand)
            what = "'== %s' replaced by a plain truth test" % value
            if not isinstance(parents.get(cmp_), (ast.If, ast.While, ast.Assert, ast.Return, ast.Assign, ast.BoolOp,
                                                  ast.IfExp, ast.Expr)):
                continue
            if not isinstance(operand, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)):
                continue
        return (src.replace([(src.start(cmp_), src.end(cmp_), new)]), what, set())
    return None


@fixer(30)
def fix_type_compare(src, line):
    for cmp_ in src.nodes(ast.Compare, line):
        left = cmp_.left
        if (len(cmp_.ops) == 1 and isinstance(cmp_.ops[0], (ast.Eq, ast.NotEq))
                and isinstance(left, ast.Call) and isinstance(left.func, ast.Name) and left.func.id == "type"
                and len(left.args) == 1 and not left.keywords
                and isinstance(cmp_.comparators[0], (ast.Name, ast.Attribute))):
            call = "isinstance(%s, %s)" % (src.seg(left.args[0]), src.seg(cmp_.comparators[0]))
            if isinstance(cmp_.ops[0], ast.NotEq):
                call = "not " + call
            return (src.replace([(src.start(cmp_), src.end(cmp_), call)]),
                    "type(x) == T replaced by isinstance(x, T) (also true for subclasses of T)", set())
    return None


@fixer(45)
def fix_elif_true(src, line):
    for node in src.nodes(ast.If, line):
        m = re.match(rb"elif\s+True\s*:", src.data[src.start(node):])
        if m and isinstance(node.test, ast.Constant) and node.test.value is True:
            s = src.start(node)
            return src.replace([(s, s + m.end(), "else:")]), "'elif True:' changed to 'else:'", set()
    return None


@fixer(48)
def fix_multi_import(src, line):
    for node in src.nodes(ast.Import, line):
        if len(node.names) > 1:
            indent = src.indent_of(node)
            parts = [("import " + a.name + (" as " + a.asname if a.asname else "")) for a in node.names]
            return (src.replace([(src.start(node), src.end(node), ("\n" + indent).join(parts))]),
                    "one import per line (PEP 8)", set())
    return None


_MUTABLE_CALLS = {"list", "dict", "set"}


def _is_mutable_default(node):
    return isinstance(node, (ast.List, ast.Dict, ast.Set)) or (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _MUTABLE_CALLS
        and not node.args and not node.keywords)


@fixer(68)
def fix_mutable_default(src, line):
    for fn in ast.walk(src.tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        args = fn.args
        pairs = list(zip(args.args[len(args.args) - len(args.defaults):], args.defaults)) + \
            [(a, d) for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None]
        mutable = [(a, d) for a, d in pairs if _is_mutable_default(d)]
        if not mutable or not (fn.lineno <= line <= fn.body[0].lineno):
            continue
        body = fn.body
        if body[0].lineno == fn.lineno:
            continue  # one-line function: no room for the guard
        if _is_docstring(body[0]):
            if len(body) == 1:
                continue
            target = body[1]
        else:
            target = body[0]
        indent = src.indent_of(body[0])
        guards = "".join("%sif %s is None:\n%s    %s = %s\n" % (indent, a.arg, indent, a.arg, src.seg(d))
                         for a, d in mutable)
        insert_at = src.starts[target.lineno - 1]
        edits = [(insert_at, insert_at, guards)] + [(src.start(d), src.end(d), "None") for _, d in mutable]
        names = ", ".join(a.arg for a, _ in mutable)
        return (src.replace(edits), "default of %s changed to None and created inside the function, so calls "
                "no longer share one object" % names, set())
    return None


def _is_docstring(stmt):
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)


@fixer(76)
def fix_is_literal(src, line):
    for cmp_ in src.nodes(ast.Compare, line):
        for i, op in enumerate(cmp_.ops):
            if not isinstance(op, (ast.Is, ast.IsNot)):
                continue
            left = cmp_.left if i == 0 else cmp_.comparators[i - 1]
            right = cmp_.comparators[i]
            lit = [n for n in (left, right) if isinstance(n, ast.Constant) and type(n.value) in (str, bytes, int, float)]
            if not lit:
                continue
            between = src.data[src.end(left):src.start(right)].decode("utf-8")
            m = re.search(r"\bis\s+not\b|\bis\b", between)
            if not m:
                continue
            base = src.end(left)
            s = base + len(between[:m.start()].encode("utf-8"))
            e = base + len(between[:m.end()].encode("utf-8"))
            return (src.replace([(s, e, "!=" if isinstance(op, ast.IsNot) else "==")]),
                    "'is' with a literal changed to '==' (is compares identity, not value)", set())
    return None


_AUG = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/", ast.FloorDiv: "//", ast.Mod: "%", ast.Pow: "**"}


@fixer(28)
def fix_shorthand(src, line):
    for node in src.nodes(ast.Assign, line):
        v = node.value
        if (len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and isinstance(v, ast.BinOp)
                and type(v.op) in _AUG and isinstance(v.left, ast.Name) and v.left.id == node.targets[0].id):
            new = "%s %s= %s" % (v.left.id, _AUG[type(v.op)], src.seg(v.right))
            return src.replace([(src.start(node), src.end(node), new)]), "x = x %s y written as x %s= y" % (
                _AUG[type(v.op)], _AUG[type(v.op)]), set()
    return None


@fixer(3, 4, 5)
def fix_hardcoded_secret(src, line):
    def env(name):
        return 'os.environ.get("%s")' % re.sub(r"\W+", "_", name).upper()

    for node in src.nodes(ast.Assign, line):
        t = node.targets[0] if len(node.targets) == 1 else None
        name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else None
        if name and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            new = env(name)
            return (src.replace([(src.start(node.value), src.end(node.value), new)]),
                    "the secret is read from the environment variable %s instead of being written in the code "
                    "(set that variable before running)" % new.split('"')[1], {"os"})
    for node in src.nodes(ast.keyword, line):
        if node.arg and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and node.value.value:
            new = env(node.arg)
            return (src.replace([(src.start(node.value), src.end(node.value), new)]),
                    "the secret is read from the environment variable %s instead of being written in the code "
                    "(set that variable before running)" % new.split('"')[1], {"os"})
    return None


@fixer(84)
def fix_yaml_load(src, line):
    ctx = python_ast.Context(src.tree)
    for call in src.nodes(ast.Call, line):
        if ctx.call_name(call) == "yaml.load" and len(call.args) == 1 and not call.keywords \
                and isinstance(call.func, ast.Attribute):
            s = src.end(call.func.value)
            return (src.replace([(s, src.end(call.func), ".safe_load")]),
                    "yaml.load replaced by yaml.safe_load, which cannot build arbitrary Python objects", set())
    return None


@fixer(75)
def fix_assert_tuple(src, line):
    for node in src.nodes(ast.Assert, line):
        if isinstance(node.test, ast.Tuple) and len(node.test.elts) == 2 and node.msg is None:
            a, b = node.test.elts
            return (src.replace([(src.start(node.test), src.end(node.test), "%s, %s" % (src.seg(a), src.seg(b)))]),
                    "assert (condition, message) changed to assert condition, message", set())
    return None


@fixer(70)
def fix_unused_import(src, line):
    parents = src.parent_map()
    used = {n.id for n in ast.walk(src.tree) if isinstance(n, ast.Name)}
    used |= {n.value.id for n in ast.walk(src.tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)}
    for n in ast.walk(src.tree):  # names listed in __all__ count as used
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in n.targets):
            used |= {e.value for e in ast.walk(n.value) if isinstance(e, ast.Constant) and isinstance(e.value, str)}
    for node in src.nodes((ast.Import, ast.ImportFrom), line):
        if isinstance(parents.get(node), ast.Try) or (isinstance(node, ast.ImportFrom) and node.module == "__future__"):
            continue
        keep, drop = [], []
        for a in node.names:
            local = a.asname or (a.name.split(".")[0] if isinstance(node, ast.Import) else a.name)
            (drop if (local not in used and a.name != "*") else keep).append(a)
        if not drop:
            continue
        label = ", ".join(a.name for a in drop)
        if not keep:
            s, e = src.line_span(node)
            if src.data[s:src.start(node)].strip() or src.data[src.end(node):e].strip():
                return None  # shares its line with other code
            return src.replace([(s, e, "")]), "removed the unused import of %s" % label, set()
        names = ", ".join(a.name + (" as " + a.asname if a.asname else "") for a in keep)
        head = "import " if isinstance(node, ast.Import) else "from %s%s import " % ("." * node.level, node.module or "")
        return src.replace([(src.start(node), src.end(node), head + names)]), "removed the unused import of %s" % label, set()
    return None


# ── driver ────────────────────────────────────────────────────────────

def _count(findings, rule_id):
    return sum(1 for f in findings if f["rule_id"] == rule_id)


def _high(findings):
    return sum(1 for f in findings if f["severity"] == "HIGH")


def _add_imports(text, needed):
    """Add `import x` lines for names in `needed` that are not imported yet.
    Returns (new_text, number_of_lines_added, line_after_which_they_went)."""
    tree = ast.parse(text)
    have = set()
    for n in tree.body:
        if isinstance(n, ast.Import):
            have |= {(a.asname or a.name.split(".")[0]) for a in n.names}
    missing = sorted(needed - have)
    if not missing:
        return text, 0, 0
    lines = text.split("\n")
    anchor = 0
    for n in tree.body:
        is_doc = n is tree.body[0] and _is_docstring(n)
        is_future = isinstance(n, ast.ImportFrom) and n.module == "__future__"
        if is_doc or is_future or isinstance(n, (ast.Import, ast.ImportFrom)):
            anchor = n.end_lineno
        else:
            break
    new = ["import %s" % m for m in missing]
    lines[anchor:anchor] = new
    return "\n".join(lines), len(new), anchor


def _remap(line_map, old_text, new_text):
    """Keep, for every line of the new text, the line of the submitted code it came from."""
    old, new = old_text.split("\n"), new_text.split("\n")
    out = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if tag == "equal":
            out += line_map[i1:i2]
        else:
            anchor = line_map[min(i1, len(line_map) - 1)]
            out += [anchor] * (j2 - j1)
    return out


def autofix(code, rule_ids=None):
    """Return {"fixed_code", "diff", "applied", "skipped", "remaining"}.

    `applied` lists {rule_id, line, description}; `skipped` lists findings that
    have a fixer which could not safely apply it."""
    code = code.replace("\r\n", "\n").replace("\r", "\n")
    try:
        ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return {"fixed_code": code, "diff": "", "applied": [], "skipped": [], "remaining": len(detect_bugs(code, "Python")),
                "error": "The code does not parse, so it cannot be fixed automatically."}

    allowed = set(FIXERS) if rule_ids is None else set(rule_ids) & set(FIXERS)
    current, applied, skipped, needed = code, [], [], set()
    failed = set()
    line_map = list(range(1, len(code.split("\n")) + 1))
    for phase in ("main", "imports"):
        for _ in range(MAX_FIXES):
            findings = detect_bugs(current, "Python")
            wanted = [f for f in findings if f["rule_id"] in allowed and (f["rule_id"] == 70) == (phase == "imports")
                      and (f["rule_id"], f["line"]) not in failed]
            if not wanted:
                break
            f = max(wanted, key=lambda x: x["line"])  # bottom-up keeps earlier line numbers valid
            key = (f["rule_id"], f["line"])
            try:
                result = FIXERS[f["rule_id"]](Source(current), f["line"])
                new_text = result[0] if result else None
                if new_text is not None:
                    ast.parse(new_text)
                    after = detect_bugs(new_text, "Python")
                    ok = _count(after, f["rule_id"]) < _count(findings, f["rule_id"]) and _high(after) <= _high(findings)
                    if not ok and phase == "main" and result[2]:
                        # the new code uses a module that is imported later; check with the import present
                        with_import, _, _ = _add_imports(new_text, result[2])
                        after = detect_bugs(with_import, "Python")
                        ok = _count(after, f["rule_id"]) < _count(findings, f["rule_id"]) and _high(after) <= _high(findings)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                new_text, ok = None, False
            if new_text is None or not ok:
                failed.add(key)
                skipped.append({"rule_id": f["rule_id"], "line": line_map[f["line"] - 1]})
                continue
            applied.append({"rule_id": f["rule_id"], "line": line_map[f["line"] - 1], "description": result[1]})
            needed |= result[2]
            line_map = _remap(line_map, current, new_text)
            current = new_text
        if phase == "main":
            if needed:
                with_imports, _, _ = _add_imports(current, needed)
                line_map = _remap(line_map, current, with_imports)
                current = with_imports
            failed = set()

    applied.sort(key=lambda a: (a["line"], a["rule_id"]))
    diff = "".join(difflib.unified_diff(code.splitlines(True), current.splitlines(True), "original.py", "fixed.py"))
    return {"fixed_code": current, "diff": diff, "applied": applied, "skipped": skipped,
            "remaining": len(detect_bugs(current, "Python"))}
