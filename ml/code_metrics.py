"""Standard code metrics computed from the syntax tree.

    cyclomatic number   McCabe: 1 + the number of decision points in a function
    cognitive           SonarSource cognitive complexity: structures cost more
                        the deeper they are nested; else-if and boolean operator
                        sequences count once; direct recursion adds 1
    Halstead            volume, difficulty and effort from operator/operand counts
                        (Python only; a simplified count over the AST)
    maintainability     index 0-100 (the normalised Visual Studio formula):
                        MI = max(0, (171 - 5.2 ln V - 0.23 G - 16.2 ln LOC) * 100 / 171)
                        with V Halstead volume, G cyclomatic number of the file,
                        LOC code lines. >= 20 is "good", 10-19 "moderate", < 10 "poor".

Python uses the `ast` module; JavaScript, Java and C++ use tree-sitter. SQL has
no functions or branching to measure and returns None.

Nested functions are measured separately and not added to their parent.
"""

import ast
import math

from ml import treesitter_engine

# ──────────────────────────────────────────────────────────────────────
# Python
# ──────────────────────────────────────────────────────────────────────

_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = _FUNC + (ast.Lambda, ast.ClassDef)


def _own_nodes(root):
    """Walk `root` without entering nested functions, lambdas or classes."""
    stack = list(ast.iter_child_nodes(root))
    while stack:
        n = stack.pop()
        yield n
        if not isinstance(n, _SCOPES):
            stack.extend(ast.iter_child_nodes(n))


def py_cyclomatic(root, nested=False):
    """McCabe number of `root`. With nested=True the whole subtree counts,
    nested functions included (used for the whole file)."""
    count = 1
    for n in (ast.walk(root) if nested else _own_nodes(root)):
        if isinstance(n, (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler)):
            count += 1
        elif isinstance(n, ast.BoolOp):
            count += len(n.values) - 1
        elif isinstance(n, ast.comprehension):
            count += 1 + len(n.ifs)
        elif isinstance(n, ast.match_case):
            wildcard = isinstance(n.pattern, ast.MatchAs) and n.pattern.pattern is None and n.guard is None
            count += 0 if wildcard else 1
    return count


class _Cognitive:
    def __init__(self, name):
        self.name = name
        self.total = 0

    def stmts(self, body, nesting):
        for s in body:
            self.stmt(s, nesting)

    def stmt(self, s, nesting):
        if isinstance(s, _SCOPES):
            return  # measured on its own
        if isinstance(s, ast.If):
            self._if(s, nesting, elif_=False)
        elif isinstance(s, (ast.For, ast.AsyncFor, ast.While)):
            self.total += 1 + nesting
            for child in ast.iter_child_nodes(s):
                if isinstance(child, ast.expr):
                    self.expr(child, nesting)
            self.stmts(s.body, nesting + 1)
            self.stmts(s.orelse, nesting)
        elif isinstance(s, ast.Try) or s.__class__.__name__ == "TryStar":
            self.stmts(s.body, nesting)
            for h in s.handlers:
                self.total += 1 + nesting
                if h.type is not None:
                    self.expr(h.type, nesting)
                self.stmts(h.body, nesting + 1)
            self.stmts(s.orelse, nesting)
            self.stmts(s.finalbody, nesting)
        elif isinstance(s, ast.Match):
            self.total += 1 + nesting
            self.expr(s.subject, nesting)
            for case in s.cases:
                self.stmts(case.body, nesting + 1)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                self.expr(item.context_expr, nesting)
            self.stmts(s.body, nesting)
        else:
            for child in ast.iter_child_nodes(s):
                if isinstance(child, ast.expr):
                    self.expr(child, nesting)

    def _if(self, s, nesting, elif_):
        self.total += 1 if elif_ else 1 + nesting
        self.expr(s.test, nesting)
        self.stmts(s.body, nesting + 1)
        if len(s.orelse) == 1 and isinstance(s.orelse[0], ast.If):
            self._if(s.orelse[0], nesting, elif_=True)
        elif s.orelse:
            self.total += 1
            self.stmts(s.orelse, nesting + 1)

    def expr(self, e, nesting, parent_bool_op=None):
        if isinstance(e, ast.Lambda):
            self.expr(e.body, nesting + 1)
            return
        if isinstance(e, ast.BoolOp):
            if parent_bool_op is None or type(parent_bool_op) is not type(e.op):
                self.total += 1
            for v in e.values:
                self.expr(v, nesting, e.op)
            return
        if isinstance(e, ast.IfExp):
            self.total += 1 + nesting
        elif isinstance(e, ast.Call) and self.name:
            f = e.func
            if (isinstance(f, ast.Name) and f.id == self.name) or (
                    isinstance(f, ast.Attribute) and f.attr == self.name
                    and isinstance(f.value, ast.Name) and f.value.id in ("self", "cls")):
                self.total += 1
        for child in ast.iter_child_nodes(e):
            if isinstance(child, ast.expr):
                self.expr(child, nesting)


def py_cognitive(func):
    c = _Cognitive(func.name)
    c.stmts(func.body, 0)
    return c.total


_HALSTEAD_OPERATORS = (
    ast.Assign, ast.AugAssign, ast.AnnAssign, ast.If, ast.For, ast.AsyncFor, ast.While, ast.Return, ast.Yield,
    ast.YieldFrom, ast.Raise, ast.Try, ast.With, ast.Assert, ast.Delete, ast.Import, ast.ImportFrom, ast.Break,
    ast.Continue, ast.Pass, ast.Call, ast.Attribute, ast.Subscript, ast.IfExp, ast.Lambda, ast.FunctionDef,
    ast.AsyncFunctionDef, ast.ClassDef, ast.Await,
)


def py_halstead(tree):
    operators, operands = [], []
    for n in ast.walk(tree):
        if isinstance(n, (ast.BinOp, ast.UnaryOp, ast.AugAssign)):
            operators.append(type(n.op).__name__)
        if isinstance(n, ast.BoolOp):
            operators.extend([type(n.op).__name__] * (len(n.values) - 1))
        if isinstance(n, ast.Compare):
            operators.extend(type(op).__name__ for op in n.ops)
        if isinstance(n, _HALSTEAD_OPERATORS):
            operators.append(type(n).__name__)
        if isinstance(n, ast.Name):
            operands.append(n.id)
        elif isinstance(n, ast.Constant):
            operands.append(repr(n.value))
        elif isinstance(n, ast.arg):
            operands.append(n.arg)
    return _halstead(operators, operands)


def _halstead(operators, operands):
    n1, n2 = len(set(operators)), len(set(operands))
    big_n1, big_n2 = len(operators), len(operands)
    vocabulary, length = n1 + n2, big_n1 + big_n2
    volume = length * math.log2(vocabulary) if vocabulary > 1 else 0.0
    difficulty = (n1 / 2) * (big_n2 / n2) if n2 else 0.0
    return {"vocabulary": vocabulary, "length": length, "volume": round(volume, 1),
            "difficulty": round(difficulty, 1), "effort": round(volume * difficulty, 1)}


def _python(code):
    tree = ast.parse(code)
    functions = []
    for n in ast.walk(tree):
        if isinstance(n, _FUNC):
            functions.append({
                "name": n.name, "line": n.lineno,
                "lines": (n.end_lineno or n.lineno) - n.lineno + 1,
                "cyclomatic": py_cyclomatic(n), "cognitive": py_cognitive(n),
            })
    return functions, py_cyclomatic(tree, nested=True), py_halstead(tree)


# ──────────────────────────────────────────────────────────────────────
# JavaScript, Java, C++ (tree-sitter)
# ──────────────────────────────────────────────────────────────────────

_TS = {
    "javascript": {
        "functions": {"function_declaration", "function_expression", "generator_function_declaration",
                      "generator_function", "method_definition", "arrow_function"},
        "loops": {"for_statement", "for_in_statement", "while_statement", "do_statement"},
        "ternary": {"ternary_expression"},
        "catch": {"catch_clause"},
        "case": {"switch_case"},
        "switch": {"switch_statement"},
        "ops": {"&&", "||", "??"},
    },
    "java": {
        "functions": {"method_declaration", "constructor_declaration", "lambda_expression"},
        "loops": {"for_statement", "enhanced_for_statement", "while_statement", "do_statement"},
        "ternary": {"ternary_expression"},
        "catch": {"catch_clause"},
        "case": {"switch_label"},
        "switch": {"switch_expression", "switch_statement"},
        "ops": {"&&", "||"},
    },
    "cpp": {
        "functions": {"function_definition", "lambda_expression"},
        "loops": {"for_statement", "for_range_loop", "while_statement", "do_statement"},
        "ternary": {"conditional_expression"},
        "catch": {"catch_clause"},
        "case": {"case_statement"},
        "switch": {"switch_statement"},
        "ops": {"&&", "||"},
    },
}
_NAME_TYPES = {"identifier", "field_identifier", "qualified_identifier", "destructor_name", "operator_name",
               "property_identifier"}


def _ts_name(fn):
    node = fn.child_by_field_name("name")
    if node is None:
        node = fn.child_by_field_name("declarator")
        while node is not None and node.type not in _NAME_TYPES:
            node = node.child_by_field_name("declarator") or (node.named_children[0] if node.named_children else None)
    if node is None and fn.parent is not None and fn.parent.type == "variable_declarator":
        node = fn.parent.child_by_field_name("name")
    return node.text.decode("utf-8", "replace") if node is not None else "<anonymous>"


def _is_case(node, cfg):
    if node.type not in cfg["case"]:
        return False
    text = node.text.decode("utf-8", "replace").lstrip()
    return text.startswith("case")  # `default` does not add a path


def _decision_points(node, cfg, enter_functions):
    """Number of decision points under `node` (not counting `node` itself)."""
    count = 0
    stack = list(node.children)
    while stack:
        n = stack.pop()
        t = n.type
        if t in cfg["functions"] and not enter_functions:
            continue
        if t == "if_statement" or t in cfg["loops"] or t in cfg["catch"] or t in cfg["ternary"]:
            count += 1
        elif _is_case(n, cfg):
            count += 1
        elif t == "binary_expression":
            op = n.child_by_field_name("operator")
            if op is not None and op.type in cfg["ops"]:
                count += 1
        stack.extend(n.children)
    return count


class _TsCognitive:
    def __init__(self, cfg, name):
        self.cfg, self.name, self.total = cfg, name, 0

    def visit(self, node, nesting, elif_=False):
        cfg, t = self.cfg, node.type
        if t in cfg["functions"]:
            return  # nested function: measured on its own
        structural = False
        if t == "if_statement":
            self.total += 1 if elif_ else 1 + nesting
            structural = True
        elif t in cfg["loops"] or t in cfg["catch"] or t in cfg["ternary"] or t in cfg["switch"]:
            self.total += 1 + nesting
            structural = True
        elif t == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and op.type in cfg["ops"]:
                parent = node.parent
                same = parent is not None and parent.type == "binary_expression" and \
                    (parent.child_by_field_name("operator") is not None and parent.child_by_field_name("operator").type == op.type)
                if not same:
                    self.total += 1
        elif t == "call_expression" or t == "method_invocation":
            fn = node.child_by_field_name("function") or node.child_by_field_name("name")
            if fn is not None and self.name and fn.text.decode("utf-8", "replace").split(".")[-1] == self.name:
                self.total += 1

        condition = node.child_by_field_name("condition") if structural else None
        alternative = node.child_by_field_name("alternative") if t == "if_statement" else None
        for child in node.children:
            if child.type == "else_clause" or (alternative is not None and child.id == alternative.id):
                inner = child
                if child.type == "else_clause":
                    nested = [c for c in child.named_children if c.type == "if_statement"]
                    inner = nested[0] if nested else None
                if inner is not None and inner.type == "if_statement":
                    self.visit(inner, nesting, elif_=True)
                else:
                    self.total += 1
                    self.visit_children(child, nesting + 1)
                continue
            if condition is not None and child.id == condition.id:
                self.visit(child, nesting)
            else:
                self.visit(child, nesting + 1 if structural else nesting)

    def visit_children(self, node, nesting):
        for child in node.children:
            self.visit(child, nesting)


def _ts_cognitive(fn, cfg, name):
    c = _TsCognitive(cfg, name)
    for child in fn.children:
        c.visit(child, 0)
    return c.total


def _tree_sitter(code, lang):
    parsed = treesitter_engine.Parsed(lang, code)
    if parsed.has_error:
        return None
    cfg = _TS[lang]
    functions, stack = [], [parsed.tree.root_node]
    while stack:
        n = stack.pop()
        if n.is_named and n.type in cfg["functions"]:
            name = _ts_name(n)
            functions.append({
                "name": name, "line": n.start_point.row + 1,
                "lines": n.end_point.row - n.start_point.row + 1,
                "cyclomatic": 1 + _decision_points(n, cfg, enter_functions=False),
                "cognitive": _ts_cognitive(n, cfg, name if name != "<anonymous>" else None),
            })
        stack.extend(n.children)
    functions.sort(key=lambda f: f["line"])
    file_cyclomatic = 1 + _decision_points(parsed.tree.root_node, cfg, enter_functions=True)
    return functions, file_cyclomatic


# ──────────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────────

def maintainability_index(volume, cyclomatic, loc):
    if loc <= 0:
        return 100.0
    raw = 171 - 5.2 * math.log(max(volume, 1)) - 0.23 * cyclomatic - 16.2 * math.log(loc)
    return round(max(0.0, min(100.0, raw * 100 / 171)), 1)


def mi_rank(mi):
    return "good" if mi >= 20 else "moderate" if mi >= 10 else "poor"


def compute(code, lang, code_lines):
    """Metrics for one file, or None when the language has none or the code does
    not parse. `code_lines` is the number of non-blank, non-comment lines."""
    try:
        if lang == "python":
            functions, file_cc, halstead = _python(code)
        elif lang in _TS:
            result = _tree_sitter(code, lang)
            if result is None:
                return None
            functions, file_cc = result
            halstead = None
        else:
            return None
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None

    cyc = [f["cyclomatic"] for f in functions]
    cog = [f["cognitive"] for f in functions]
    out = {
        "cyclomatic": file_cc,
        "max_function_cyclomatic": max(cyc, default=0),
        "avg_function_cyclomatic": round(sum(cyc) / len(cyc), 1) if cyc else 0,
        "cognitive_total": sum(cog),
        "max_function_cognitive": max(cog, default=0),
        "functions": sorted(functions, key=lambda f: (-f["cognitive"], -f["cyclomatic"], f["line"]))[:10],
        "halstead": halstead,
        "maintainability_index": None,
        "maintainability_rank": None,
    }
    if halstead is not None:
        mi = maintainability_index(halstead["volume"], file_cc, code_lines)
        out["maintainability_index"], out["maintainability_rank"] = mi, mi_rank(mi)
    return out
