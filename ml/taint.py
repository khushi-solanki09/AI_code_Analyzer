"""Taint analysis for Python.

Follows data from where it enters the program (a source, such as `input()` or
`request.args`) to where it becomes dangerous (a sink, such as `cursor.execute`
or `os.system`), through assignments, f-strings, `%` and `.format`, containers,
loops, branches and calls to functions defined in the same file.

What it does:
  * tracks variables statement by statement inside each function and at module
    level; branches are merged (a variable is tainted if it is tainted on any path)
  * summarises every local function (which parameters reach a sink, which reach
    the return value), so `run(request.args["c"])` is reported at the sink inside
    `run`, with the call that passed the data
  * understands sanitizers: `int()`, `shlex.quote`, `html.escape`,
    `os.path.basename` ... and only for the kinds of sink they protect

What it does not do (so a clean result is not a proof):
  * no tracking through attributes of objects (`self.x`), other files, or
    dynamic dispatch; unknown library calls pass taint from arguments to the result
  * validation by condition (`if x.isdigit():`) is not understood, so such code
    can still be reported
"""

import ast
from collections import namedtuple

# Origin of tainted data. kind is "src" (real untrusted input) or "param"
# (a function parameter, used to build summaries). `safe` holds the sink kinds
# the value has been sanitized for.
Origin = namedtuple("Origin", "kind desc line safe")

SINK_KINDS = ("sql", "command", "code", "path", "deserialize", "ssrf", "redirect", "template", "log")

SOURCE_CALLS = {"input", "raw_input"}
SOURCE_QUALNAMES = ("flask.request", "sys.argv", "sys.stdin")
ROUTE_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "api_route"}
REQUEST_PARAM_NAMES = {"request", "req"}

# Calls whose result is safe for every sink.
CLEAN_CALLS = {
    "int", "float", "bool", "len", "round", "ord", "hash", "id", "abs", "isinstance", "type",
    "uuid.UUID", "decimal.Decimal", "flask.url_for", "werkzeug.utils.secure_filename",
    "datetime.datetime.strptime", "ipaddress.ip_address",
}
# Calls that make a value safe for particular kinds of sink.
SANITIZERS = {
    "shlex.quote": {"command"},
    "pipes.quote": {"command"},
    "html.escape": {"template"},
    "markupsafe.escape": {"template"},
    "flask.escape": {"template"},
    "bleach.clean": {"template"},
    "os.path.basename": {"path"},
    "re.escape": {"sql", "command", "code"},
    "urllib.parse.quote": {"command", "template"},
    "urllib.parse.quote_plus": {"command", "template"},
}

SUBPROCESS_CALLS = {
    "subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output",
    "subprocess.check_call", "subprocess.getoutput", "subprocess.getstatusoutput",
}

# qualified name -> (kind, index of the argument that matters)
SINKS = {
    "eval": ("code", 0), "exec": ("code", 0), "compile": ("code", 0),
    "os.system": ("command", 0), "os.popen": ("command", 0),
    "os.execl": ("command", 0), "os.execv": ("command", 0),
    "open": ("path", 0), "io.open": ("path", 0),
    "os.remove": ("path", 0), "os.unlink": ("path", 0), "os.rmdir": ("path", 0),
    "os.listdir": ("path", 0), "os.makedirs": ("path", 0), "os.mkdir": ("path", 0),
    "os.rename": ("path", 0), "shutil.rmtree": ("path", 0), "shutil.copy": ("path", 0),
    "shutil.move": ("path", 0), "flask.send_file": ("path", 0),
    "flask.send_from_directory": ("path", 1),
    "pickle.loads": ("deserialize", 0), "pickle.load": ("deserialize", 0),
    "cPickle.loads": ("deserialize", 0), "marshal.loads": ("deserialize", 0),
    "dill.loads": ("deserialize", 0), "shelve.open": ("deserialize", 0),
    "yaml.load": ("deserialize", 0), "yaml.unsafe_load": ("deserialize", 0),
    "jsonpickle.decode": ("deserialize", 0),
    "requests.get": ("ssrf", 0), "requests.post": ("ssrf", 0), "requests.put": ("ssrf", 0),
    "requests.delete": ("ssrf", 0), "requests.head": ("ssrf", 0), "requests.patch": ("ssrf", 0),
    "requests.request": ("ssrf", 1), "urllib.request.urlopen": ("ssrf", 0),
    "urllib.request.Request": ("ssrf", 0), "urllib.request.urlretrieve": ("ssrf", 0),
    "httpx.get": ("ssrf", 0), "httpx.post": ("ssrf", 0),
    "flask.redirect": ("redirect", 0), "django.shortcuts.redirect": ("redirect", 0),
    "flask.render_template_string": ("template", 0), "jinja2.Template": ("template", 0),
    "mako.template.Template": ("template", 0), "flask.Markup": ("template", 0),
    "markupsafe.Markup": ("template", 0),
    "sqlalchemy.text": ("sql", 0), "sqlalchemy.sql.text": ("sql", 0),
    "pandas.read_sql": ("sql", 0), "pandas.read_sql_query": ("sql", 0),
}
SINKS.update({"logging.%s" % n: ("log", 0) for n in ("debug", "info", "warning", "warn", "error", "critical", "exception")})
SINKS["logging.log"] = ("log", 1)
SQL_METHODS = {"execute", "executemany", "executescript", "raw"}

KIND_LABEL = {
    "sql": "an SQL query", "command": "a shell command", "code": "eval/exec",
    "path": "a file path", "deserialize": "a deserializer", "ssrf": "an outgoing request URL",
    "redirect": "a redirect", "template": "a template or HTML", "log": "a log message",
}


MAX_STEPS = 300_000   # statements and expressions visited, a guard against pathological nesting
MAX_LOOP_REPEAT_DEPTH = 2


class BudgetExceeded(Exception):
    pass


class Summary:
    """What a local function does with its parameters."""

    def __init__(self, node, is_method):
        args = node.args
        names = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
        self.node = node
        self.params = names
        self.offset = 1 if is_method and names and names[0] in ("self", "cls") else 0
        self.return_params = {}   # param index -> set of kinds it is safe for
        self.return_src = frozenset()
        self.sinks = {}           # (param index, kind, line) -> kinds safe for

    def key(self):
        return (tuple(sorted(self.return_params.items())), self.return_src, tuple(sorted(self.sinks.items())))


def _safe_union(a, b):
    return a | b


class Analyzer:
    def __init__(self, ctx):
        self.ctx = ctx
        self.summaries = {}
        self.methods = {}
        self.flows = {}       # (line, kind) -> note
        self.collect = False
        self.steps = 0
        self.loop_depth = 0

    # ── entry ─────────────────────────────────────────────────────────

    def run(self):
        funcs = []
        for node in ast.walk(self.ctx.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                parent = self.ctx.parent.get(node)
                is_method = isinstance(parent, ast.ClassDef)
                summary = Summary(node, is_method)
                funcs.append((node, summary))
                if is_method:
                    self.methods.setdefault(node.name, summary)
                elif isinstance(parent, ast.Module):
                    self.summaries.setdefault(node.name, summary)
        try:
            for _ in range(3):  # summaries depend on each other; iterate to a fixed point
                before = [s.key() for _, s in funcs]
                for node, summary in funcs:
                    self._function(node, summary)
                if before == [s.key() for _, s in funcs]:
                    break
            self.collect = True
            self._module()
            for node, summary in funcs:
                self._function(node, summary)
        except BudgetExceeded:
            pass  # absurdly large or deeply nested code: keep what was found so far
        return self.flows

    def _module(self):
        env = {}
        body = [n for n in self.ctx.tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        self._block(body, env, None)
        for node in self.ctx.tree.body:
            if isinstance(node, ast.ClassDef):  # class-level statements
                inner = [n for n in node.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
                self._block(inner, dict(env), None)

    def _function(self, node, summary):
        env = {}
        is_route = any(self._is_route(d) for d in node.decorator_list)
        for i, name in enumerate(summary.params):
            if i < summary.offset:
                continue
            if is_route:
                env[name] = frozenset({Origin("src", "URL parameter '%s'" % name, node.lineno, frozenset())})
            elif name in REQUEST_PARAM_NAMES:
                env[name] = frozenset({Origin("src", "request object", node.lineno, frozenset())})
            else:
                env[name] = frozenset({Origin("param", str(i), node.lineno, frozenset())})
        # Reset what a previous pass learned, then recompute
        summary.return_params = {}
        summary.return_src = frozenset()
        summary.sinks = {}
        self._block(node.body, env, summary)

    def _is_route(self, deco):
        target = deco.func if isinstance(deco, ast.Call) else deco
        return isinstance(target, ast.Attribute) and target.attr in ROUTE_DECORATORS

    # ── statements ────────────────────────────────────────────────────

    def _block(self, stmts, env, summary):
        for stmt in stmts:
            self._stmt(stmt, env, summary)

    @staticmethod
    def _merge(target, other):
        for name, taint in other.items():
            target[name] = target.get(name, frozenset()) | taint

    def _tick(self):
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise BudgetExceeded()

    def _loop(self, s, env, summary, bind=None):
        """Walk a loop body. Inner loops are walked once; the two outer levels
        twice so values carried round the loop are seen."""
        passes = 2 if self.loop_depth < MAX_LOOP_REPEAT_DEPTH else 1
        self.loop_depth += 1
        try:
            for _ in range(passes):
                if bind is not None:
                    self._bind(s.target, bind, env, summary)
                if isinstance(s, ast.While):
                    self._expr(s.test, env, summary)
                self._block(s.body, env, summary)
        finally:
            self.loop_depth -= 1

    def _stmt(self, s, env, summary):
        self._tick()
        if isinstance(s, ast.Assign):
            t = self._expr(s.value, env, summary)
            for target in s.targets:
                self._bind(target, t, env, summary)
        elif isinstance(s, ast.AnnAssign):
            if s.value is not None:
                self._bind(s.target, self._expr(s.value, env, summary), env, summary)
        elif isinstance(s, ast.AugAssign):
            t = self._expr(s.value, env, summary)
            if isinstance(s.target, ast.Name):
                env[s.target.id] = env.get(s.target.id, frozenset()) | t
            else:
                self._bind(s.target, t, env, summary)
        elif isinstance(s, (ast.Expr,)):
            self._expr(s.value, env, summary)
        elif isinstance(s, ast.Return):
            if s.value is not None:
                t = self._expr(s.value, env, summary)
                if summary is not None:
                    for o in t:
                        if o.kind == "param":
                            idx = int(o.desc)
                            prev = summary.return_params.get(idx)
                            summary.return_params[idx] = o.safe if prev is None else prev & o.safe
                        else:
                            summary.return_src = summary.return_src | {o}
        elif isinstance(s, ast.If):
            self._expr(s.test, env, summary)
            a, b = dict(env), dict(env)
            self._block(s.body, a, summary)
            self._block(s.orelse, b, summary)
            env.clear()
            env.update(a)
            self._merge(env, b)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            it = self._expr(s.iter, env, summary)
            self._loop(s, env, summary, bind=it)
            self._block(s.orelse, env, summary)
        elif isinstance(s, ast.While):
            self._loop(s, env, summary)
            self._block(s.orelse, env, summary)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                t = self._expr(item.context_expr, env, summary)
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, t, env, summary)
            self._block(s.body, env, summary)
        elif isinstance(s, ast.Try) or s.__class__.__name__ == "TryStar":
            self._block(s.body, env, summary)
            for h in s.handlers:
                branch = dict(env)
                self._block(h.body, branch, summary)
                self._merge(env, branch)
            self._block(s.orelse, env, summary)
            self._block(s.finalbody, env, summary)
        elif isinstance(s, ast.Match):
            self._expr(s.subject, env, summary)
            for case in s.cases:
                branch = dict(env)
                self._block(case.body, branch, summary)
                self._merge(env, branch)
        elif isinstance(s, (ast.Assert, ast.Raise, ast.Delete)):
            for child in ast.iter_child_nodes(s):
                if isinstance(child, ast.expr):
                    self._expr(child, env, summary)
        # nested function and class definitions are analysed on their own

    def _bind(self, target, taint, env, summary):
        if isinstance(target, ast.Name):
            env[target.id] = taint
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._bind(elt, taint, env, summary)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, taint, env, summary)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            base = target.value
            while isinstance(base, (ast.Attribute, ast.Subscript)):
                base = base.value
            if isinstance(base, ast.Name):  # d["k"] = tainted  taints d
                env[base.id] = env.get(base.id, frozenset()) | taint

    # ── expressions ───────────────────────────────────────────────────

    def _expr(self, e, env, summary):
        """Taint of an expression. Also reports any sink the expression contains."""
        self._tick()
        if e is None or isinstance(e, ast.Constant):
            return frozenset()
        if isinstance(e, ast.Name):
            return env.get(e.id, frozenset())
        if isinstance(e, ast.Attribute):
            src = self._source_attr(e)
            return self._expr(e.value, env, summary) | src
        if isinstance(e, ast.Subscript):
            base = self._expr(e.value, env, summary)
            self._expr(e.slice, env, summary)
            return base | self._source_attr(e.value)
        if isinstance(e, ast.JoinedStr):
            return self._union((v.value for v in e.values if isinstance(v, ast.FormattedValue)), env, summary)
        if isinstance(e, ast.BinOp):
            return self._union((e.left, e.right), env, summary)
        if isinstance(e, ast.BoolOp):
            return self._union(e.values, env, summary)
        if isinstance(e, ast.UnaryOp):
            t = self._expr(e.operand, env, summary)
            return frozenset() if isinstance(e.op, ast.Not) else t
        if isinstance(e, ast.Compare):
            self._union([e.left] + list(e.comparators), env, summary)
            return frozenset()
        if isinstance(e, ast.IfExp):
            self._expr(e.test, env, summary)
            return self._union((e.body, e.orelse), env, summary)
        if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
            return self._union(e.elts, env, summary)
        if isinstance(e, ast.Dict):
            return self._union([k for k in e.keys if k is not None] + list(e.values), env, summary)
        if isinstance(e, (ast.Starred, ast.Await)):
            return self._expr(e.value, env, summary)
        if isinstance(e, ast.NamedExpr):
            t = self._expr(e.value, env, summary)
            self._bind(e.target, t, env, summary)
            return t
        if isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            for gen in e.generators:
                self._bind(gen.target, self._expr(gen.iter, inner, summary), inner, summary)
                for cond in gen.ifs:
                    self._expr(cond, inner, summary)
            if isinstance(e, ast.DictComp):
                return self._union((e.key, e.value), inner, summary)
            return self._expr(e.elt, inner, summary)
        if isinstance(e, ast.Call):
            return self._call(e, env, summary)
        if isinstance(e, ast.Lambda):
            return frozenset()
        return self._union((c for c in ast.iter_child_nodes(e) if isinstance(c, ast.expr)), env, summary)

    def _union(self, nodes, env, summary):
        out = frozenset()
        for n in nodes:
            out = out | self._expr(n, env, summary)
        return out

    def _source_attr(self, node):
        """Taint contributed by the attribute/name itself (flask.request.*, sys.argv)."""
        q = self.ctx.qualname(node)
        if q and any(q == s or q.startswith(s + ".") for s in SOURCE_QUALNAMES):
            return frozenset({Origin("src", _short(node), node.lineno, frozenset())})
        return frozenset()

    # ── calls ─────────────────────────────────────────────────────────

    def _call(self, call, env, summary):
        arg_taints = [self._expr(a, env, summary) for a in call.args]
        kw_taints = {k.arg: self._expr(k.value, env, summary) for k in call.keywords}
        recv = frozenset()
        if isinstance(call.func, ast.Attribute):
            recv = self._expr(call.func.value, env, summary) | self._source_attr(call.func.value)
        elif not isinstance(call.func, ast.Name):
            recv = self._expr(call.func, env, summary)

        name = self.ctx.qualname(call.func) if isinstance(call.func, (ast.Name, ast.Attribute)) else None
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else None

        self._check_sinks(call, name, attr, arg_taints, kw_taints, env, summary)

        # sources
        if name in SOURCE_CALLS:
            return frozenset({Origin("src", "%s()" % name, call.lineno, frozenset())})
        # sanitizers
        if name in CLEAN_CALLS:
            return frozenset()
        if name in SANITIZERS:
            kinds = frozenset(SANITIZERS[name])
            merged = frozenset().union(*arg_taints, *kw_taints.values()) if (arg_taints or kw_taints) else frozenset()
            return frozenset(o._replace(safe=o.safe | kinds) for o in merged)

        # calls to functions defined in this file
        callee = self._callee(call)
        if callee is not None:
            return self._apply_summary(call, callee, arg_taints, kw_taints, summary)

        # unknown call: taint flows from the receiver and the arguments to the result
        return frozenset().union(recv, *arg_taints, *kw_taints.values())

    def _callee(self, call):
        if isinstance(call.func, ast.Name):
            return self.summaries.get(call.func.id)
        if isinstance(call.func, ast.Attribute):
            return self.methods.get(call.func.attr)
        return None

    def _args_for(self, callee, call, arg_taints, kw_taints):
        """Map parameter index -> taint at this call."""
        mapped = {}
        is_bound = isinstance(call.func, ast.Attribute)
        start = callee.offset if is_bound else 0
        for i, t in enumerate(arg_taints):
            mapped[start + i] = t
        for name, t in kw_taints.items():
            if name in callee.params:
                mapped[callee.params.index(name)] = t
        return mapped

    def _apply_summary(self, call, callee, arg_taints, kw_taints, summary):
        mapped = self._args_for(callee, call, arg_taints, kw_taints)
        fname = callee.node.name
        for (idx, kind, line), safe in callee.sinks.items():
            for o in mapped.get(idx, frozenset()):
                if kind in o.safe or kind in safe:
                    continue
                if o.kind == "src":
                    self._report(line, kind, "%s (line %d), passed to %s() at line %d" % (o.desc, o.line, fname, call.lineno))
                elif summary is not None:
                    key = (int(o.desc), kind, line)
                    prev = summary.sinks.get(key)
                    summary.sinks[key] = (o.safe | safe) if prev is None else prev & (o.safe | safe)
        result = frozenset(callee.return_src)
        for idx, safe in callee.return_params.items():
            result = result | frozenset(o._replace(safe=o.safe | safe) for o in mapped.get(idx, frozenset()))
        return result

    # ── sinks ─────────────────────────────────────────────────────────

    def _check_sinks(self, call, name, attr, arg_taints, kw_taints, env, summary):
        kind, idx = None, 0
        if name in SINKS:
            kind, idx = SINKS[name]
        elif name in SUBPROCESS_CALLS:
            kind = "command"
            shell = next((k.value for k in call.keywords if k.arg == "shell"), None)
            shell_true = isinstance(shell, ast.Constant) and shell.value is True
            first = call.args[0] if call.args else None
            stringish = isinstance(first, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(first, ast.Call) and isinstance(first.func, ast.Attribute) and first.func.attr == "format")
            if not (shell_true or stringish or name in ("subprocess.getoutput", "subprocess.getstatusoutput")):
                return
        elif attr in SQL_METHODS and name not in ("os.execute",):
            kind = "sql"
        if kind is None:
            return
        if name == "yaml.load" and any(k.arg == "Loader" and "Safe" in ast.unparse(k.value) for k in call.keywords):
            return
        if idx >= len(arg_taints):
            taint = kw_taints.get("url") or kw_taints.get("path") or kw_taints.get("file") or frozenset()
        else:
            taint = arg_taints[idx]
        if not taint:
            return
        if kind in ("ssrf", "redirect") and self._fixed_prefix(call.args[idx] if idx < len(call.args) else None, kind):
            return
        for o in taint:
            if kind in o.safe:
                continue
            if o.kind == "src":
                self._report(call.lineno, kind, "%s (line %d)" % (o.desc, o.line))
            elif summary is not None:
                key = (int(o.desc), kind, call.lineno)
                prev = summary.sinks.get(key)
                summary.sinks[key] = o.safe if prev is None else prev & o.safe

    @staticmethod
    def _fixed_prefix(arg, kind):
        """A URL that starts with a fixed host (or a local path) cannot be pointed elsewhere."""
        text = None
        if isinstance(arg, ast.JoinedStr) and arg.values and isinstance(arg.values[0], ast.Constant):
            text = arg.values[0].value
        elif isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)) and isinstance(arg.left, ast.Constant) \
                and isinstance(arg.left.value, str):
            text = arg.left.value
        elif isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format" \
                and isinstance(arg.func.value, ast.Constant) and isinstance(arg.func.value.value, str):
            text = arg.func.value.value
        if not isinstance(text, str):
            return False
        if kind == "ssrf":
            import re
            return bool(re.match(r"^[a-z][a-z0-9+.-]*://[^/{%]+/", text, re.I))
        return text.startswith("/") and not text.startswith("//")

    def _report(self, line, kind, note):
        if not self.collect:
            return
        self.flows.setdefault((line, kind), note)


def _short(node):
    text = ast.unparse(node)
    return text if len(text) <= 40 else text[:37] + "..."


def analyze(ctx):
    """All taint flows in the module: {(sink line, kind): note}. Cached on ctx."""
    if not hasattr(ctx, "_taint_flows"):
        ctx._taint_flows = Analyzer(ctx).run()
    return ctx._taint_flows
