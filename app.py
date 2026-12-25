"""Flask web server: connects the analysis modules to the web UI.

Operational behaviour (all configurable through environment variables):

    ANALYZE_RATE_LIMIT      limit for POST /analyze per client IP
                            (default "30 per minute;500 per day")
    RATE_LIMIT_ENABLED      "0" switches rate limiting off (default on)
    RATELIMIT_STORAGE_URI   where counters live (default memory://, which is
                            per process; use redis://... with several workers)
    TRUST_PROXY             number of reverse proxies in front of the app. Only
                            then are X-Forwarded-* headers believed, so the
                            limiter sees the real client IP and not the proxy
    LOG_LEVEL               default INFO

Every request gets an id (X-Request-ID, taken from the caller or generated),
is logged as one JSON line, and the submitted code is never logged.
"""

import hmac
import json
import logging
import os
import re
import sys
import time
import uuid

from flask import Flask, g, jsonify, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

import auth
import github_pr
import jobs as jobs_module
import metrics as metrics_module
import safelog
from db import Database
from ml import chat as ai_chat
from ml import llm
from ml.autofix import autofix
from ml.bug_detector import detect_bugs
from ml.classifier import classify_code
from ml.complexity import analyze_complexity
from ml.explain import explain_finding, find_finding
from ml.preprocess import DISPLAY_NAMES, SUPPORTED_LANGUAGES, normalize_language
from pipeline import health_score, run_analysis  # noqa: F401  (health_score is re-exported)

MAX_CODE_CHARS = 50_000          # about 1,500 lines of code
MAX_BODY_BYTES = 256 * 1024      # hard limit on the whole request

DEFAULT_ANALYZE_LIMIT = "30 per minute;500 per day"
DEFAULT_EXPLAIN_LIMIT = "6 per minute;100 per day"
DEFAULT_CHAT_LIMIT = "10 per minute;150 per day"
DEFAULT_AUTH_LIMIT = "10 per minute;100 per day"
_REQUEST_ID_OK = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

log = logging.getLogger("analyzer")


class JsonFormatter(logging.Formatter):
    """One JSON object per log line. Extra fields passed via `extra=` are kept."""

    RESERVED = set(logging.makeLogRecord({}).__dict__) | {"message", "asctime"}

    def format(self, record):
        entry = {
            "time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "event": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in self.RESERVED:
                entry[key] = value
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


class _StdoutHandler(logging.StreamHandler):
    """Writes to whatever sys.stdout is at the moment of the call."""

    def __init__(self):
        super().__init__(sys.stdout)

    @property
    def stream(self):
        return sys.stdout

    @stream.setter
    def stream(self, _value):
        pass


def _setup_logging():
    if log.handlers:
        return
    handler = _StdoutHandler()
    handler.setFormatter(JsonFormatter())
    log.addHandler(handler)
    log.setLevel(os.environ.get("LOG_LEVEL", "INFO").upper())
    log.propagate = False



# Sent with every response. The page uses inline event handlers, so scripts cannot be limited to 'self' without a
# rewrite; the other directives still stop framing, <base> tricks, plugins, form posts elsewhere and data being sent
# to any other origin by injected script.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class BadRequest(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


def _flag(data, key, default=True):
    """Optional boolean option, `default` when missing."""
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise BadRequest("'%s' must be true or false." % key)
    return value


def _parse_request():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise BadRequest("Request body must be a JSON object, e.g. {\"code\": \"...\", \"language\": \"Python\"}.")

    code = data.get("code")
    if not isinstance(code, str):
        raise BadRequest("'code' must be a string.")
    if not code.strip():
        raise BadRequest("Code is empty!")
    if len(code) > MAX_CODE_CHARS:
        raise BadRequest("Code is too long (%d characters). The limit is %d." % (len(code), MAX_CODE_CHARS), 413)

    language = normalize_language(data.get("language", "Python"))
    if language is None:
        supported = ", ".join(DISPLAY_NAMES[l] for l in SUPPORTED_LANGUAGES)
        raise BadRequest("Unsupported language. Supported: %s." % supported)

    return {
        "code": code,
        "language": language,
        "run_bug": _flag(data, "run_bug"),
        "run_complex": _flag(data, "run_complex"),
        "run_security": _flag(data, "run_security"),
        "run_ml": _flag(data, "run_ml"),
        "save": _flag(data, "save", default=False),
    }


def create_app(analyze_limit=None, rate_limit_enabled=None, storage_uri=None, database_url=None, job_queue=None):
    """Build the Flask app. Arguments override the environment (used by tests)."""
    _setup_logging()
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES

    proxies = int(os.environ.get("TRUST_PROXY", "0") or 0)
    if proxies > 0:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies, x_proto=proxies, x_host=proxies)

    if rate_limit_enabled is None:
        rate_limit_enabled = os.environ.get("RATE_LIMIT_ENABLED", "1") != "0"
    analyze_limit = analyze_limit or os.environ.get("ANALYZE_RATE_LIMIT", DEFAULT_ANALYZE_LIMIT)
    explain_limit = os.environ.get("EXPLAIN_RATE_LIMIT", DEFAULT_EXPLAIN_LIMIT)
    chat_limit = os.environ.get("CHAT_RATE_LIMIT", DEFAULT_CHAT_LIMIT)
    auth_limit = os.environ.get("AUTH_RATE_LIMIT", DEFAULT_AUTH_LIMIT)
    database = Database(database_url)
    app.db = database
    queue = job_queue or jobs_module.make_jobs(os.environ.get("REDIS_URL"))
    app.jobs = queue
    metrics = metrics_module.Metrics()
    app.metrics = metrics
    jwt_secret = auth.get_secret()
    token_minutes = int(os.environ.get("JWT_TTL_MINUTES", "60") or 60)
    limiter = Limiter(
        get_remote_address,
        app=app,
        storage_uri=storage_uri or os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
        enabled=rate_limit_enabled,
        headers_enabled=True,
    )
    app.limiter = limiter  # Flask-Limiter keeps only a weak reference to itself

    # ===== request id + one JSON log line per request =====
    @app.before_request
    def start_request():
        incoming = request.headers.get("X-Request-ID", "")
        g.request_id = incoming if _REQUEST_ID_OK.match(incoming) else uuid.uuid4().hex[:16]
        g.started = time.perf_counter()

    @app.after_request
    def finish_request(response):
        response.headers["X-Request-ID"] = g.get("request_id", "-")
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.endpoint not in ("static", "home"):
            response.headers["Cache-Control"] = "no-store"     # results, history and tokens must not sit in caches
        if request.endpoint != "static":
            route = request.url_rule.rule if request.url_rule else "unmatched"
            metrics.observe_request(request.method, route, response.status_code,
                                    time.perf_counter() - g.get("started", time.perf_counter()))
            log.info("request", extra={
                "request_id": g.get("request_id", "-"),
                "method": request.method,
                "path": request.path,
                "status": response.status_code,
                "duration_ms": round((time.perf_counter() - g.get("started", time.perf_counter())) * 1000, 1),
                "ip": request.remote_addr,
                "bytes_in": request.content_length or 0,
            })
        return response

    @app.route("/")
    def home():
        return render_template("index.html")

    @app.route("/health")
    @limiter.exempt
    def health():
        return jsonify({"status": "ok"})

    @app.route("/metrics")
    @limiter.exempt
    def metrics_endpoint():
        """Prometheus text. Switched off (404) unless METRICS_TOKEN is set; then a matching bearer token is required."""
        token = os.environ.get("METRICS_TOKEN")
        if not token:
            raise BadRequest("Not found.", 404)
        supplied = auth.bearer_token(request.headers.get("Authorization")) or ""
        if not hmac.compare_digest(supplied.encode(), token.encode()):
            raise BadRequest("Invalid or missing metrics token.", 401)
        if request.args.get("format") == "json":
            return jsonify(metrics.snapshot())
        return app.response_class(metrics.render(), mimetype="text/plain; version=0.0.4")

    @app.route("/analyze", methods=["POST"])
    @limiter.limit(analyze_limit)
    def analyze():
        """Analyze code with the modules the caller switched on."""
        opts = _parse_request()
        code, language = opts["code"], opts["language"]
        user_id = None
        if opts["save"]:
            user_id = current_user_id()
            if user_id is None:
                raise BadRequest("Log in to save an analysis to your history.", 401)

        result = run_analysis(
            code, language,
            run_bug=opts["run_bug"], run_complex=opts["run_complex"],
            run_security=opts["run_security"], run_ml=opts["run_ml"],
        )
        metrics.add_findings(result["bug_summary"])
        if user_id is not None:
            result["saved_id"] = database.save_analysis(user_id, DISPLAY_NAMES[language], code, result)
        return jsonify(result)

    # ===== BACKGROUND JOBS =====
    @app.route("/jobs", methods=["POST"])
    @limiter.limit(analyze_limit)
    def submit_job():
        """Queue an analysis and return at once; fetch the result with GET /jobs/<id>."""
        opts = _parse_request()
        if opts["save"]:
            raise BadRequest("'save' is not supported for background jobs. Use POST /analyze to save.")
        payload = {k: opts[k] for k in ("code", "language", "run_bug", "run_complex", "run_security", "run_ml")}
        try:
            job_id = queue.submit(payload)
        except jobs_module.QueueFull:
            raise BadRequest("Too many jobs are waiting. Try again in a moment.", 503) from None
        except Exception:
            app.logger.error("could not queue job: %s", safelog.where(sys.exc_info()[1]))
            raise BadRequest("The job queue is unavailable right now.", 503) from None
        metrics.inc("jobs_submitted_total")
        response = jsonify({"job_id": job_id, "status": "queued", "status_url": "/jobs/" + job_id})
        response.status_code = 202
        response.headers["Location"] = "/jobs/" + job_id
        return response

    @app.route("/jobs/<job_id>")
    @limiter.exempt
    def job_status(job_id):
        if not re.fullmatch(r"[A-Za-z0-9_-]{16,32}", job_id):
            raise BadRequest("Job not found or expired.", 404)
        try:
            info = queue.status(job_id)
        except Exception:
            app.logger.error("could not read job: %s", safelog.where(sys.exc_info()[1]))
            raise BadRequest("The job queue is unavailable right now.", 503) from None
        if info is None:
            raise BadRequest("Job not found or expired.", 404)
        return jsonify(info)

    # ===== GITHUB PULL REQUEST REVIEWS =====
    @app.route("/github/webhook", methods=["POST"])
    @limiter.limit("120 per minute")
    def github_webhook():
        secret = os.environ.get("GITHUB_WEBHOOK_SECRET")
        if not secret or not os.environ.get("GITHUB_TOKEN"):
            raise BadRequest("GitHub reviews are not switched on for this server.", 503)
        if not github_pr.verify_signature(secret, request.get_data(), request.headers.get("X-Hub-Signature-256")):
            raise BadRequest("Invalid signature.", 401)
        event = request.headers.get("X-GitHub-Event", "")
        if event == "ping":
            return jsonify({"ok": True})
        try:
            job = github_pr.job_from_event(event, request.get_json(silent=True))
        except ValueError:
            raise BadRequest("Unusable pull_request event.") from None
        if job is None:
            return jsonify({"ignored": True})
        try:
            job_id = queue.submit(job)
        except jobs_module.QueueFull:
            raise BadRequest("Too many jobs are waiting. Try again in a moment.", 503) from None
        except Exception:
            app.logger.error("could not queue pull request review: %s", safelog.where(sys.exc_info()[1]))
            raise BadRequest("The job queue is unavailable right now.", 503) from None
        return jsonify({"queued": True, "job_id": job_id}), 202

    # ===== ACCOUNTS AND HISTORY =====
    def current_user_id():
        """The id inside a valid bearer token whose user still exists, else None."""
        token = auth.bearer_token(request.headers.get("Authorization"))
        user_id = auth.read_token(token, jwt_secret) if token else None
        if user_id is None or database.user_by_id(user_id) is None:
            return None
        return user_id

    def require_user():
        user_id = current_user_id()
        if user_id is None:
            raise BadRequest("Please log in.", 401)
        return user_id

    def credentials():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise BadRequest("Request body must be a JSON object with 'email' and 'password'.")
        return data

    @app.route("/auth/register", methods=["POST"])
    @limiter.limit(auth_limit)
    def register():
        data = credentials()
        email = auth.clean_email(data.get("email"))
        if email is None:
            raise BadRequest("Please enter a valid email address.")
        problem = auth.password_problem(data.get("password"))
        if problem:
            raise BadRequest(problem)
        if database.user_by_email(email) is not None:
            raise BadRequest("That email is already registered. Try logging in.", 409)
        try:
            user_id = database.create_user(email, auth.hash_password(data["password"]))
        except IntegrityError:  # two sign-ups with the same email at the same moment
            raise BadRequest("That email is already registered. Try logging in.", 409) from None
        token = auth.make_token(user_id, jwt_secret, token_minutes)
        return jsonify({"token": token, "user": {"id": user_id, "email": email}}), 201

    @app.route("/auth/login", methods=["POST"])
    @limiter.limit(auth_limit)
    def login():
        data = credentials()
        email = auth.clean_email(data.get("email"))
        password = data.get("password")
        user = database.user_by_email(email) if email and isinstance(password, str) else None
        if not auth.verify_password(password if isinstance(password, str) else "", user.password_hash if user else None):
            raise BadRequest("Invalid email or password.", 401)
        return jsonify({"token": auth.make_token(user.id, jwt_secret, token_minutes),
                        "user": {"id": user.id, "email": user.email}})

    @app.route("/auth/me")
    def me():
        user = database.user_by_id(require_user())
        return jsonify({"id": user.id, "email": user.email})

    @app.route("/auth/me", methods=["DELETE"])
    @limiter.limit(auth_limit)
    def delete_me():
        """Delete the account and all saved history. Needs the password again."""
        user_id = require_user()
        password = credentials().get("password")
        user = database.user_by_id(user_id)
        if not isinstance(password, str) or not auth.verify_password(password, user.password_hash):
            raise BadRequest("Wrong password.", 403)
        database.delete_user(user_id)
        return jsonify({"deleted": True})

    @app.route("/history")
    def history():
        user_id = require_user()
        try:
            limit = max(1, min(100, int(request.args.get("limit", 50))))
            offset = max(0, int(request.args.get("offset", 0)))
        except ValueError:
            raise BadRequest("'limit' and 'offset' must be whole numbers.") from None
        items, total = database.list_analyses(user_id, limit, offset)
        return jsonify({"items": items, "total": total})

    @app.route("/history/<int:analysis_id>")
    def history_item(analysis_id):
        item = database.get_analysis(require_user(), analysis_id)
        if item is None:
            raise BadRequest("Saved analysis not found.", 404)
        return jsonify(item)

    @app.route("/history/<int:analysis_id>", methods=["DELETE"])
    def history_delete(analysis_id):
        if not database.delete_analysis(require_user(), analysis_id):
            raise BadRequest("Saved analysis not found.", 404)
        return jsonify({"deleted": analysis_id})

    @app.route("/fix", methods=["POST"])
    @limiter.limit(analyze_limit)
    def fix():
        """Apply the safe automatic fixes and return the new code with a diff."""
        opts = _parse_request()
        if opts["language"] != "python":
            raise BadRequest("Auto-fix is available for Python only.")
        result = autofix(opts["code"])
        result["language"] = DISPLAY_NAMES[opts["language"]]
        return jsonify(result)

    @app.route("/ai-status")
    @limiter.exempt
    def ai_status():
        """Tells the page whether AI explanations can be offered. Never reveals keys."""
        return jsonify({"available": llm.available(), "provider": llm.provider()})

    @app.route("/explain", methods=["POST"])
    @limiter.limit(explain_limit)
    def explain():
        """AI explanation of one finding. Needs the caller's explicit consent (the code goes to the AI provider)."""
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or data.get("consent") is not True:
            raise BadRequest("Please accept that the code around this finding is sent to the AI provider.")
        opts = _parse_request()
        rule_id, line = data.get("rule_id"), data.get("line")
        if not isinstance(rule_id, int) or isinstance(rule_id, bool) or not isinstance(line, int) or isinstance(line, bool):
            raise BadRequest("'rule_id' and 'line' must be whole numbers.")
        if not llm.available():
            return jsonify({"error": "AI explanations are not switched on for this server."}), 503
        finding = find_finding(detect_bugs(opts["code"], opts["language"]), rule_id, line)
        if finding is None:
            raise BadRequest("That finding was not found in this code. Analyze the code again.")
        try:
            answer = explain_finding(finding, opts["code"], DISPLAY_NAMES[opts["language"]])
        except llm.LLMError as exc:
            log.warning("explain_failed", extra={"request_id": g.get("request_id", "-"), "reason": str(exc)[:120]})
            return jsonify({"error": "The AI service could not answer right now. Please try again later."}), 502
        return jsonify(answer)

    @app.route("/chat", methods=["POST"])
    @limiter.limit(chat_limit)
    def chat():
        """AI answer about the analysis of the submitted code. Needs the caller's explicit consent."""
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or data.get("consent") is not True:
            raise BadRequest("Please accept that your code and question are sent to the AI provider.")
        opts = _parse_request()
        message = data.get("message")
        if not isinstance(message, str) or not message.strip():
            raise BadRequest("'message' must be a non-empty string.")
        if len(message) > ai_chat.MAX_QUESTION:
            raise BadRequest("Question is too long. The limit is %d characters." % ai_chat.MAX_QUESTION, 413)
        history = data.get("history", [])
        if not isinstance(history, list):
            raise BadRequest("'history' must be a list.")
        if not llm.available():
            return jsonify({"error": "AI chat is not switched on for this server."}), 503
        code, language = opts["code"], opts["language"]
        bugs = detect_bugs(code, language)
        complexity = analyze_complexity(code, language)
        classification = classify_code(code, DISPLAY_NAMES[language])
        try:
            answer = ai_chat.answer_question(message, history, code, DISPLAY_NAMES[language], bugs, complexity, classification, language_key=language)
        except llm.LLMError as exc:
            log.warning("chat_failed", extra={"request_id": g.get("request_id", "-"), "reason": str(exc)[:120]})
            return jsonify({"error": "The AI service could not answer right now. Please try again later."}), 502
        return jsonify(answer)

    # ===== ERRORS: always answer in JSON =====
    @app.errorhandler(BadRequest)
    def handle_bad_request(err):
        return jsonify({"error": err.message}), err.status

    @app.errorhandler(413)
    def handle_too_large(_err):
        return jsonify({"error": "Request is too large. The limit is %d KB." % (MAX_BODY_BYTES // 1024)}), 413

    @app.errorhandler(429)
    def handle_rate_limited(err):
        response = jsonify({"error": "Too many requests. Please wait a moment and try again."})
        response.status_code = 429
        retry = getattr(err, "retry_after", None)
        if retry:
            response.headers["Retry-After"] = str(int(retry))
        return response

    @app.errorhandler(HTTPException)
    def handle_http_error(err):
        return jsonify({"error": err.description or err.name}), err.code

    @app.errorhandler(Exception)
    def handle_unexpected(err):
        # Log the exception type, the places it passed and the request id. Never the message (parsers can quote
        # the submitted code in it) and never the code.
        log.error("unhandled_error", extra={
            "request_id": g.get("request_id", "-"),
            "error_type": type(err).__name__,
            "where": safelog.where(err),
        })
        return jsonify({"error": "Something went wrong while analyzing the code."}), 500

    return app


app = create_app()


if __name__ == "__main__":
    # Debug mode exposes an interactive debugger, so it is opt-in:
    #   FLASK_DEBUG=1 python app.py
    debug = os.environ.get("FLASK_DEBUG") == "1"
    port = int(os.environ.get("PORT", "5000"))
    print("Open in browser: http://localhost:%d" % port)
    app.run(debug=debug, port=port)
