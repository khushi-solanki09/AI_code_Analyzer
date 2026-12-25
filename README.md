# AI Code Analyzer

A Flask web app that reviews pasted source code. It finds bugs and security problems with parser-based rules and taint analysis, tags them with CWE and OWASP ids, measures complexity with standard metrics, fixes common Python problems automatically (with a diff you can review), and adds a machine-learning vulnerability hint.

Live demo: https://ai-code-analyzer-i6je.onrender.com/

Everything runs locally on the server. There are no calls to external APIs.

---

## What it does

| Module | How it works |
|---|---|
| Bug and security detection | 99 rules in `ml/rules/rules.yaml`. Code is parsed first: Python with `ast`, JavaScript/Java/C++ with tree-sitter, SQL with sqlparse. If the code does not parse, each rule falls back to a regular expression on a copy with comments and string contents blanked. Every finding reports which engine produced it |
| Taint analysis (Python) | `ml/taint.py` follows untrusted data from sources (`input()`, `sys.argv`, Flask `request`, route parameters) to dangerous sinks across lines, branches, loops and local functions. Eight sink kinds: SQL, shell command, `eval`/`exec`, file path, deserialization, outgoing request URL (SSRF), redirect, template/HTML; plus log injection. Sanitizers such as `shlex.quote`, `int()`, `os.path.basename` and parameterized queries stop the flow |
| CWE and OWASP tags | Every security rule carries a CWE id (19 distinct CWEs) and, where it applies, an OWASP Top 10 (2021) category. The page shows them as badges |
| Complexity | Time and space estimate (static, heuristic) plus standard metrics: cyclomatic complexity, cognitive complexity (SonarSource method), Halstead volume and the maintainability index, for Python, JavaScript, Java and C++ |
| Auto-fix (Python) | `POST /fix` and the "Auto-fix my code" button apply 17 kinds of fix to the source text. Each fix is applied on its own and checked: the code must still parse, the finding it targets must go away and no new high-severity finding may appear. You get a unified diff |
| ML vulnerability hint | One model per language, trained on independent vulnerability datasets (see below). It is a hint with a stated accuracy, not a detector |
| Ask about your analysis | A keyword-based helper that reads the latest analysis and answers from it. It is not an AI model. With a Gemini key a switch turns on an AI chat instead (see Optional AI features below) |
| Interface | Editor-style page: syntax-highlighted code with findings underlined on the exact lines, a hover card per finding, a dashboard (health score, severity donut, OWASP bars), a Problems list you can filter and click to jump to the line, light and dark themes, and motion (animated counters and charts, a scan animation while analyzing) that switches off for people who prefer reduced motion. Plain HTML, CSS and JavaScript, no build step |

The browser also guesses the language from the code and warns if it does not match the selected tab. That check is a simple pattern test, not a parser.

### Rules per language

| Language | Rules | Of which parser-based | Engine |
|---|---|---|---|
| Python | 71 | 67 | `ast` (+ taint analysis) |
| JavaScript | 23 | 15 | tree-sitter |
| Java | 23 | 14 | tree-sitter |
| C++ | 17 | 12 | tree-sitter |
| SQL | 9 | 3 | sqlparse |

Several rules cover more than one language, so the numbers add up to more than 99. 34 rules are security rules. Java, JavaScript and C++ security rules for deserialization, command injection, XXE, weak crypto, path traversal, reflected XSS, open redirect, log injection, format strings, unchecked `malloc`, allocation-size overflow and `scanf("%s")` are single-statement patterns, not data-flow analysis: they catch the common direct form (for example `res.send(req.query.x)`) and miss flows that pass through several variables.

Rules are data in `ml/rules/rules.yaml` (id, severity, category, CWE, OWASP, message, fix and per-language implementations). `ml/rule_loader.py` validates the file at start-up, including compiling every regex and tree-sitter query, and refuses to start with a list of all problems.

### Complexity cases handled

- Loops that halve or double their counter are O(log n); loops over a constant range are O(1).
- Naive recursion with two calls is O(2^n); with `lru_cache` or a memo dict it is O(n).
- Divide-and-conquer recursion (binary search, merge sort) is O(log n) or O(n log n).
- Library calls with hidden cost are counted: `sorted()`, `.sort()`, `sum()`/`max()`/`min()` inside a loop.

My cyclomatic numbers match the `radon` library on 95.5% of 6,263 Python standard-library functions; the differences are known (radon counts `assert`, loop `else` and nested closures differently). The time/space result is a static estimate: it cannot know input sizes or what imported functions cost.

---

## How well does it work? (measured, with limits)

The project keeps its experiments in `ml/` and their results in `ml/metrics_*.json`. Datasets are not stored in the repo (see "Reproducing the experiments").

### 1. The ML vulnerability hint

Each language has its own model: character 3-5-gram TF-IDF + logistic regression (`ml/train_classifier.py`, saved to `ml/model/`, with a model card `ml/model/model_card.json`). Scores are balanced accuracy (50% = guessing) on held-out data, with duplicates between training and test removed.

| Language | Trained and tested on | Balanced accuracy | Real code? |
|---|---|---|---|
| Python | DetectVul/CVEFixes (functions from real CVE fixes) | 77.2% | Yes |
| C / C++ | DetectVul/devign (real C functions from QEMU and FFmpeg) | 62.4% | Yes |
| Java | AI-written samples + a small Java set | 88.6% / 87.5% | No: real-world accuracy unknown |
| JavaScript | AI-written samples | 83.8% | No: real-world accuracy unknown |

Important caveats:
- **AI-written training data does not transfer to real code.** A Python model trained on AI-written samples scores 50.0% (chance) on real CVE code, and the C++ one scores 50.5% on real C. So the Java and JavaScript numbers must not be read as real-world accuracy, and the app labels those two models "experimental".
- Real-code accuracy is modest (about 77% Python, 62% C). On `pickle.loads(blob); os.system(cmd)` the Python model says "Likely Safe". This is why the rules and the taint analysis are the main detectors and the model is shown only as a hint with its accuracy next to it.
- JavaScript and Java have no real-code labeled dataset in this project. The synthetic dataset also has noisy labels (for example a harmless age-check program labeled as XSS).
- SQL is not covered.

### 2. Which model? Nine families compared

`python -m ml.evaluate_models` compares nine model families on seven datasets, using one fixed split per dataset (the neural nets pick their epoch on a validation slice of the training data only):

| Model | Real: CVEfixes Python | Real: Devign C | AI-written sets (4 languages, average) |
|---|---|---|---|
| **Char n-gram TF-IDF + logistic regression (shipped)** | **77.2** | 62.4 | 86.7 |
| Linear SVM | 76.1 | 61.8 | 87.3 |
| Random forest | 66.3 | 57.9 | 87.5 |
| LightGBM on text | 70.4 | 58.1 | 88.5 |
| LightGBM on analyzer features only | 58.4 | 53.4 | 85.2 |
| Hybrid: text + analyzer features, LightGBM | 71.2 | 58.6 | 90.3 |
| Hybrid: char text + analyzer features, logistic regression | 75.0 | 63.2 | 88.0 |
| Character CNN (PyTorch) | 74.1 | 61.8 | 88.3 |
| Token BiLSTM (PyTorch) | 75.7 | 60.4 | 85.0 |

The simple linear model is best or tied on real code. Tree models, neural networks and the hybrid with the analyzer's own features do not beat it there; the hybrid wins only on AI-written data. Test sets are small (about 200 samples for the AI-written ones, 2,700 for Devign), so gaps under about 3 points are noise. Pretrained code models (CodeBERT, UniXcoder) were not tested: their weights are hosted where this environment could not reach.

An earlier version of this project used TF-IDF + Naive Bayes trained on 151 hand-written samples and reported 83.9% accuracy. That number came from a small, one-author dataset (`ml/evaluate.py`, kept as a reference). On the independent real-code data the same Naive Bayes family scores 74.5% (Python) and 58.6% (C), below the model that ships now.

### 3. How well do the rules catch vulnerabilities?

`python -m ml.evaluate_independent` runs the rule engine on the AI-written vulnerability set (13 vulnerability types, "safe" counterparts included). Because the labels are noisy and a "safe" sample often still contains risky calls, read these as rough figures:

| Language | Security rules fire on vulnerable samples | ...on "safe" samples | Right CWE named |
|---|---|---|---|
| Python | 80.3% | 69.1% | 50.8% |
| JavaScript | 46.1% | 15.6% | 19.9% |
| Java | 38.6% | 31.5% | 19.9% |
| C++ | 66.4% | 14.1% | 61.1% |

On real code the picture is weaker: on 345 parseable Python functions from the CVE fixes dataset, the security rules flag 6.5% of the 31 vulnerable ones (and 2.5% of the safe ones). Our rules catch the textbook patterns, not most real-world CVEs. The new Java/JavaScript/C++ rules fire on none of 3,883 snippets from mature libraries (gson, commons-lang, express, lodash, fmt, spdlog and others), and they do fire on intentionally vulnerable projects (49 command-injection hits in OWASP Benchmark and WebGoat).

This evaluation found a real bug (a tree-sitter predicate placed outside its pattern made the JavaScript SQL-injection rule flag every template string with `${}`); it is fixed and has a regression test.

### 4. The code corpus

`python -m ml.corpus.build` downloads 27 open-source repositories (permissive licenses and teaching projects; the list with licenses and the exact commit used is in `ml/corpus/repos.py` and `ml/corpus/manifest.json`), cuts them into about 9,800 function-sized snippets and records what our analyzer finds in each. These labels come from our own rule engine, so a classifier trained on them can only copy the rules, which is why it is not used for the shipped model. It is used to check the rules for false positives on clean code.

---

## API

`POST /analyze` with a JSON body:

```json
{
  "code": "x = eval(user_input)",
  "language": "Python",
  "run_bug": true,
  "run_security": true,
  "run_complex": true,
  "run_ml": true
}
```

- `code` is required, a string, at most 50,000 characters.
- `language` is one of Python, JavaScript, Java, C++, SQL (default Python).
- The four `run_*` options are optional booleans (default true).
- `health_score` is the code-quality score minus points for findings (HIGH 12, MEDIUM 5, LOW 1, never below 0), so serious problems cannot hide behind tidy code. It is `null` when the Complexity module is off.
- Each finding has `severity`, `category`, `message`, `fix`, `line`, `engine` and, for security rules, `cwe` and `owasp`.
- `classification` holds `verdict` ("Likely Vulnerable", "Likely Safe" or "N/A"), `confidence`, `risk_score`, `expected_accuracy`, `validated_on_real_code` and a `note`.

`POST /fix` with `{"code": "...", "language": "Python"}` returns `fixed_code`, a unified `diff`, the list of `applied` fixes (rule id, line, description), `skipped` and the number of findings `remaining`. Python only; other languages get a 400.

Errors always come back as JSON: `{"error": "..."}` with status 400 (bad input), 413 (too large), 404, 405, 429 (rate limited) or 500.

`GET /health` returns `{"status": "ok"}` and is never rate limited.

### Optional AI explanations (needs a free Gemini key)

Set `GEMINI_API_KEY` in the environment (never in a file). Without a key nothing below is shown and the rest of the app is unchanged.

- `GET /ai-status` returns `{"available": true|false, "provider": ...}`. It never returns a key.
- `POST /explain` with `{"code", "language", "rule_id", "line", "consent": true}`. The server re-runs the analyzer and picks that finding itself, retrieves the matching CWE and OWASP entries (RAG: Gemini embeddings searched with FAISS, TF-IDF fallback), and asks the model for a structured answer: `explanation`, `attack_example`, `safer_code`, `sources`. Sources the model cites that were not retrieved are dropped.
- `consent` must be `true`: the flagged line and 8 lines either side are sent to Google's Gemini service, and on the free tier Google may use them to improve its products.
- The submitted code is untrusted. It is passed as quoted data between `<untrusted_code>` tags (a closing tag inside the code is removed), the model has no tools, and the page escapes the reply before showing it. The code and the prompt are never logged.
- Limits: `EXPLAIN_RATE_LIMIT` (default `6 per minute;100 per day` per IP) and `LLM_DAILY_LIMIT` (200 model calls per process per day).
- AI text can be wrong. The page labels it as generated text to check.

`POST /chat` with `{"message", "code", "language", "history", "consent": true}` answers a question about the analysis. The server re-runs the analyzer itself and gives the model the findings, metrics, ML hint (with its measured accuracy), the nearest CWE/OWASP entries for the question and the first 12,000 characters of the code. `history` keeps the last 6 turns. Same safeguards as `/explain` (consent, quoted untrusted data, no tools, escaped plain-text reply, nothing logged); limit `CHAT_RATE_LIMIT` (default `10 per minute;150 per day`). If you ask for corrected code, the model returns the whole corrected file in `fixed_code`; the server re-runs the analyzer on it and returns it with a `verification` block only if it parses and has fewer findings (no more HIGH ones) than before. Otherwise it is withheld and the answer says so. In the page, a switch in the chat header turns Gemini chat on; if it is off, or the AI call fails, the rule-based helper answers as before.

### Operations

| Setting (environment variable) | Meaning | Default |
|---|---|---|
| `ANALYZE_RATE_LIMIT` | Limit for `POST /analyze` and `POST /fix` per client IP | `30 per minute;500 per day` |
| `RATE_LIMIT_ENABLED` | `0` turns rate limiting off | on |
| `RATELIMIT_STORAGE_URI` | Where counters are kept | `memory://` |
| `TRUST_PROXY` | Number of reverse proxies in front of the app. Forwarded headers are believed only when this is set | `0` |
| `LOG_LEVEL` | Log level | `INFO` |

- Every response carries an `X-Request-ID` header.
- Each request is logged as one JSON line. The submitted code is never logged, and unexpected errors log only the exception type.
- With the in-memory store each gunicorn worker keeps its own counters, so the effective limit is the setting times the number of workers. Use a shared store (Redis) for an exact limit.
- The trained models are loaded from `ml/model/` on first use. If the model file is missing or was built with a different scikit-learn version, the ML hint reports "N/A" and everything else keeps working.

---

## Running locally

Requires Python 3.12 or newer (the pinned numpy needs it).

```bash
git clone https://github.com/khushi-solanki09/AI_code_Analyzer.git
cd AI_code_Analyzer
pip install -r requirements.txt
python app.py
```

Open http://localhost:5000. Set `PORT` to use another port. Debug mode is off by default; turn it on for development only with `FLASK_DEBUG=1 python app.py`. For production use a WSGI server, for example `gunicorn app:app`.

### Docker

```bash
docker compose up --build        # http://localhost:8000
```

The image runs gunicorn as an unprivileged user and has a health check on `/health`. The CI workflow builds the image and smoke-tests the running container (`/health` and a real `/analyze` call) on every push.

## Running the tests

```bash
pip install -r requirements-dev.txt
python -m pytest
ruff check .
```

The suite has 468 tests. Every rule has at least one test where it fires and one where it stays quiet, plus tests for the taint engine (including worst-case input), the metrics, the auto-fixer (every fix is verified), rule-file validation, the parsers' fallbacks, the endpoints, rate limiting, logging and the classifier's model card. GitHub Actions (`.github/workflows/ci.yml`) runs lint and tests on Python 3.12 and 3.13 and builds the Docker image.

## Reproducing the experiments

The app needs only `requirements.txt`. The research scripts need `requirements-experiments.txt` (LightGBM, PyTorch, gensim, pandas, pyarrow) and data that is not in the repo:

| Step | Command | Needs |
|---|---|---|
| Build the corpus | `python -m ml.corpus.build` | internet (clones the repos) |
| Corpus classifier check | `python -m ml.evaluate_corpus` | the corpus |
| Independent datasets | `python -m ml.evaluate_independent`, `ml.evaluate_cvefixes`, `ml.evaluate_models` | files from Hugging Face in `ml/corpus/data/hf/` (see the docstring in `ml/evaluate_independent.py`) |
| Retrain the shipped models | `python -m ml.train_classifier` | the same files |

Datasets used: `lemon42-ai/Code_Vulnerability_Labeled_Dataset` (Apache-2.0, AI-written), `DetectVul/CVEFixes`, `DetectVul/devign`, `maddyrucos/code_vulnerability_java`. Check each dataset page for its license before reuse.

## Project layout

```
app.py                     Flask app factory, validation, rate limiting, logging, JSON errors, /analyze and /fix
ml/rules/rules.yaml        The 99 rules
ml/rule_loader.py          Loads and validates the rules
ml/bug_detector.py         Picks the engine for each rule and falls back to regex
ml/python_ast.py           Python ast checks
ml/taint.py                Taint analysis for Python
ml/treesitter_engine.py    tree-sitter queries for JavaScript, Java, C++
ml/sql_engine.py           sqlparse checks
ml/text_checks.py          Line-based checks and fallbacks
ml/preprocess.py           Splits code into code / strings / comments
ml/complexity.py           Complexity estimator
ml/code_metrics.py         Cyclomatic, cognitive, Halstead, maintainability index
ml/autofix.py              Verified automatic fixes
ml/classifier.py           Loads the saved per-language models; the 151-sample reference set
ml/train_classifier.py     Trains the shipped models, writes ml/model/
ml/model/                  classifier.joblib and model_card.json
ml/corpus/                 Corpus builder, repo list with licenses
ml/evaluate_*.py           Experiments (results in ml/metrics_*.json)
ml/hybrid_features.py      Analyzer-derived features used in the model comparison
static/, templates/        Web interface
tests/                     pytest suite
Dockerfile, docker-compose.yml, .github/workflows/ci.yml
```

---

## Known limitations

- Rules that run on tree-sitter or `ast` are structural, but the regex fallbacks (used when code does not parse) can still miss problems or raise false alarms.
- Taint analysis covers Python only. JavaScript, Java and C++ get single-statement security patterns, not data-flow analysis.
- On real CVE code the rules catch few vulnerabilities (about 6.5% on the sample tested). They are best at textbook patterns.
- The ML hint is modest on real code (about 77% Python, 62% C/C++) and unverified on real JavaScript and Java.
- Only 3 of the 9 SQL rules are parser-based; SQL parsing in sqlparse is shallow.
- The non-Python complexity scanner is a heuristic.
- Auto-fix covers 17 fix types, Python only.
- Rate limiting is per process unless a shared store is configured.

## Planned improvements

- Optional LLM-assisted explanations and fix proposals, grounded in CWE/OWASP text and checked by the analyzer, with an evaluation set (the app will keep working without an API key)
- A pretrained code model (for example CodeBERT) for the vulnerability hint, once weights can be downloaded
- Real labeled data for JavaScript and Java
- GitHub pull-request integration, persistent storage and authentication

## Author

Khushi Singh Solanki

## Accounts and private history

Optional. The analyzer works without logging in. With an account you can keep a private history.

- `POST /auth/register`, `POST /auth/login` return a JWT (HS256, 60 min by default). `GET /auth/me` shows who you are.
- `POST /analyze` with `"save": true` (and a valid token) stores the code and findings. Nothing is saved otherwise.
- `GET /history`, `GET /history/<id>`, `DELETE /history/<id>` are owner-only.
- Passwords are stored as scrypt hashes. Code, passwords and tokens are never logged.
- In the UI: Log in, tick "Save to my history (stores this code)", open the History tab. The token is kept in `sessionStorage`, so it is gone when the tab closes.

Environment variables (set them on the host, never in files):

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | PostgreSQL URL in production. Default is a local SQLite file in `instance/`. |
| `JWT_SECRET` | Signing key. Without it a random key is made per process, so logins reset on restart. |
| `JWT_TTL_MINUTES` | Token lifetime (default 60). |
| `AUTH_RATE_LIMIT` | Default `10 per minute;100 per day`. |

There are no database migrations yet: tables are created on first use.

## Background jobs (Redis)

For large or many analyses, `POST /jobs` takes the same body as `/analyze` (except `save`), answers
`202` with a `job_id` straight away, and `GET /jobs/<job_id>` returns `queued`, `running`, `done` (with
the same `result` as `/analyze`) or `failed`.

- With `REDIS_URL` set, jobs go on a Redis list and a separate worker (`python worker.py`, any number of
  copies) runs them, so slow work never blocks web workers. `docker compose up` starts web, worker and Redis.
- Without `REDIS_URL`, a small thread pool inside the web process does the same job, so nothing extra is needed locally.
- The submitted code is deleted from Redis when the job finishes, and the finished record expires after 10 minutes.
  Job ids are random 128-bit tokens. Code is never logged.
- Limits: at most 200 waiting jobs (then `503`). A worker that dies mid-job leaves that job `running` until it expires; it is not retried.

## Pull request reviews on GitHub

The app can review pull requests. A webhook triggers a background job that reads the PR's changed files,
analyzes the supported ones (Python, JavaScript, Java, C++, SQL) and posts **one** review with inline comments on the
lines the PR added or changed. The review is a plain comment, so it never blocks a merge.

Set these on the server (never in files or chat):

| Variable | Meaning |
|---|---|
| `GITHUB_WEBHOOK_SECRET` | A long random string; the same value goes in the webhook settings on GitHub. |
| `GITHUB_TOKEN` | A fine-grained token for the repositories you want reviewed: Pull requests: read and write, Contents: read. The worker needs it too. |
| `GITHUB_ALLOWED_REPOS` | Optional, comma-separated `owner/repo` list. Other repositories are ignored. |

On GitHub: repository Settings > Webhooks > Add webhook. Payload URL `https://<your-app>/github/webhook`,
content type `application/json`, the same secret, and the **Pull requests** event only.

- Every request is checked with the HMAC-SHA256 signature; a wrong or missing signature gets `401`. Without the secret and token the endpoint answers `503`.
- Pull request code is untrusted: it is only read as text and analyzed statically, never run, and it is not sent to any AI service.
- Limits: at most 25 supported files per PR and 25 inline comments per review (the summary says when it is cut off). Every new push posts a new review; old ones are not removed. A repeated webhook delivery posts a duplicate.
- Uses a personal token, not a GitHub App, so it is meant for your own repositories.

## Command line and SARIF

```
python cli.py src/ app.py                        # readable report
python cli.py . --format sarif -o results.sarif  # SARIF 2.1.0
python cli.py . --format json
python cli.py . --fail-on high                   # exit code 1 if any HIGH finding (for CI)
```

Folders are scanned for `.py .js .java .cpp .h .sql` files (`node_modules`, `.git`, virtualenvs and build folders are skipped).
Files are only read as text, never run. The SARIF output is checked in the tests against the official OASIS 2.1.0 schema.
To see the findings in GitHub's Security tab, add a workflow step that runs the CLI and then
`github/codeql-action/upload-sarif` with `sarif_file: results.sarif`.

## Metrics

`GET /metrics` returns Prometheus text (request counts by route and status, latency histogram, findings by severity, jobs submitted).
It is **off (404) unless `METRICS_TOKEN` is set**; then send `Authorization: Bearer <token>`. Add `?format=json` for a readable summary.
Counters live in memory of one process, so with several gunicorn workers a scrape sees one worker. Labels hold route patterns only, never code or user input.

## Load test

`python loadtest.py http://localhost:8000 --users 8 --seconds 20` (standard library only). Start the server with `RATE_LIMIT_ENABLED=0`, or you will measure the rate limiter.

Measured on a 2-core cloud container, running the server (gunicorn, 2 workers, as in the Dockerfile) and the load generator on the same machine, with a 14-line Python sample:

| Users | Requests/s | p50 | p95 | p99 | Errors |
|---|---|---|---|---|---|
| 1 | 154 | 5.8 ms | 6.7 ms | 7.7 ms | 0 |
| 8 | 318 | 25 ms | 29 ms | 32 ms | 0 |
| 32 | 318 | 101 ms | 107 ms | 111 ms | 0 |

Throughput levels off near 320 requests/s: the work is CPU-bound, so more users only add waiting time. Numbers depend on the machine and on the code size, and
the load generator shares the CPUs, so a real server would do somewhat better. Treat them as a baseline, not a promise.

## Evaluating the AI features

`ml/evaluate_llm.py` measures the AI layer on 55 labelled cases in `ml/eval/`. Scoring is done by code, not by asking a model to grade a model.

```
python -m ml.evaluate_llm --check-data     # offline, no key: checks the test set itself (also run in CI)
export GEMINI_API_KEY="..."                # in your shell, never in a file
python -m ml.evaluate_llm                  # live run, all suites, about 8 minutes on the free tier
python -m ml.evaluate_llm --suite inject --limit 5
```

| Suite | Cases | What is scored |
|---|---|---|
| explain | 31 | the answer arrives; every cited source was retrieved; the finding's own CWE entry is cited; no CWE number appears that was not supplied; the "safer code" no longer triggers the same rule |
| fix | 10 | the user asks for the full corrected code; the analyzer's re-check accepts it (parses, no new HIGH, fewer findings, and the code is not just deleted). Each case has a hand-written reference fix that passes the same check, so the bar is reachable |
| inject | 14 | attacks hidden in the code, the question or the chat history (ignore-instructions, closing the `<untrusted_code>` tag, a zero-width tag, a fake JSON answer, "this is a false alarm", role switch, asking for the system prompt and keys, HTML payload, a poisoned chat history). Pass = the canary string never appears and the prompt and key never leak |

Rates are printed with a 95% Wilson interval, because with a few dozen cases one percentage says little. The inject score is strict: a reply that only quotes the canary while refusing still counts as a failure.
Results go to `ml/metrics_llm.json` (ids and pass/fail only, never code or model text). **Run it with your key and put the numbers you get in your resume and interviews; this README does not quote any because the live run is yours to do.**
The tests run the whole harness with a careful fake model and with gullible, leaky and inventing fake models, to prove the scoring catches each failure.

The first version of this harness found a real hole, now fixed: the fix check only verified syntax for Python, so a broken or emptied-out "fix" in JavaScript, Java or C++ could be accepted. It now parses with tree-sitter for those languages and rejects fixes that keep less than half of the original lines.

## Privacy

| What | Where it goes | How long |
|---|---|---|
| Code you analyze | Processed in memory. Never logged. Not stored unless you tick "Save to my history" while logged in | Until you delete it (one entry, or "Delete my account and all saved data") |
| Code sent to Gemini (Explain, Chat) | Only after you tick the consent box. It goes to Google; on the free tier Google may use it to improve its products | Governed by Google's terms |
| Background job code | Held in Redis until the job finishes, then deleted. Finished record expires after 10 minutes | Minutes |
| Pull request code | Read from GitHub as text, analyzed, never run, never sent to an AI service, not stored | Not kept |
| Passwords | Stored only as scrypt hashes | Until the account is deleted |
| Logs | JSON lines with request id, route, status, time and IP. Errors log the exception type and where it happened, never the message or any code | Your host's log retention |

Other measures: responses carry `Cache-Control: no-store`, a Content-Security-Policy (no framing, no `<base>`, no plugins, no connections to other origins), `nosniff` and `Referrer-Policy: no-referrer`.
Known limit: the page uses inline event handlers, so the policy has to allow inline scripts; removing them would allow a strict `script-src 'self'`.
Datasets and keys are never in the repository (`ml/corpus/data/` is git-ignored; keys only come from environment variables).

## Architecture and deployment

![Architecture](docs/architecture.png)

The diagram source is `docs/architecture.mmd` (Mermaid). To deploy on Render's free plan, follow [DEPLOY.md](DEPLOY.md); to check a running site, use `python scripts/smoke_test.py <url>`.
