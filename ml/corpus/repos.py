"""Public repositories the training corpus is cut from.

Only permissively licensed projects (MIT, BSD, Apache-2.0). The code itself is
NOT stored in this repository: `python -m ml.corpus.build` downloads it, and
the exact commit used is written to the manifest next to the data.
"""

REPOS = {
    "python": [
        ("TheAlgorithms/Python", "MIT"),
        ("psf/requests", "Apache-2.0"),
        ("pallets/flask", "BSD-3-Clause"),
        ("pallets/click", "BSD-3-Clause"),
        ("encode/httpx", "BSD-3-Clause"),
        ("benoitc/gunicorn", "MIT"),
        ("python-attrs/attrs", "MIT"),
        ("Pylons/pyramid", "BSD-like"),
        ("adeyosemanputra/pygoat", "GPL-3.0, local training only"),
        ("anxolerd/dvpwa", "MIT"),
    ],
    "javascript": [
        ("expressjs/express", "MIT"),
        ("lodash/lodash", "MIT"),
        ("axios/axios", "MIT"),
        ("trekhleb/javascript-algorithms", "MIT"),
        ("OWASP/NodeGoat", "Apache-2.0"),
        ("juice-shop/juice-shop", "MIT"),
        ("moment/moment", "MIT"),
    ],
    "java": [
        ("TheAlgorithms/Java", "MIT"),
        ("google/gson", "Apache-2.0"),
        ("apache/commons-lang", "Apache-2.0"),
        ("square/okhttp", "Apache-2.0"),
        ("OWASP-Benchmark/BenchmarkJava", "GPL-2.0, local training only"),
        ("WebGoat/WebGoat", "GPL-2.0, local training only"),
    ],
    "cpp": [
        ("TheAlgorithms/C-Plus-Plus", "MIT"),
        ("fmtlib/fmt", "MIT"),
        ("gabime/spdlog", "MIT"),
        ("catchorg/Catch2", "BSL-1.0"),
    ],
}

# Intentionally vulnerable teaching projects. They supply the "needs improvement"
# examples that clean library code cannot.
VULNERABLE = {
    "OWASP/NodeGoat", "juice-shop/juice-shop", "OWASP-Benchmark/BenchmarkJava",
    "WebGoat/WebGoat", "adeyosemanputra/pygoat", "anxolerd/dvpwa",
}
