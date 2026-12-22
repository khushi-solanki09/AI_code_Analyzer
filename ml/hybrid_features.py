"""Numeric features from our own analyzer, to be combined with text features.

For one snippet: how many findings of each severity and category, how often
each rule fired, plus size and complexity metrics. This is what turns the
project from "a text classifier" into "static analysis + machine learning".
"""

import numpy as np

from ml.bug_detector import detect_bugs
from ml.complexity import analyze_complexity

SEVERITIES = ("HIGH", "MEDIUM", "LOW")
CATEGORIES = ("Security", "Bug", "Performance", "Code Quality", "Best Practice")
METRIC_KEYS = ("total_lines", "code_lines", "comment_lines", "loop_count", "condition_count", "max_nesting",
               "cyclomatic", "cognitive", "max_function_cyclomatic", "max_function_cognitive",
               "maintainability_index", "halstead_volume")
MAX_RULE_ID = 100


def feature_names():
    return (["sev_" + s for s in SEVERITIES] + ["cat_" + c for c in CATEGORIES] + ["n_findings", "n_security_cwe"]
            + ["metric_" + k for k in METRIC_KEYS] + ["rule_%d" % i for i in range(1, MAX_RULE_ID + 1)])


def extract(code, language):
    """Feature vector (float32) for one snippet. `language` is the analyzer's display name."""
    vec = {}
    findings = detect_bugs(code, language)
    for s in SEVERITIES:
        vec["sev_" + s] = sum(1 for f in findings if f["severity"] == s)
    for c in CATEGORIES:
        vec["cat_" + c] = sum(1 for f in findings if f["category"] == c)
    vec["n_findings"] = len(findings)
    vec["n_security_cwe"] = len({f.get("cwe") for f in findings if f.get("cwe")})
    for f in findings:
        rid = f.get("rule_id", f.get("id"))
        if isinstance(rid, int) and 1 <= rid <= MAX_RULE_ID:
            vec["rule_%d" % rid] = vec.get("rule_%d" % rid, 0) + 1
    try:
        cx = analyze_complexity(code, language)
    except Exception:
        cx = {}
    for k in METRIC_KEYS:
        v = cx.get(k)
        vec["metric_" + k] = float(v) if isinstance(v, (int, float)) else 0.0
    return np.array([vec.get(n, 0.0) for n in feature_names()], dtype=np.float32)
