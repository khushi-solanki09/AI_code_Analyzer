"""The analysis pipeline, with no Flask in it, so the web request, background jobs and
the worker process all run exactly the same code."""

from ml.bug_detector import detect_bugs, get_bug_summary, rules_for
from ml.classifier import classify_code
from ml.complexity import NO_STANDARD_METRICS, analyze_complexity
from ml.preprocess import DISPLAY_NAMES


def health_score(quality, summary):
    """Overall health: code quality minus points for findings, so serious problems cannot hide behind
    tidy code. Every HIGH costs 12 points, MEDIUM 5, LOW 1 (never below 0)."""
    return max(0, round(quality - 12 * summary["high"] - 5 * summary["medium"] - summary["low"]))


def run_analysis(code, language, run_bug=True, run_complex=True, run_security=True, run_ml=True):
    """Analyze `code` (language already normalized) with the chosen modules and return the result dict."""
    if run_bug or run_security:
        bugs = detect_bugs(code, language)
        if not run_bug:
            bugs = [b for b in bugs if b["category"] == "Security"]
        bug_summary = get_bug_summary(bugs)
    else:
        bugs = []
        bug_summary = {"total": 0, "high": 0, "medium": 0, "low": 0}

    if run_complex:
        complexity = analyze_complexity(code, language)
    else:
        complexity = {
            "total_lines": 0, "code_lines": 0, "comment_lines": 0,
            "function_count": 0, "class_count": 0, "loop_count": 0,
            "condition_count": 0, "max_nesting": 0, "complexity_score": 0,
            "quality_score": 0, "time_complexity": "N/A",
            "space_complexity": "N/A", "recursive_calls": 0,
            "data_structures_used": 0,
            **NO_STANDARD_METRICS,
        }

    if run_ml:
        classification = classify_code(code, DISPLAY_NAMES[language])
    else:
        classification = {"verdict": "N/A", "confidence": 0, "risk_score": 0, "note": "ML hint was switched off for this request."}

    return {
        "bugs": bugs,
        "bug_summary": bug_summary,
        "complexity": complexity,
        "classification": classification,
        "language": DISPLAY_NAMES[language],
        "health_score": health_score(complexity["quality_score"], bug_summary) if run_complex else None,
        "rules_checked": len(rules_for(language)),
        "modules_run": {"bug": run_bug, "security": run_security, "complexity": run_complex, "ml": run_ml},
    }
