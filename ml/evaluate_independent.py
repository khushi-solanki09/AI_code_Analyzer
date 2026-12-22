"""Evaluate on labelled datasets that did NOT come from our own analyzer.

Files go in ml/corpus/data/hf/ (not committed):
  synthetic_multilang.csv  lemon42-ai/Code_Vulnerability_Labeled_Dataset (Apache-2.0)
                           AI-written code, 11 languages, `safe` or a CWE-style vulnerability name
  devign_train.parquet     DetectVul/devign (real C functions from QEMU and FFmpeg, target 1 = vulnerable)
  devign_test.parquet
  java_small.parquet       maddyrucos/code_vulnerability_java (Java, target 1 = vulnerable)

    python -m ml.evaluate_independent

For every dataset: remove duplicates, keep only test samples unlike anything in
training (cosine < 0.8), and compare our TF-IDF + Naive Bayes, a character
n-gram model and a length-only baseline. For the synthetic set we also measure
how often OUR RULES catch each vulnerability type and name the right CWE.
Results: ml/metrics_independent.json
"""

import json
import os
import re
import warnings

import numpy as np
from sklearn.model_selection import train_test_split

from ml.bug_detector import detect_bugs
from ml.evaluate_corpus import length_baseline, scores, text_model
from ml.evaluate_cvefixes import char_lr, unlike_training

warnings.filterwarnings("ignore")
HERE = os.path.dirname(os.path.abspath(__file__))
DIR = os.path.join(HERE, "corpus", "data", "hf")
OUT = os.path.join(HERE, "metrics_independent.json")
ANALYZER_LANG = {"python": "Python", "javascript": "JavaScript", "java": "Java", "c++": "C++", "c": "C++"}

# vulnerability name in the dataset -> CWE ids our rules may use for it
CWE_FOR = {
    "Out-of-bounds Write": {"CWE-787", "CWE-119", "CWE-120"},
    "Improper Control of Generation of Code": {"CWE-94", "CWE-95"},
    "Improper Input Validation": {"CWE-20"},
    "NULL Pointer Dereference": {"CWE-476"},
    "Deserialization of Untrusted Data": {"CWE-502"},
    "SQL Injection": {"CWE-89"},
    "Cross-site Scripting": {"CWE-79"},
    "Integer Overflow": {"CWE-190"},
    "XML External Entity": {"CWE-611"},
    "Output Neutralization for Logs": {"CWE-117"},
    "OS Command Injection": {"CWE-78"},
    "Open Redirect": {"CWE-601"},
    "Path Traversal": {"CWE-22"},
}


def short_name(label):
    for key in CWE_FOR:
        if key in label:
            return key
    return label


def models():
    return {"tfidf_naive_bayes": text_model, "char_tfidf_logreg": char_lr, "length_only": length_baseline}


def run_split(X, y, name, test_size=0.25, seed=42):
    """Dedupe, split, then score every model on the full test part and on the 'unlike training' part."""
    seen, keep = set(), []
    for i, c in enumerate(X):
        if c not in seen:
            seen.add(c)
            keep.append(i)
    X, y = [X[i] for i in keep], np.array(y)[keep]
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=test_size, random_state=seed, stratify=y)
    return evaluate(Xtr, ytr, Xte, yte, name)


def evaluate(Xtr, ytr, Xte, yte, name):
    strict = unlike_training(Xtr, Xte)
    out = {"train": len(Xtr), "test": len(Xte), "vulnerable_share_test_pct": round(100 * float((yte == 0).mean()), 1),
           "strict_test_size": len(strict), "models": {}}
    for mname, make in models().items():
        m = make()
        m.fit(Xtr, ytr)
        pred = m.predict(Xte)
        out["models"][mname] = {"all_test": scores(yte, pred), "strict": scores(yte[strict], pred[strict]) if strict else None}
    line = "%-22s " % name + " | ".join("%s %.1f/%s" % (k, v["all_test"]["balanced_accuracy"], v["strict"]["balanced_accuracy"] if v["strict"] else "-") for k, v in out["models"].items())
    print(line, "(n train %d, test %d, strict %d)" % (len(Xtr), len(Xte), len(strict)), flush=True)
    return out


def strip_fence(code):
    code = re.sub(r"^```[^\n]*\n", "", code.strip())
    return re.sub(r"\n?```\s*$", "", code)


def synthetic():
    import pandas as pd

    d = pd.read_csv(os.path.join(DIR, "synthetic_multilang.csv"))
    d["lang"] = d.code.str.extract(r"^```\s*([A-Za-z+#]+)")[0].str.lower()
    d["body"] = d.code.map(strip_fence)
    d["y"] = (d.label == "safe").astype(int)  # 1 = Good (safe), 0 = vulnerable
    d["vuln"] = d.label.map(short_name)
    return d.drop_duplicates("body")


def rule_engine(d):
    """Per language: how often our rules flag vulnerable vs safe samples, and per CWE type how often they name it."""
    res = {}
    by_type = {}
    for lang, an in ANALYZER_LANG.items():
        sub = d[d.lang == lang]
        if sub.empty or lang == "c":
            continue
        flagged_sec, correct = [], []
        for body, vuln in zip(sub.body, sub.vuln):
            fs = detect_bugs(body, an)
            sec = [f for f in fs if f["category"] == "Security"]
            flagged_sec.append(bool(sec))
            ok = bool({f.get("cwe") for f in sec} & CWE_FOR.get(vuln, set()))
            correct.append(ok)
            if vuln != "safe":
                t = by_type.setdefault(vuln, {"n": 0, "named_right": 0})
                t["n"] += 1
                t["named_right"] += ok
        flagged_sec = np.array(flagged_sec)
        isvuln = (sub.y == 0).to_numpy()
        res[lang] = {"vulnerable_samples": int(isvuln.sum()), "safe_samples": int((~isvuln).sum()),
                     "security_rule_fires_on_vulnerable_pct": round(100 * float(flagged_sec[isvuln].mean()), 1),
                     "security_rule_fires_on_safe_pct": round(100 * float(flagged_sec[~isvuln].mean()), 1),
                     "right_cwe_named_pct_of_vulnerable": round(100 * float(np.array(correct)[isvuln].mean()), 1)}
        print("rules %-11s fires on vulnerable %.1f%% | on safe %.1f%% | right CWE %.1f%%" % (
            lang, res[lang]["security_rule_fires_on_vulnerable_pct"], res[lang]["security_rule_fires_on_safe_pct"], res[lang]["right_cwe_named_pct_of_vulnerable"]), flush=True)
    return res, {k: {**v, "named_right_pct": round(100 * v["named_right"] / v["n"], 1)} for k, v in sorted(by_type.items(), key=lambda kv: -kv[1]["n"])}


def main():
    import pandas as pd

    result = {"note": "synthetic set = AI-written code; devign = real C; java_small = provenance unknown", "classifier": {}}
    d = synthetic()
    for lang in ("python", "javascript", "java", "c++"):
        sub = d[d.lang == lang]
        result["classifier"]["synthetic_" + lang] = run_split(list(sub.body), sub.y.to_numpy(), "synthetic " + lang)
    result["rule_engine_on_synthetic"], result["rule_engine_by_vulnerability"] = rule_engine(d)

    tr = pd.read_parquet(os.path.join(DIR, "devign_train.parquet"))
    te = pd.read_parquet(os.path.join(DIR, "devign_test.parquet"))
    Xtr, ytr = list(tr.func), 1 - tr.target.to_numpy()
    seen, keep = set(), []
    for i, c in enumerate(Xtr):
        if c not in seen:
            seen.add(c)
            keep.append(i)
    Xtr, ytr = [Xtr[i] for i in keep], ytr[keep]
    mask = [c not in seen for c in te.func]
    Xte, yte = list(te.func[mask]), 1 - te.target.to_numpy()[mask]
    result["classifier"]["devign_c"] = evaluate(Xtr, ytr, Xte, yte, "devign C (real)")

    j = pd.read_parquet(os.path.join(DIR, "java_small.parquet"))
    result["classifier"]["java_small"] = run_split(list(j.func), 1 - j.target.to_numpy(), "java small")
    with open(OUT, "w") as f:
        json.dump(result, f, indent=2, default=float)


if __name__ == "__main__":
    main()
