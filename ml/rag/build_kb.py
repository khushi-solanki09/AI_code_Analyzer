"""Build the security knowledge base used for retrieval (RAG).

    python -m ml.rag.build_kb        (needs `pip install cwe2`, see requirements-experiments.txt)

Entries
* one per CWE that our rules use, plus a few common related weaknesses, taken from the
  MITRE CWE catalog (via the `cwe2` package): name, description, typical mitigations
* the ten OWASP Top 10 (2021) categories, summarised in our own words

The result, ml/rag/knowledge_base.json, is committed so the app needs neither cwe2 nor internet.

CWE content (c) The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html).
CWE is a trademark of The MITRE Corporation. OWASP is a trademark of the OWASP Foundation.
"""

import json
import os
import re

from ml.rule_loader import load_rules

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "knowledge_base.json")
EXTRA_CWES = [20, 119, 352, 330, 306, 434, 862, 94]  # common related weaknesses not tied to one rule

OWASP = {
    "A01:2021": ("Broken Access Control", "Users can act outside their intended permissions, for example by changing an id in a URL, "
                 "reading other people's files with ../ paths, or being redirected to attacker-chosen sites. Defend with deny-by-default "
                 "checks on the server for every request, allow-lists for paths and redirect targets, and ownership checks on records."),
    "A02:2021": ("Cryptographic Failures", "Sensitive data is exposed because encryption is missing or weak: old hashes such as MD5 or SHA-1, "
                 "ECB mode, DES, hard-coded keys, or plain-text transport. Use modern algorithms (AES-GCM, SHA-256 or better), "
                 "a password hasher such as bcrypt, scrypt or Argon2, and keep keys out of source code."),
    "A03:2021": ("Injection", "Untrusted data is sent to an interpreter as part of a command or query: SQL, shell commands, eval, templates, "
                 "XPath, LDAP, or HTML (cross-site scripting). Keep data and code apart: parameterized queries, argument lists instead of "
                 "shell strings, context-aware output encoding, and validation with allow-lists."),
    "A04:2021": ("Insecure Design", "The design lacks a security control that no later coding could add, such as missing limits, unchecked "
                 "assumptions, or unsafe defaults. Threat-model features early and write abuse cases next to use cases."),
    "A05:2021": ("Security Misconfiguration", "Defaults, debug modes, verbose errors, open cloud storage or unsafe parser settings "
                 "(for example XML parsers that resolve external entities). Harden configurations and turn dangerous features off explicitly."),
    "A06:2021": ("Vulnerable and Outdated Components", "Libraries and frameworks with known vulnerabilities are still in use. Keep an inventory, "
                 "update regularly and scan dependencies."),
    "A07:2021": ("Identification and Authentication Failures", "Weak passwords are accepted, sessions are not protected, or credentials are guessable "
                 "or hard-coded. Use strong authentication, multi-factor where possible, and protect session identifiers."),
    "A08:2021": ("Software and Data Integrity Failures", "Code or data is trusted without checking its integrity, for example deserializing untrusted "
                 "objects (pickle, Java ObjectInputStream), or unsigned updates. Prefer data-only formats such as JSON and verify signatures."),
    "A09:2021": ("Security Logging and Monitoring Failures", "Attacks go unnoticed because events are not logged, or logs can be forged with "
                 "line breaks in user input. Log security events and encode or strip control characters from untrusted data first."),
    "A10:2021": ("Server-Side Request Forgery (SSRF)", "The server fetches a URL chosen by the user and can be steered to internal services. "
                 "Allow-list hosts, block internal address ranges, and do not return raw responses to the user."),
}


def clean_mitigations(raw, limit=3):
    parts = []
    for chunk in (raw or "").split("::"):
        m = re.search(r"DESCRIPTION:(.*)", chunk, re.S)
        if m:
            text = re.sub(r"\s+", " ", m.group(1)).strip()
            if text and text not in parts:
                parts.append(text[:320])
        if len(parts) == limit:
            break
    return parts


def main():
    from cwe2.database import Database
    db = Database()
    ids = {int(r.cwe.split("-")[1]) for r in load_rules() if r.cwe} | set(EXTRA_CWES)
    entries = []
    for n in sorted(ids):
        try:
            w = db.get(n)
        except Exception:
            print("not in database, skipped: CWE-%d" % n)
            continue
        mitig = clean_mitigations(w.potential_mitigations)
        text = "CWE-%d %s. %s %s" % (n, w.name, re.sub(r"\s+", " ", w.description or "").strip(), " ".join(mitig))
        entries.append({"id": "CWE-%d" % n, "kind": "cwe", "title": w.name, "description": re.sub(r"\s+", " ", w.description or "").strip(),
                        "mitigations": mitig, "text": text})
    for oid, (title, body) in OWASP.items():
        entries.append({"id": oid, "kind": "owasp", "title": title, "description": body, "mitigations": [],
                        "text": "OWASP Top 10 %s %s. %s" % (oid, title, body)})
    with open(OUT, "w") as f:
        json.dump({"attribution": "CWE content (c) The MITRE Corporation, used under the CWE Terms of Use. OWASP summaries are original.",
                   "entries": entries}, f, indent=1, ensure_ascii=False)
    print(len(entries), "entries,", os.path.getsize(OUT) // 1024, "KB")


if __name__ == "__main__":
    main()
