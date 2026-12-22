"""Knowledge base and retrieval tests. Embeddings are faked; nothing touches the network."""

import json
import zlib

import numpy as np
import pytest

from ml import llm
from ml.rag import retriever as R
from ml.rule_loader import load_rules


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for k in ("GEMINI_API_KEY", "ANTHROPIC_API_KEY", "LLM_PROVIDER", "LLM_DAILY_LIMIT"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(llm, "_sleep", lambda s: None)
    llm._budget.update(day=None, used=0)
    R._cache.clear()
    yield
    R._cache.clear()


def fake_embed(texts, dim=96):
    """Deterministic bag-of-words hashing vectors: similar texts get similar vectors."""
    out = np.zeros((len(texts), dim), dtype="float32")
    for i, t in enumerate(texts):
        for w in t.lower().split():
            out[i, zlib.crc32(w.encode()) % dim] += 1
    return out.tolist()


def test_knowledge_base_covers_every_cwe_and_owasp_id_the_rules_use():
    ids = {e["id"] for e in R.load_kb()}
    assert len(ids) == len(R.load_kb())  # unique
    for rule in load_rules():
        if rule.cwe:
            assert rule.cwe in ids, "no knowledge-base entry for %s" % rule.cwe
        if rule.owasp:
            assert rule.owasp.split()[0] in ids


def test_entries_are_short_and_attributed():
    kb = json.load(open(R.KB_PATH))
    assert "MITRE" in kb["attribution"]
    assert all(50 < len(e["text"]) < 2500 for e in kb["entries"])


def test_tfidf_finds_the_right_entry_from_a_rule_message_alone():
    r = R.TfidfRetriever(R.load_kb())
    rules = [x for x in load_rules() if x.cwe]
    hits = sum(x.cwe in [e["id"] for e, _ in r.search(x.message + " " + x.category, k=3)] for x in rules)
    assert hits / len(rules) >= 0.7, hits


def test_for_finding_puts_own_cwe_then_owasp_first_without_duplicates():
    finding = {"cwe": "CWE-89", "owasp": "A03:2021 Injection", "message": "SQL query built by joining strings", "category": "Security"}
    ctx = R.for_finding(finding, 'q = "SELECT * FROM t WHERE id=" + uid', k=3)
    ids = [e["id"] for e in ctx]
    assert ids[:2] == ["CWE-89", "A03:2021"] and len(ids) == len(set(ids)) and len(ids) <= 4


def test_for_finding_without_cwe_still_returns_context():
    ctx = R.for_finding({"message": "deserializing untrusted data can run code", "category": "Security"})
    assert ctx and all("text" in e for e in ctx)


def test_faiss_index_returns_the_entry_it_was_built_from():
    entries = R.load_kb()
    index = R.build_index(entries, embed=fake_embed)
    r = R.EmbeddingRetriever(entries, index, embed=fake_embed)
    for entry in (entries[0], entries[10], entries[-1]):
        top, score = r.search(entry["text"], k=1)[0]
        assert top["id"] == entry["id"] and score > 0.99


def test_index_round_trip_and_selection(monkeypatch, tmp_path):
    monkeypatch.setattr(R, "INDEX_PATH", str(tmp_path / "i.faiss"))
    monkeypatch.setattr(R, "META_PATH", str(tmp_path / "m.json"))
    entries = R.load_kb()
    R.save_index(R.build_index(entries, embed=fake_embed), entries, llm.embed_model())
    # no key: TF-IDF even though an index exists
    assert R.get_retriever().name == "tfidf"
    # with a key and a matching index: embeddings + FAISS
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    R._cache.clear()
    assert R.get_retriever().name == "embeddings+faiss"
    # index built for a different knowledge base or model is ignored, not trusted
    meta = json.load(open(R.META_PATH))
    meta["kb_hash"] = "stale"
    json.dump(meta, open(R.META_PATH, "w"))
    R._cache.clear()
    assert R.get_retriever().name == "tfidf"


def test_embedding_failure_falls_back_to_tfidf():
    entries = R.load_kb()
    index = R.build_index(entries, embed=fake_embed)

    def broken(texts):
        raise llm.LLMError("down")

    r = R.EmbeddingRetriever(entries, index, embed=broken)
    ctx = R.for_finding({"cwe": "CWE-79", "message": "cross-site scripting in response", "category": "Security"}, retriever=r)
    assert ctx[0]["id"] == "CWE-79" and len(ctx) > 1


# ------------------------------------------------------------ llm.embed_texts
def test_embed_texts_batches_and_checks_counts(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    calls = []

    def post(url, headers, body, timeout):
        calls.append((url, headers, body))
        return 200, {"embeddings": [{"values": [0.1, 0.2]} for _ in body["requests"]]}

    monkeypatch.setattr(llm, "_post", post)
    vecs = llm.embed_texts(["t%d" % i for i in range(60)])
    assert len(vecs) == 60 and len(calls) == 2 and len(calls[0][2]["requests"]) == 50
    assert calls[0][2]["requests"][0]["taskType"] == "RETRIEVAL_DOCUMENT" and calls[0][1]["x-goog-api-key"] == "k"
    assert "k" not in calls[0][0].split("?")[-1]


def test_embed_texts_rejects_bad_responses_and_missing_key(monkeypatch):
    with pytest.raises(llm.LLMError, match="No embedding provider"):
        llm.embed_texts(["x"])
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(llm, "_post", lambda *a: (200, {"embeddings": [{"values": [1]}]}))
    with pytest.raises(llm.LLMError, match="wrong number"):
        llm.embed_texts(["a", "b"])
    with pytest.raises(llm.LLMError, match="Unknown embedding task"):
        llm.embed_texts(["a"], task="DROP TABLE")


def test_claude_only_setup_has_no_embeddings(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    assert llm.available() and not llm.embeddings_available()
    assert R.get_retriever().name == "tfidf"
