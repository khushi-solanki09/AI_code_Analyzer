"""Retrieval over the security knowledge base (the R in RAG).

Two retrievers behind one interface:

* EmbeddingRetriever: Gemini embeddings searched with a FAISS index. The index is built once
  by `python -m ml.rag.build_index` (needs GEMINI_API_KEY) and committed; at run time only the
  question is embedded.
* TfidfRetriever: word TF-IDF with cosine similarity. Needs no key and no network, so the app
  and the tests work anywhere; it is also the fallback if embeddings fail.

`for_finding()` always puts the entry for the finding's own CWE first (an exact lookup is more
reliable than any similarity search) and fills the rest with the nearest neighbours.
"""

import hashlib
import json
import logging
import os

import numpy as np

from ml import llm

HERE = os.path.dirname(os.path.abspath(__file__))
KB_PATH = os.path.join(HERE, "knowledge_base.json")
INDEX_PATH = os.path.join(HERE, "index.faiss")
META_PATH = os.path.join(HERE, "index_meta.json")
log = logging.getLogger("rag")


def load_kb(path=KB_PATH):
    with open(path, encoding="utf-8") as f:
        return json.load(f)["entries"]


def kb_hash(entries):
    return hashlib.sha256(json.dumps([e["text"] for e in entries], ensure_ascii=False).encode("utf-8")).hexdigest()[:16]


class TfidfRetriever:
    name = "tfidf"

    def __init__(self, entries):
        from sklearn.feature_extraction.text import TfidfVectorizer
        self.entries = entries
        self.vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, stop_words="english")
        self.matrix = self.vec.fit_transform([e["text"] for e in entries])

    def search(self, query, k=3):
        scores = (self.matrix @ self.vec.transform([query]).T).toarray().ravel()
        order = np.argsort(-scores)[:k]
        return [(self.entries[i], float(scores[i])) for i in order if scores[i] > 0]


def _normalized(vectors):
    arr = np.asarray(vectors, dtype="float32")
    norms = np.linalg.norm(arr, axis=1, keepdims=True)
    return arr / np.maximum(norms, 1e-12)


class EmbeddingRetriever:
    name = "embeddings+faiss"

    def __init__(self, entries, index, embed=None):
        self.entries, self.index = entries, index
        self.embed = embed or (lambda texts: llm.embed_texts(texts, task="RETRIEVAL_QUERY"))

    def search(self, query, k=3):
        q = _normalized(self.embed([query]))
        scores, ids = self.index.search(q, min(k, len(self.entries)))
        return [(self.entries[i], float(s)) for s, i in zip(scores[0], ids[0], strict=True) if i >= 0]


def build_index(entries, embed=None):
    """Embed every entry and return a FAISS inner-product index over L2-normalised vectors (= cosine)."""
    import faiss
    embed = embed or (lambda texts: llm.embed_texts(texts, task="RETRIEVAL_DOCUMENT"))
    vectors = _normalized(embed([e["text"] for e in entries]))
    index = faiss.IndexFlatIP(vectors.shape[1])
    index.add(vectors)
    return index


def save_index(index, entries, model):
    import faiss
    faiss.write_index(index, INDEX_PATH)
    with open(META_PATH, "w") as f:
        json.dump({"kb_hash": kb_hash(entries), "embedding_model": model, "entries": len(entries), "dimension": index.d}, f, indent=1)


_cache = {}


def get_retriever():
    """Embedding retriever if a matching index is saved and embeddings are available, else TF-IDF."""
    key = (llm.embeddings_available(), os.path.exists(INDEX_PATH))
    if key in _cache:
        return _cache[key]
    entries = load_kb()
    retriever = None
    if all(key):
        try:
            import faiss
            with open(META_PATH) as f:
                meta = json.load(f)
            if meta["kb_hash"] == kb_hash(entries) and meta["embedding_model"] == llm.embed_model():
                retriever = EmbeddingRetriever(entries, faiss.read_index(INDEX_PATH))
            else:
                log.warning("rag index is out of date: run python -m ml.rag.build_index")
        except Exception as exc:
            log.warning("rag index unusable: %s", exc)
    _cache[key] = retriever or TfidfRetriever(entries)
    return _cache[key]


def for_finding(finding, code_line="", k=3, retriever=None):
    """Context for one finding: its own CWE entry first, then the nearest other entries."""
    retriever = retriever or get_retriever()
    entries = {e["id"]: e for e in retriever.entries}
    picked, seen = [], set()
    own = [finding.get("cwe")] + ([finding["owasp"].split()[0]] if finding.get("owasp") else [])
    for ident in own:
        if ident in entries and ident not in seen:
            picked.append((entries[ident], 1.0))
            seen.add(ident)
    query = " ".join(str(x) for x in (finding.get("message", ""), finding.get("category", ""), finding.get("cwe", ""), code_line) if x)
    try:
        hits = retriever.search(query, k=k + len(picked))
    except llm.LLMError as exc:
        log.warning("embedding search failed, using TF-IDF: %s", exc)
        hits = TfidfRetriever(retriever.entries).search(query, k=k + len(picked))
    for entry, score in hits:
        if entry["id"] not in seen and len(picked) < k + (1 if len(seen) else 0):
            picked.append((entry, score))
            seen.add(entry["id"])
    return [e for e, _ in picked][: k + 1]
