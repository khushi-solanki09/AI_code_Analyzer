"""Embed the knowledge base with Gemini and save a FAISS index.

    set GEMINI_API_KEY=...         (free key from aistudio.google.com)
    python -m ml.rag.build_index   then commit ml/rag/index.faiss and ml/rag/index_meta.json

Re-run it whenever knowledge_base.json changes. Without the index the app uses TF-IDF retrieval.
"""

from ml import llm
from ml.rag import retriever


def main():
    if not llm.embeddings_available():
        print("Set GEMINI_API_KEY first (free key from aistudio.google.com).")
        return 1
    entries = retriever.load_kb()
    index = retriever.build_index(entries)
    retriever.save_index(index, entries, llm.embed_model())
    print("saved index: %d entries, %d dimensions, model %s" % (len(entries), index.d, llm.embed_model()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
