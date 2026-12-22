"""Live check of your AI setup (needs a key and internet; the rest of the app never needs either).

    set GEMINI_API_KEY=...        (Windows)   |   export GEMINI_API_KEY=...   (Mac/Linux)
    python -m ml.llm_check

Sends one tiny, harmless request and prints the structured answer.
"""

from ml import llm


def main():
    name = llm.provider()
    if name is None:
        print("No provider configured. Set GEMINI_API_KEY (free key from aistudio.google.com) or ANTHROPIC_API_KEY.")
        return 1
    print("Provider:", name)
    schema = {"type": "object", "required": ["language", "is_compiled"],
              "properties": {"language": {"type": "string", "maxLength": 40}, "is_compiled": {"type": "boolean"}}}
    try:
        answer = llm.generate_json("You answer in the requested JSON structure only.", "Which language is this? print('hi')", schema, max_tokens=100)
    except llm.LLMError as exc:
        print("FAILED:", exc)
        return 1
    print("OK:", answer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
