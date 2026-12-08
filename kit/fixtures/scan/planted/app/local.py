"""Small models served locally, and an old one through LiteLLM."""

import litellm
import ollama

LANGUAGE = {
    "type": "object",
    "properties": {"language": {"type": "string", "enum": ["en", "fr", "de"]}},
}


def tag_language(text):
    reply = ollama.chat(
        model="qwen3.5-0.8b",
        messages=[{"role": "user", "content": text}],
        format=LANGUAGE,
    )
    return reply["message"]["content"]


def legacy_label(text):
    resp = litellm.completion(
        model="gpt-4-0613",
        messages=[{"role": "user", "content": text}],
        timeout=30,
    )
    label = resp.choices[0].message.content.split(":")[0]
    return label


def double_check(text):
    first = ollama.generate(model="qwen3.5-4b", prompt="Is this spam? " + text)
    second = ollama.generate(model="qwen3.5-4b", prompt="Is this abuse? " + text)
    return first["response"], second["response"]
