"""The one place the app asks a model a free question."""

from openai import OpenAI as Client

MODEL = "gpt-5.6-luna"
SYSTEM = "You answer questions about orders. Keep it under 3 sentences."

client = Client(timeout=20, max_retries=2)


def ask(question):
    response = client.chat.completions.create(
        model=MODEL,
        messages=[
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": question},
        ],
        temperature=0.2,
        max_tokens=300,
    )
    return response.choices[0].message.content
