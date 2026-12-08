"""A class whose client is passed in or made, and a function handed its client."""

import anthropic
from anthropic import Anthropic


class Assistant:
    def __init__(self, client=None):
        self.client = client or Anthropic(timeout=30)

    def tidy(self, text):
        reply = self.client.beta.messages.create(
            model="claude-haiku-5-5",
            max_tokens=300,
            messages=[{"role": "user", "content": text}],
        )
        return reply.content[0].text


def outline(client: anthropic.Anthropic, text):
    reply = client.messages.create(
        model="claude-haiku-5-5",
        max_tokens=300,
        messages=[{"role": "user", "content": text}],
    )
    return reply.content[0].text
