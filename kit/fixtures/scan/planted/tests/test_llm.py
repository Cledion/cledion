"""A test the scan leaves out unless --include-tests."""

from openai import OpenAI


def test_ask():
    client = OpenAI()
    client.chat.completions.create(model="gpt-5.6-luna", messages=[])
