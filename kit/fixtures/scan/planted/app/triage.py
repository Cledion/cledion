"""Routes a ticket to a queue: a label out of three."""

from typing import Literal

from openai import OpenAI
from pydantic import BaseModel

client = OpenAI()


class Route(BaseModel):
    queue: Literal["billing", "technical", "sales"]


def route_ticket(text: str) -> str:
    completion = client.beta.chat.completions.parse(
        model="gpt-5.6-luna",
        messages=[
            {"role": "system", "content": "Route the ticket to one queue."},
            {"role": "user", "content": text},
        ],
        response_format=Route,
        timeout=10,
    )
    route = completion.choices[0].message.parsed
    if route.queue == "billing":
        return "finance"
    return route.queue
