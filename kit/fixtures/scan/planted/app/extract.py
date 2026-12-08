"""Pulls an invoice's fields through a forced tool: JSON with four fields."""

import json
import os

import anthropic as ant

client = ant.Anthropic()

RECORD_TOOL = {
    "name": "record_invoice",
    "description": "Record the invoice fields.",
    "input_schema": {
        "type": "object",
        "properties": {
            "supplier": {"type": "string"},
            "total": {"type": "number"},
            "currency": {"type": "string"},
            "due": {"type": "string"},
        },
        "required": ["supplier", "total", "currency", "due"],
    },
}


def extract_invoice(text, customer_name):
    message = client.messages.create(
        model=os.environ["EXTRACT_MODEL"],
        max_tokens=500,
        system=f"Extract the invoice fields for {customer_name}.",
        tools=[RECORD_TOOL],
        tool_choice={"type": "tool", "name": "record_invoice"},
        messages=[{"role": "user", "content": text}],
    )
    data = json.loads(json.dumps(message.content[0].input))
    return data
