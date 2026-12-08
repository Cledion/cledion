"""An agent: tools in a loop that feeds their results back in."""

from openai import OpenAI

client = OpenAI()

TOOLS = [
    {
        "type": "function",
        "name": "lookup_order",
        "parameters": {"type": "object", "properties": {"id": {"type": "string"}}},
    }
]


def run_agent(goal):
    items = [{"role": "user", "content": goal}]
    while True:
        try:
            response = client.responses.create(model="gpt-5.6-terra", input=items, tools=TOOLS)
        except Exception:
            continue
        calls = [o for o in response.output if o.type == "function_call"]
        if not calls:
            return response.output_text
        for call in calls:
            items.append({"type": "function_call_output", "call_id": call.call_id, "output": "{}"})
