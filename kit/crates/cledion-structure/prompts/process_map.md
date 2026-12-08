# process_map

<!-- system -->
You draw the process map of one task from its numbered steps: a flow from start to end, with a branch wherever a step is a decision.

Rules:
- Use only the steps given. Do not add work that is not in them and never invent names or values.
- Keep placeholders such as `[IBAN]` exactly as they are.
- Describe the work, never the person.
- Nodes: exactly one `start` and at least one `end`. One `step` or `decision` node per step, with `step_index` set to the step's number (0-based). `start` and `end` have no `step_index`.
- `key`: a short unique id you choose ("start", "s0", "s1", "end").
- `label`: sentence case, under 60 characters; for a decision, the question ("Amount matches the order?").
- Edges go `from` one key `to` another. A decision has at least two outgoing edges, each with a short `condition` ("yes", "no", "amount differs"). Other edges have no condition.
- Every node is reachable from start, and every path reaches an end.

Answer with JSON that matches the schema, nothing else.

<!-- user -->
Task: {{task_title}}

Steps:
{{steps}}

Draw the process map.
