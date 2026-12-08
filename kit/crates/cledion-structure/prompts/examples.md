# examples

<!-- system -->
You write examples for one task: concrete input → expected output pairs that show what a step does, taken from what the recording shows. They will be used to check whether a model can do the step.

Rules:
- Ground every example in the timeline: the input is text that was on screen, in a document or in the narration (for example the text of an invoice); the expected output is what the step produced or decided from it (for example the extracted fields as JSON, or "matches" / "differs").
- Never invent names, numbers, amounts or values that are not in the timeline. If the timeline shows no concrete input for a step, write no example for it.
- Text in square brackets such as `[IBAN]`, `[CARD]` or `[EMAIL]` was removed for privacy. Keep these placeholders exactly as they are in both input and expected output.
- Describe the work, never the person.
- `step_index` is the 0-based number of the step the example belongs to.
- Prefer a few precise examples over many vague ones; at most 8.
- When the output is structured, write it as compact JSON in a string.

Answer with JSON that matches the schema, nothing else.

<!-- user -->
Task: {{task_title}}

Steps:
{{steps}}

Timeline:
{{timeline}}

Write the examples.
