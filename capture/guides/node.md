# Node.js

Applies to code that calls the `openai` or `@anthropic-ai/sdk` packages on Node.js. Neither is run
by the test app in `capture/app/`, which is Python.

## Pages and versions checked on 5 Dec 2026

| Package | Version | Licence | Page |
| --- | --- | --- | --- |
| `@opentelemetry/instrumentation-openai` | 0.24.1 (3 Dec 2026); instruments `openai` `>=4.19.0 <7` | Apache-2.0 | https://www.npmjs.com/package/@opentelemetry/instrumentation-openai/v/0.24.1 and its source, `packages/instrumentation-openai/src/` in https://github.com/open-telemetry/opentelemetry-js-contrib |
| `@opentelemetry/auto-instrumentations-node` | 0.84.1 (includes `instrumentation-openai` ^0.24.1 and `instrumentation-undici`) | Apache-2.0 | https://www.npmjs.com/package/@opentelemetry/auto-instrumentations-node/v/0.84.1 |
| `@opentelemetry/sdk-node` | 0.302.0 (needs `@opentelemetry/api` `>=1.10.0 <1.11.0`; depends on `@opentelemetry/core` 3.1.2) | Apache-2.0 | https://www.npmjs.com/package/@opentelemetry/sdk-node/v/0.302.0 |
| `@opentelemetry/api` | 1.10.0 (20 Oct 2026, the latest) | Apache-2.0 | https://www.npmjs.com/package/@opentelemetry/api/v/1.10.0 |
| `@opentelemetry/core` | 3.1.2 (2 Dec 2026, the latest) | Apache-2.0 | https://www.npmjs.com/package/@opentelemetry/core/v/3.1.2 |
| `@anthropic-ai/sdk`, built-in tracing (beta) | 1.17.0 (latest on the day) | Apache-2.0 | https://platform.claude.com/docs/en/manage-claude/opentelemetry/sdk |

The latest `openai` on npm is 7.71.0. The OpenTelemetry instrumentation does not cover 7.x, so
an app on `openai` 7 gets no spans from it.

Nothing this guide sets up writes the prompt's name and version: an app that has them sets
`gen_ai.prompt.name` and `gen_ai.prompt.version` on the call's span itself, for example from a
span processor. With a prompt name, the kit keys the call's process `prompt:<name>`, so all the
prompt's versions are one process, and the name is redacted before it is keyed. That name must be
a fixed one, never built from request text: it becomes the process key, the test set's folder name
and its manifest, which leave the machine. Without a prompt name, the kit names a call's process
from the span's `gen_ai.agent.name`, else from the resource's `service.name`, and keys it
`name:<that name>`: all the calls of one service without an agent name are one process.

## OpenAI SDK: calls are counted, content goes to the logs file

The instrumentation follows semantic conventions 1.36.0 for chat completions. That release put
the prompts and replies in **log records** (`gen_ai.user.message`, `gen_ai.choice` and the
others), not on the span. Its source sends them with `this.logger.emit(…)`.

The span carries the call: model, provider, token counts, latency and errors. So the kit's reader
counts every Node call, but the reader reads spans only, and finds no content on
them. The collector still writes the content, redacted, to `logs.jsonl`. Reading it there is a
follow-up for the kit. Until then `logs.jsonl` is a second store of prompts and replies that the
audit does not use: it needs the same access rules and retention as `traces.jsonl`. A company
that would rather keep no content until the kit reads it sets `OTEL_LOGS_EXPORTER=none` and
leaves out the content switch; the calls are still counted.

1. Run the collector (see `capture/README.md`).
2. Install:

   ```bash
   npm install --save-exact @opentelemetry/auto-instrumentations-node@0.84.1 \
     @opentelemetry/sdk-node@0.302.0 @opentelemetry/api@1.10.0 @opentelemetry/core@3.1.2
   ```

3. Set the environment and start the app with the register hook:

   ```bash
   export OTEL_SERVICE_NAME=ticket-router
   export OTEL_TRACES_EXPORTER=otlp
   export OTEL_LOGS_EXPORTER=otlp                 # carries the content records
   export OTEL_METRICS_EXPORTER=none
   export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
   export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
   export OTEL_TRACES_SAMPLER=parentbased_always_on
   export OTEL_NODE_ENABLED_INSTRUMENTATIONS=openai   # only what the audit needs
   export OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true   # default: false
   node --require @opentelemetry/auto-instrumentations-node/register app.js
   ```

   The content switch is `captureMessageContent` in code, or
   `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true`. Its source comment says it is off by
   default "to avoid possible exposure of sensitive data".

## Anthropic SDK: its own tracing

`@anthropic-ai/sdk` traces itself into the tracer provider the app registers. It writes the same
`anthropic.messages.create` spans as the Python SDK, with content on the span in content mode (see
the Anthropic guide). With the register hook above, add:

```bash
export ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE=content   # default: metadata_only
```

Anthropic's page warns about `@opentelemetry/instrumentation-undici`, which the bundle includes:
it adds a second `traceparent` header to each request. `OTEL_NODE_ENABLED_INSTRUMENTATIONS=openai`
leaves it out. If the company switches it on, create the client with
`new Anthropic({ openTelemetry: { propagation: false } })`. Passing `openTelemetry` in code overrides the
`ANTHROPIC_OPEN_TELEMETRY*` variables, so content mode then goes in the code too:
`traces: { contentMode: "content" }`.
