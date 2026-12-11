# Google Gen AI SDK

Applies to Python code that calls Gemini, or Vertex AI, through Google's `google-genai` SDK
(`from google import genai`). Which instrumentation records it depends on the SDK's major version:

- **`google-genai` below 3**: the OpenTelemetry project's
  `opentelemetry-instrumentation-google-genai` 1.3b0, which declares `google-genai>=1.32.0,<3`.
- **`google-genai` 3 and later**: OpenLLMetry's `opentelemetry-instrumentation-google-generativeai`
  0.63.1. The OpenTelemetry project's package does not instrument these versions: it logs that
  nothing can be instrumented, and records no call.

Both use the Python guide's launcher, `opentelemetry-instrument`, and need no code change. Check
the app's version with `pip show google-genai` before choosing.

Neither is run by the test app in `capture/app/`. Both were tested on 9 Dec 2026, on Ubuntu 24.04,
against a fake model server on the same machine, with the kit reading the collector's file:
`google-genai` 2.34.0 with the first, 3.8.0 with the second, each making a Gemini call, a streamed
Gemini call and a Vertex AI call in express mode (an API key, no Google credentials). The kit
counted each call once, with its model, provider, tokens, cost, prompt and reply.

## Versions this guide relies on

| Package | Version | Licence | PyPI page |
| --- | --- | --- | --- |
| `opentelemetry-instrumentation-google-genai` (below 3) | 1.3b0 | Apache-2.0 | https://pypi.org/project/opentelemetry-instrumentation-google-genai/1.3b0/ |
| `opentelemetry-util-genai` (its dependency) | 1.3b0 | Apache-2.0 | https://pypi.org/project/opentelemetry-util-genai/1.3b0/ |
| `opentelemetry-instrumentation-google-generativeai` (OpenLLMetry, by Traceloop; 3 and later) | 0.63.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-instrumentation-google-generativeai/0.63.1/ |
| `opentelemetry-distro` (gives `opentelemetry-instrument`) | 0.66b1 | Apache-2.0 | https://pypi.org/project/opentelemetry-distro/0.66b1/ |
| `opentelemetry-exporter-otlp-proto-http` | 1.45.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-exporter-otlp-proto-http/1.45.1/ |
| `opentelemetry-sdk` | 1.45.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-sdk/1.45.1/ |

The OpenTelemetry packages are the Python guide's, at the same versions.

## Steps

1. Run the collector (see `capture/README.md`).
2. Install the packages beside the company's app, in its environment. For `google-genai` below 3:

   ```bash
   pip install opentelemetry-distro==0.66b1 \
     opentelemetry-exporter-otlp-proto-http==1.45.1 \
     opentelemetry-sdk==1.45.1 \
     opentelemetry-instrumentation-google-genai==1.3b0 \
     opentelemetry-util-genai==1.3b0
   ```

   For `google-genai` 3 and later:

   ```bash
   pip install opentelemetry-distro==0.66b1 \
     opentelemetry-exporter-otlp-proto-http==1.45.1 \
     opentelemetry-sdk==1.45.1 \
     opentelemetry-instrumentation-google-generativeai==0.63.1
   ```

   Install one of the two, never both, and no other instrumentation of the same calls:
   `opentelemetry-instrument` loads every one it finds.
3. Set the environment:

   ```bash
   export OTEL_SERVICE_NAME=invoice-reader       # one name per process: the kit groups by it
   export OTEL_TRACES_EXPORTER=otlp
   export OTEL_METRICS_EXPORTER=none
   export OTEL_LOGS_EXPORTER=none
   export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
   export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
   export OTEL_TRACES_SAMPLER=parentbased_always_on
   ```

   Check the app's own environment first, with `env | grep '^OTEL_'`. A signal's own variable,
   such as `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, wins over
   the lines above and sends the calls, with their prompts and replies, somewhere else: the
   collector then gets none. Unset those for the audit, or ask the company where its traces go.

   Then the content switch of the package installed:

   - below 3, the Python guide's: `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=span_only`
     and `OTEL_INSTRUMENTATION_GENAI_EMIT_EVENT=false`. Without them, no prompt or reply is
     recorded;
   - 3 and later, OpenLLMetry's: `TRACELOOP_TRACE_CONTENT`. **Content is on by default**, as in
     the litellm guide: unset or `true` records prompts and replies, `false` keeps the counts and
     the model only. Set it on purpose, either way.

   Nothing this guide sets up writes the prompt's name and version: an app that has them sets
   `gen_ai.prompt.name` and `gen_ai.prompt.version` on the call's span itself, for example from a
   span processor. With a prompt name, the kit keys the call's process `prompt:<name>`, so all the
   prompt's versions are one process, and the name is redacted before it is keyed. That name must
   be a fixed one, never built from request text: it becomes the process key, the test set's
   folder name and its manifest, which leave the machine.

   Without a prompt name, the kit names a call's process from the span's `gen_ai.agent.name`,
   else from the service name. So when the scan finds several processes in one program (a
   classifier and an extractor, say), their calls share the program's one service name, and the
   map shows them as one process, never judged one by one. To keep them apart, have the app give
   each task's calls a fixed name of their own on the call's span, a prompt name or
   `gen_ai.agent.name`; or run each task as a process of its own, under its own
   `OTEL_SERVICE_NAME`.
4. Start the app through the launcher, in front of the command that starts each process:

   ```bash
   opentelemetry-instrument python app.py      # or: opentelemetry-instrument uvicorn app.main:app
   ```

## What the file then holds

One span per call, with the model, the token counts and, with content on, the prompt and the reply
on the span. The provider is `gcp.gen_ai` for both Gemini and Vertex AI under OpenLLMetry's
package, and `vertex_ai` for a Vertex AI call under the OpenTelemetry project's. The kit prices
both.

## Not covered

- The older `google-generativeai` SDK (`import google.generativeai`) and the `vertexai` SDK were not
  tested with this guide. A call to Vertex AI is also recorded by Vertex's own logging
  (`clouds.md`); give the kit one source per call path, or it reads the call twice.
- Calls through LangChain's Google classes (`langchain-google-genai`, `langchain-google-vertexai`)
  were not tested.
- The collector's port has no TLS or authentication, and a private network does not encrypt the
  traffic. An app on another machine needs TLS on the receiver or an encrypted tunnel to it, or a
  collector of its own.
