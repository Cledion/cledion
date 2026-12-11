# Ollama and Cohere, with OpenLLMetry

Applies to Python code that calls models through the `ollama` SDK (`ollama.chat`) or the `cohere`
SDK (`cohere.ClientV2().chat`). Neither SDK is recorded by the Python guide's packages. This guide
uses OpenLLMetry's instrumentation of each, under the Python guide's launcher,
`opentelemetry-instrument`, with no code change.

None of this guide is run by the test app in `capture/app/`. It was tested on 9 Dec 2026, on
Ubuntu 24.04, against a fake model server on the same machine, with `ollama` 0.6.5 and `cohere`
7.3.2: each chat call gave one span, with the model, the provider in `gen_ai.system` (`Ollama`,
`Cohere`), the token counts, and the prompt and reply.

The spans name no `gen_ai.operation.name`, only OpenLLMetry's older `llm.request.type`: the kit's
reader takes a `chat` or `completion` request type as a call, so `probe` and `read` count these
calls, with their provider (`ollama`, `cohere`), model, tokens and content. The scan names this
guide for Python's `ollama` and `cohere`; an app that calls Ollama through litellm is recorded by
the litellm guide's `ollama/` route instead.

The kit has no price for a model run on Ollama, as its price table intends, nor for Cohere's
models: it counts these calls with no cost.

## Versions this guide relies on

| Package | Version | Licence | PyPI page |
| --- | --- | --- | --- |
| `opentelemetry-instrumentation-ollama` (OpenLLMetry, by Traceloop) | 0.63.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-instrumentation-ollama/0.63.1/ |
| `opentelemetry-instrumentation-cohere` (OpenLLMetry, by Traceloop) | 0.63.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-instrumentation-cohere/0.63.1/ |
| `opentelemetry-distro` (gives `opentelemetry-instrument`) | 0.66b1 | Apache-2.0 | https://pypi.org/project/opentelemetry-distro/0.66b1/ |
| `opentelemetry-exporter-otlp-proto-http` | 1.45.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-exporter-otlp-proto-http/1.45.1/ |
| `opentelemetry-sdk` | 1.45.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-sdk/1.45.1/ |

The OpenTelemetry packages are the Python guide's, at the same versions.

## Steps

1. Run the collector (see `capture/README.md`).
2. Install the packages beside the company's app, in its environment, with the instrumentation of
   each SDK the app uses:

   ```bash
   pip install opentelemetry-distro==0.66b1 \
     opentelemetry-exporter-otlp-proto-http==1.45.1 \
     opentelemetry-sdk==1.45.1 \
     opentelemetry-instrumentation-ollama==0.63.1 \
     opentelemetry-instrumentation-cohere==0.63.1
   ```

3. Set the environment:

   ```bash
   export OTEL_SERVICE_NAME=invoice-reader       # one name per process: the kit groups by it
   export OTEL_TRACES_EXPORTER=otlp
   export OTEL_METRICS_EXPORTER=none
   export OTEL_LOGS_EXPORTER=none
   export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
   export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
   export OTEL_TRACES_SAMPLER=parentbased_always_on
   export TRACELOOP_TRACE_CONTENT=true            # default: true; false keeps counts and models only
   ```

   Check the app's own environment first, with `env | grep '^OTEL_'`. A signal's own variable,
   such as `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, wins over
   the lines above and sends the calls, with their prompts and replies, somewhere else: the
   collector then gets none. Unset those for the audit, or ask the company where its traces go.

   **Content capture is on by default**, as in the litellm guide: OpenLLMetry's switch is
   `TRACELOOP_TRACE_CONTENT`, and it ignores `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT`.
   Set it on purpose, either way.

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

One span per call, `ollama.chat` or `cohere.chat`, with `llm.request.type` `chat`, the model,
`gen_ai.system`, the token counts, and with content on the prompt and the reply as
`gen_ai.prompt.<n>.*` and `gen_ai.completion.<n>.*` attributes.

## Not covered

- Mistral's SDK (`mistralai`): OpenLLMetry's `opentelemetry-instrumentation-mistralai` 0.63.1
  records no call of `mistralai` 3, whose client moved to another module. No guide covers it yet.
- Streamed calls, Cohere's other APIs (embed, rerank) and Ollama's `generate` were not tested.
- The collector's port has no TLS or authentication, and a private network does not encrypt the
  traffic. An app on another machine needs TLS on the receiver or an encrypted tunnel to it, or a
  collector of its own.
