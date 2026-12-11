# Python and the OpenAI SDK

Applies to code that calls the `openai` Python SDK: OpenAI itself, Azure OpenAI and any other
OpenAI-compatible API. It uses the official OpenTelemetry instrumentation, with no code change: a
package, a launcher and environment variables. This is the setup the test app in `capture/app/`
runs, and the collector's output from it is the golden file the kit's reader is checked against.

## Versions this guide relies on

The test app runs exactly these versions (`capture/app/requirements.txt`, locked with hashes).

| Package | Version | Licence | Page checked on 5 Dec 2026 |
| --- | --- | --- | --- |
| `opentelemetry-instrumentation-genai-openai` | 1.3b0 (beta) | Apache-2.0 | https://pypi.org/project/opentelemetry-instrumentation-genai-openai/1.3b0/ |
| `opentelemetry-distro` (gives `opentelemetry-instrument`) | 0.66b1 | Apache-2.0 | https://pypi.org/project/opentelemetry-distro/0.66b1/ |
| `opentelemetry-exporter-otlp-proto-http` | 1.45.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-exporter-otlp-proto-http/1.45.1/ |
| `opentelemetry-sdk` | 1.45.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-sdk/1.45.1/ |
| `opentelemetry-util-genai` (reads the content switch) | 1.3b0 (beta) | Apache-2.0 | https://pypi.org/project/opentelemetry-util-genai/1.3b0/ |
| `openai` | 3.41.0 (the instrumentation takes `>=1.26.0,<4`) | Apache-2.0 | https://pypi.org/project/openai/3.41.0/ |

The test app runs on Python 3.12. The locked set takes only releases older than 29 Oct 2026, the
repository's own `exclude-newer` date, also written at the top of `requirements.txt`.

`opentelemetry-instrumentation-genai-openai` is the same project that was published as
`opentelemetry-instrumentation-openai-v2`, whose last release is 2.4b0 (1 May 2026). Its page
says it "continues the project previously published as `opentelemetry-instrumentation-openai-v2`".
It lives in https://github.com/open-telemetry/opentelemetry-python-genai.

If the company already runs `opentelemetry-instrumentation-openai-v2` 2.4b0, content capture needs
two variables there:

- `OTEL_SEMCONV_STABILITY_OPT_IN=gen_ai_latest_experimental`;
- `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=span_only`.

Without the first, 2.4b0 follows semantic conventions v1.30.0 and writes content as log events,
which the reader does not read. That package was not run here.

## Steps

1. Run the collector (see `capture/README.md`).
2. Install the packages beside the company's app, in its environment:

   ```bash
   pip install opentelemetry-distro==0.66b1 \
     opentelemetry-exporter-otlp-proto-http==1.45.1 \
     opentelemetry-instrumentation-genai-openai==1.3b0 \
     opentelemetry-sdk==1.45.1 \
     opentelemetry-util-genai==1.3b0
   ```

   These are the versions the test app runs. Their own dependencies are locked with hashes in
   `capture/app/requirements.txt`.

   Install no other instrumentation package. `opentelemetry-instrument` loads every one it finds,
   and some record content by default (see the Anthropic guide).
3. Set the environment. Every variable the test app runs with is listed here, defaults included:

   ```bash
   export OTEL_SERVICE_NAME=invoice-reader       # one name per process: the kit groups by it
   export OTEL_TRACES_EXPORTER=otlp
   export OTEL_METRICS_EXPORTER=none
   export OTEL_LOGS_EXPORTER=none
   export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
   export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
   export OTEL_TRACES_SAMPLER=parentbased_always_on
   export OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=span_only
   export OTEL_INSTRUMENTATION_GENAI_EMIT_EVENT=false
   ```

   - **The app's own OTLP settings.** Check its environment first, with `env | grep '^OTEL_'`.
     A signal's own variable, such as `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`,
     `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, wins over the
     lines above and sends the calls, with their prompts and replies, somewhere else: the
     collector then gets none. Unset those for the audit, or ask the company where its traces
     go: the kit may read them there.
   - **Content capture is off by default.** `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT`
     switches it on, and `span_only` puts the prompts and replies on the span:
     `gen_ai.input.messages` and `gen_ai.output.messages` (JSON strings), and
     `gen_ai.tool.definitions`. The other values are `no_content` (the default), `event_only` and
     `span_and_event`. The audit needs `span_only`, because the reader reads content from spans.
     The variable is read by `opentelemetry-util-genai` 1.3b0 (`get_content_capturing_mode`), in
     either case (`span_only` or `SPAN_ONLY`). Some older pages name it
     `OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT`, a name the code does not read.
   - **The process name.** `OTEL_SERVICE_NAME` names the process. The reader takes the service as
     a call's process, unless the span carries `gen_ai.agent.name`, and keys it `name:<that name>`
     when the span has no prompt name. Give every distinct use of the model its own name.
     When the scan finds several processes in one program (a classifier and an extractor, say),
     their calls share the program's one service name, so the map shows them as one process and
     never judges them one by one. To keep them apart, have the app give each task's calls a
     fixed name of their own on the call's span, a prompt name (below) or `gen_ai.agent.name`,
     both read before the service name; or run each task as a process of its own, under its own
     `OTEL_SERVICE_NAME`.
   - **The prompt's name and version.** Nothing this guide sets up writes the prompt's name and
     version: an app that has them sets `gen_ai.prompt.name` and `gen_ai.prompt.version` on the
     call's span itself, for example from a span processor. With a prompt name, the reader keys
     the call's process `prompt:<name>`, so all the prompt's versions are one process, and the
     name is redacted before it is keyed. That name must be a fixed one, never built from request
     text: it becomes the process key, the test set's folder name and its manifest, which leave
     the machine.
4. Start the app through the launcher:

   ```bash
   opentelemetry-instrument python -m your_app        # or: opentelemetry-instrument gunicorn …
   ```

## What the file then holds

There is one span per call, `chat <model>`, kind CLIENT, with these attributes:

- `gen_ai.operation.name` `chat`;
- `gen_ai.provider.name` `openai`;
- the request and response model, `gen_ai.response.id` and the finish reasons;
- `gen_ai.usage.input_tokens` and `gen_ai.usage.output_tokens`;
- `gen_ai.request.temperature` and `gen_ai.request.max_tokens`;
- `server.address` and `server.port`;
- the content attributes above. The system prompt arrives as a `system` message inside
  `gen_ai.input.messages`.

A failed call has status ERROR, `error.type` and no output or token counts. A stream's span ends
when the stream has been read to the end. The kit reads all of these: in the test, 10 calls of 10,
1 of them an error. The reader's own redaction found nothing left to mask after the collector.

## Not covered

- Embeddings and the Responses API are instrumented too. The reader takes model calls only: the
  `chat`, `text_completion` and `generate_content` operations, and the call types litellm's own
  `otel` callback writes (`completion`, `acompletion`, `atext_completion`). The test app makes
  chat completions only.
- The collector's port has no TLS or authentication, and a private network does not encrypt the
  traffic. An app on another machine needs TLS on the receiver or an encrypted tunnel to it, or a
  collector of its own.
