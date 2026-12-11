# litellm

Applies to Python code that calls models through `litellm` (`litellm.completion` and
`litellm.acompletion`), on any of its routes. The Python and Anthropic guides record few of these
calls: litellm reaches most providers over plain HTTP, not through their SDKs, so only its
`openai/` and `azure/` routes pass through the OpenAI SDK that the Python guide instruments. This
guide uses OpenLLMetry's litellm instrumentation instead. It uses the Python guide's launcher,
settings and collector, and needs no code change.

None of this guide is run by the test app in `capture/app/`. It was tested on 9 Dec 2026, on
Python 3.12, against a fake model server on the same machine that answers each provider's API
shape, with the kit reading the collector's file.

## Versions this guide relies on

Versions and licences as `pip show` gave them on the test machine.

| Package | Version | Licence | PyPI page |
| --- | --- | --- | --- |
| `opentelemetry-instrumentation-litellm` (OpenLLMetry, by Traceloop) | 0.63.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-instrumentation-litellm/0.63.1/ |
| `opentelemetry-semantic-conventions-ai` (its dependency) | 0.5.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-semantic-conventions-ai/0.5.1/ |
| `opentelemetry-instrumentation-openai` (OpenLLMetry; only when the app also calls the `openai` SDK directly, see below) | 0.63.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-instrumentation-openai/0.63.1/ |
| `opentelemetry-distro` (gives `opentelemetry-instrument`) | 0.66b1 | Apache-2.0 | https://pypi.org/project/opentelemetry-distro/0.66b1/ |
| `opentelemetry-exporter-otlp-proto-http` | 1.45.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-exporter-otlp-proto-http/1.45.1/ |
| `opentelemetry-sdk` | 1.45.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-sdk/1.45.1/ |
| `litellm` (the app's own) | 1.102.1 | MIT | https://pypi.org/project/litellm/1.102.1/ |

The OpenTelemetry packages are the Python guide's, at the same versions. OpenLLMetry's packages
are Traceloop's, not the OpenTelemetry project's. The Anthropic guide warns against one of them,
`opentelemetry-instrumentation-anthropic`, because it records content by default. The litellm
package does the same, so this guide sets its content switch on purpose (step 3).

## Steps

1. Run the collector (see `capture/README.md`).
2. Install the packages beside the company's app, in its environment:

   ```bash
   pip install opentelemetry-distro==0.66b1 \
     opentelemetry-exporter-otlp-proto-http==1.45.1 \
     opentelemetry-sdk==1.45.1 \
     opentelemetry-instrumentation-litellm==0.63.1
   ```

   - **If the app also calls the `openai` SDK directly**, add OpenLLMetry's
     `opentelemetry-instrumentation-openai==0.63.1`, **instead of** the Python guide's
     `opentelemetry-instrumentation-genai-openai`. Do not install both. With the Python guide's
     package beside this one, each call through litellm's `openai/` and `azure/` routes is
     recorded twice, as two spans: once by litellm's instrumentation and once by the SDK's. With
     OpenLLMetry's
     two packages, the test counted every call once, the direct SDK call included.
   - Install no other instrumentation package. `opentelemetry-instrument` loads every one it
     finds.
3. Set the environment. It is the Python guide's, without its `OTEL_INSTRUMENTATION_GENAI_*`
   variables, which this instrumentation does not read, and with its own content switch:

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

   - **The app's own OTLP settings.** Check its environment first, with `env | grep '^OTEL_'`.
     A signal's own variable, such as `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` or
     `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, wins over the lines above and sends the calls, with
     their prompts and replies, somewhere else: the collector then gets none. Unset those for the
     audit, or ask the company where its traces go: the kit may read them there.
   - **Content capture is on by default.** This is unlike the Python guide, whose
     instrumentation records no prompt or reply until it is switched on. OpenLLMetry ignores
     `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT`. Its switch is
     `TRACELOOP_TRACE_CONTENT`:
     - unset or `true`: the prompts and replies are on the span, as `gen_ai.input.messages` and
       `gen_ai.output.messages`;
     - `false`: no prompt or reply, but the counts and the model are still recorded (tested: 12
       spans, none with content).

     Set it on purpose, either way. The collector masks secrets before it writes, and the kit
     redacts what it reads. With `false`, the kit counts and prices the calls but has no prompts
     or replies to build test sets from.
   - **The process name.** As in the Python guide: `OTEL_SERVICE_NAME` names the process, and the
     kit keys its calls `name:<that name>`. Give every distinct use of the model its own name.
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
4. Start the app through the launcher, in front of the command that starts each process:

   ```bash
   opentelemetry-instrument python app.py      # or: opentelemetry-instrument uvicorn app.main:app
   ```

## What the file then holds

One span per call, `litellm.chat`, with these attributes:

- `gen_ai.operation.name` `chat`;
- `gen_ai.provider.name`: the route's provider, such as `openai`, `azure.ai.openai`,
  `anthropic`, `mistral_ai`, `gcp.gemini`, `aws.bedrock` or `ollama`;
- `gen_ai.request.model` with the route's prefix (`openai/gpt-5.6-luna`), and
  `gen_ai.response.model` as the provider answered (`gpt-5.6-luna`);
- `gen_ai.response.id` and the finish reasons;
- `gen_ai.usage.input_tokens` and `gen_ai.usage.output_tokens`;
- with content on, `gen_ai.input.messages` and `gen_ai.output.messages`. The system prompt
  arrives as a `system` message inside `gen_ai.input.messages`.

A failed call has an `exception` event and no reply or token counts. A stream's span holds the
reply and the counts once the stream has been read.

The routes tested, each called through `litellm.acompletion` unless the line says otherwise. The
kit's `probe`, `read` and `map` counted each call once, with its model, provider, tokens, cost and
content:

| Route | Recorded |
| --- | --- |
| `openai/`: async, sync (`litellm.completion`) and streamed | yes |
| `azure/` | yes |
| `anthropic/`: async and streamed | yes |
| `mistral/` | yes |
| `gemini/` | yes |
| `bedrock/converse/` and `bedrock/invoke/` | yes |
| `ollama/` | yes; the kit has no price for a local model, as its price table intends |
| the `openai` SDK called directly, beside litellm, with OpenLLMetry's openai package | yes, once |

## litellm's own `otel` callback

Some apps already switch on litellm's own `otel` callback, with a line of code
(`litellm.callbacks = ["otel"]`) and its own variables (`OTEL_EXPORTER=otlp_http`,
`OTEL_ENDPOINT=http://127.0.0.1:4318/v1/traces`). The kit reads its spans too: one
`litellm_request` span a call, whose `gen_ai.operation.name` is litellm's call type
(`acompletion` for an async call; `completion` or `chat` for a sync one, by litellm's version),
with the models, the provider in
`gen_ai.system`, the tokens, and the content, which it also records by default. Its child
`raw_gen_ai_request` span is not a call, and the kit does not count it. It writes a prompt
cache's counts only inside `metadata.usage_object`, a text the kit does not read: tokens read
from or written to a cache are priced at the input rate. This guide's package writes the tokens
read from a cache as `gen_ai.usage.cache_read.input_tokens`, which the kit reads.

Use the callback or this guide's package, not both: each writes its own span for the same call,
so each call is recorded twice. This guide's way needs no code change.

Do not use the callback's second version (`LITELLM_OTEL_V2`). It needs `opentelemetry-api` 1.43
or older, so with the 1.45.1 this guide pins it records nothing, and it records no sync
`litellm.completion` call at all. OpenInference's litellm instrumentation records every route,
but its spans name no `gen_ai.operation.name`, so the kit reads none of them.

## Not covered

- **`vertex_ai/` routes were not tested.** litellm needs Google credentials before it sends a
  request, and the test had none. `gemini/`, Google's own API shape, was tested. A call to Vertex
  AI is also recorded by Vertex's own logging (`clouds.md`); give the kit one source per call path,
  or it reads the call twice.
- litellm's other call types (embeddings, images, speech) were not tested. The kit reads model
  calls only.
- The litellm proxy server, run as a process of its own, was not tested. This guide covers the
  litellm library called inside the app's own process.
- The `anthropic` SDK called directly beside litellm was not tested together with this guide.
  litellm's `anthropic/` route does not pass through that SDK, so the Anthropic guide's setup
  should not see litellm's calls.
- The collector's port has no TLS or authentication, and a private network does not encrypt the
  traffic. An app on another machine needs TLS on the receiver or an encrypted tunnel to it, or a
  collector of its own.
