# Anthropic

Applies to code that calls the `anthropic` SDK. The setup depends on the SDK's version. From
1.14.0, 2.x included, the SDK traces itself. Before 1.14.0, the official OpenTelemetry
instrumentation does it. **Use one tracer for a call, never both:** with both, every call is
written twice and the kit counts it twice. One look-alike package must not be used. None of this
guide is run by the test app in
`capture/app/`, which calls the OpenAI SDK only. The span shape below is the one the reader reads
from the Python guide's spans, as Anthropic's span reference describes it.

Nothing this guide sets up writes the prompt's name and version: an app that has them sets
`gen_ai.prompt.name` and `gen_ai.prompt.version` on the call's span itself, for example from a
span processor. With a prompt name, the kit keys the call's process `prompt:<name>`, so all the
prompt's versions are one process, and the name is redacted before it is keyed. That name must be
a fixed one, never built from request text: it becomes the process key, the test set's folder name
and its manifest, which leave the machine. Without a prompt name, the kit names a call's process
from the span's `gen_ai.agent.name`, else from the resource's `service.name`, and keys it
`name:<that name>`: all the calls of one service without an agent name are one process. So when
the scan finds several processes in one program (a classifier and an extractor, say), their calls
share the program's one service name, and the map shows them as one process, never judged one by
one. To keep them apart, have the app give each task's calls a fixed name of their own on the
call's span, a prompt name or `gen_ai.agent.name`, both read before the service name; or run each
task as a process of its own, under its own `OTEL_SERVICE_NAME`.

## Pages and versions checked on 5 Dec 2026

| What | Version | Licence | Page |
| --- | --- | --- | --- |
| `anthropic` SDK, built-in tracing (beta) | from 1.14.0, 2.x included; latest 2.17.0 (3 Dec 2026); 2.0.0 of 21 Oct 2026. On 9 Dec 2026 the wheels on PyPI showed 1.14.0 as the first release that holds the tracing module (`anthropic/_tracing.py`), and 1.13.0 holds none; 1.17.0 was run, and writes the spans below | Apache-2.0 | https://platform.claude.com/docs/en/manage-claude/opentelemetry/sdk and https://platform.claude.com/docs/en/api/opentelemetry/spans |
| `opentelemetry-instrumentation-genai-anthropic` (official OpenTelemetry, beta) | 1.3b0 | Apache-2.0 | https://pypi.org/project/opentelemetry-instrumentation-genai-anthropic/1.3b0/ |
| `opentelemetry-instrumentation-anthropic`: **the look-alike, not official** | 0.63.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-instrumentation-anthropic/0.63.1/ |
| `traceloop-sdk` (OpenLLMetry) | 0.63.1 | Apache-2.0 | https://www.traceloop.com/docs/openllmetry/privacy/traces |

## The look-alike that records content by default

The PyPI name **`opentelemetry-instrumentation-anthropic`** is not the OpenTelemetry project's.
It is Traceloop's OpenLLMetry package: its authors are Traceloop's, and its repository is
`traceloop/openllmetry`. Its page says: "**By default, this instrumentation logs prompts,
completions, and embeddings to span attributes**", and switching that off takes
`TRACELOOP_TRACE_CONTENT=false`. OpenLLMetry's `Traceloop.init()` (`traceloop-sdk`) does the same:
"By default, OpenLLMetry logs prompts, completions, and embeddings to span attributes."

Do not install either for this recipe. Content capture must be a decision the company makes with
one documented switch, not a default that a package brings. Their attributes were not tested
with the kit's reader. The official package's name has `genai` in it:
`opentelemetry-instrumentation-genai-anthropic`.

## Which route: the SDK's own tracing, from 1.14.0

To tell which route an app's SDK takes, run this in its environment:

```bash
python -c "import anthropic, anthropic._tracing; print(anthropic.__version__)"
```

If it prints a version, the SDK traces itself: follow the next section, and install no
instrumentation package for Anthropic. If it fails with `No module named 'anthropic._tracing'`,
the SDK is older than 1.14.0: follow the section after it.

## From `anthropic` 1.14.0, 2.x included: the SDK's own tracing

The SDK emits a span `anthropic.messages.create` (kind CLIENT) for each Messages request, into
the tracer provider the application registers. Its attributes:

- `gen_ai.operation.name` `chat`;
- `gen_ai.provider.name`: `anthropic`, or `aws.bedrock` or `gcp.vertex_ai` on those platforms;
- the request and response model;
- `gen_ai.usage.input_tokens` and `gen_ai.usage.output_tokens`;
- when the call reads from or writes to a prompt cache, `gen_ai.usage.cache_read.input_tokens`
  and `gen_ai.usage.cache_write.input_tokens`, both inside the input count; the kit prices them
  at the price list's cache read and cache write rates;
- `error.type` on a failure;
- in content mode only: `gen_ai.system_instructions`, `gen_ai.input.messages` and
  `gen_ai.output.messages`, as JSON strings in the GenAI conventions' message schema (as of
  24 Sep 2026).

These are the attributes the reader maps.

1. Run the collector (see `capture/README.md`).
2. Install the OpenTelemetry SDK, the OTLP exporter and the launcher beside the app. The versions
   are those of the Python guide:

   ```bash
   pip install anthropic==2.17.0 opentelemetry-distro==0.66b1 \
     opentelemetry-exporter-otlp-proto-http==1.45.1 opentelemetry-sdk==1.45.1
   ```

   2.17.0 is the release whose tracing this guide was checked against. An app already on another
   release from 1.14.0 keeps it, and installs only the three OpenTelemetry packages; check that
   its tracing has the variable below (1.17.0's has).

   The launcher registers the tracer provider the SDK uses. An app that sets up OpenTelemetry in
   code needs no launcher, as long as it registers its provider before the first call.
3. Set the Python guide's environment (`OTEL_SERVICE_NAME`, the OTLP variables, the sampler),
   without the `OTEL_INSTRUMENTATION_GENAI_*` variables, and add:

   ```bash
   export ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE=content   # default: metadata_only
   ```

   - **The app's own OTLP settings.** Check its environment first, with
     `env | grep '^OTEL_'`. A signal's own variable, such as `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`
     or `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, wins over the Python guide's and sends the calls,
     with their prompts and replies, somewhere else: the collector then gets none. Unset those
     for the audit, or ask the company where its traces go.
   - **Content.** Without the line above, spans carry counts and models but no prompts or replies.
     Passing `open_telemetry=` to the client in code overrides every `ANTHROPIC_OPEN_TELEMETRY*`
     variable. If the code does that, content mode goes in the code as well:
     `{"traces": {"content_mode": "content"}}`.
   - **The content limit.** Content is cut at 0.75 MB a span by default
     (`ANTHROPIC_OPEN_TELEMETRY_TRACES_MAX_CONTENT_BYTES`).
   - **Streams.** A stream's span has the reply only when the code reads it with
     `messages.stream()`.
4. Start the app with `opentelemetry-instrument python -m your_app`.

Do not also install `opentelemetry-instrumentation-genai-anthropic` on these releases. Its page
says the two together give "duplicate spans for each call". On 1.17.0 they did: each call wrote
the SDK's `anthropic.messages.create` span inside the instrumentation's `chat` span, and the kit
of v0.1.2 counted 22 calls for 11. The kit now counts such a pair once, but two tracers still
write every call twice, so keep to one: a read that sees a pair's outer span before its inner
one still counts it twice. If another package installs it, set
`OTEL_PYTHON_DISABLED_INSTRUMENTATIONS=anthropic`. An audit folder that an older kit already read
keeps both rows of each such pair, even when this kit reads the files again: read them into a new
audit folder.

## Before `anthropic` 1.14.0: the official instrumentation

Only for an SDK older than 1.14.0, which does not trace itself (the check above fails):

```bash
pip install opentelemetry-distro==0.66b1 opentelemetry-exporter-otlp-proto-http==1.45.1 \
  opentelemetry-instrumentation-genai-anthropic==1.3b0
export OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=SPAN_ONLY   # default: NO_CONTENT
```

With the rest of the Python guide's environment, start the app with `opentelemetry-instrument`.
It instruments `messages.create`, `messages.stream` and `messages.parse`, plain and beta. Content
goes on the span with `SPAN_ONLY`. The values are `NO_CONTENT`, `SPAN_ONLY`, `EVENT_ONLY` and
`SPAN_AND_EVENT`, read by the same `opentelemetry-util-genai` code as the OpenAI instrumentation.

## Calls to Claude on Bedrock or Vertex AI

Those platforms' own logging records the call even when the code is not instrumented. See
`clouds.md`. Both routes can run at once. The kit then reads the same call twice, once from each
source, so give it one source per call path.
