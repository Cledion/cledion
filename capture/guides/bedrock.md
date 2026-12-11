# Bedrock from Python, with the botocore instrumentation

Applies to Python code that calls Amazon Bedrock through `boto3` (`converse`, `invoke_model`). It
is one of two routes for these calls:

- **Bedrock's own model invocation logging**, which `clouds.md` describes: no launcher and no
  package in the app, switched on once for the account and region, and it records every call to
  Bedrock, whatever client makes it.
- **This guide**: the OpenTelemetry project's `opentelemetry-instrumentation-botocore`, under the
  Python guide's launcher, `opentelemetry-instrument`, with no code change. It records the calls of
  the processes started under it, into the collector's files.

Use one of the two for a given call path, not both: the kit would read each call twice.

None of this guide is run by the test app in `capture/app/`. It was tested on 9 Dec 2026, on
Ubuntu 24.04, against a fake Bedrock endpoint on the same machine, with the kit reading the
collector's files: one `converse` call and one `invoke_model` call with an Anthropic body, through
an `eu.` inference profile. The kit counted each call once, with its model
(`eu.anthropic.claude-sonnet-5-5-v1:0`, priced at the model's rate), the provider `aws.bedrock`,
its tokens and its cost.

## Versions this guide relies on

| Package | Version | Licence | PyPI page |
| --- | --- | --- | --- |
| `opentelemetry-instrumentation-botocore` | 0.66b1 | Apache-2.0 | https://pypi.org/project/opentelemetry-instrumentation-botocore/0.66b1/ |
| `opentelemetry-distro` (gives `opentelemetry-instrument`) | 0.66b1 | Apache-2.0 | https://pypi.org/project/opentelemetry-distro/0.66b1/ |
| `opentelemetry-exporter-otlp-proto-http` | 1.45.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-exporter-otlp-proto-http/1.45.1/ |
| `opentelemetry-sdk` | 1.45.1 | Apache-2.0 | https://pypi.org/project/opentelemetry-sdk/1.45.1/ |

The OpenTelemetry packages are the Python guide's, at the same versions.

## Steps

1. Run the collector (see `capture/README.md`).
2. Install the packages beside the company's app, in its environment:

   ```bash
   pip install opentelemetry-distro==0.66b1 \
     opentelemetry-exporter-otlp-proto-http==1.45.1 \
     opentelemetry-sdk==1.45.1 \
     opentelemetry-instrumentation-botocore==0.66b1
   ```

3. Set the environment:

   ```bash
   export OTEL_SERVICE_NAME=invoice-reader       # one name per process: the kit groups by it
   export OTEL_TRACES_EXPORTER=otlp
   export OTEL_LOGS_EXPORTER=otlp                 # carries the content records
   export OTEL_METRICS_EXPORTER=none
   export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
   export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
   export OTEL_TRACES_SAMPLER=parentbased_always_on
   export OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true   # default: false
   ```

   Check the app's own environment first, with `env | grep '^OTEL_'`. A signal's own variable,
   such as `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` or
   `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, wins over the lines above and sends the calls, with their
   prompts and replies, somewhere else: the collector then gets none. Unset those for the audit,
   or ask the company where its traces go.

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

One span per call, with the model, the provider `aws.bedrock` and the token counts. The prompt
and the reply are **not on the span**, even with `OTEL_SEMCONV_STABILITY_OPT_IN` set: they are in
**log records**, each carrying its call's trace and span ids, written only with the content switch
on and the logs exported. The collector writes them, redacted, to `logs.jsonl`, beside
`traces.jsonl`. Give the kit the folder, from the start: its `read` joins each span with its log
records. A call read from `traces.jsonl` alone gets no content later, since a read of the folder
then passes over `traces.jsonl` as unchanged (a new audit folder that names the folder reads it
whole). Never name two sources for the same files, such as the file and its folder: each stores
every call, so every call is counted twice. `probe` reads the folder the same way: it joins the
log records with their spans, so it counts `input` and `output` as present when `logs.jsonl` holds
them. `logs.jsonl` holds prompts and replies as `traces.jsonl` does, so it needs the same access
rules and retention. The collector writes both files readable by every local user (mode 0644,
which it has no setting to change): the owner-only folder the capture README makes is what keeps
them private. A company that would rather keep no content sets `OTEL_LOGS_EXPORTER=none`
and leaves out the content switch; the calls are still counted.

## Not covered

- Streamed calls (`converse_stream`, `invoke_model_with_response_stream`) were not tested.
- Calls through LangChain's Bedrock classes (`langchain-aws`) were not tested with this guide.
  Bedrock's own logging (`clouds.md`) records them.
- The collector's port has no TLS or authentication, and a private network does not encrypt the
  traffic. An app on another machine needs TLS on the receiver or an encrypted tunnel to it, or a
  collector of its own.
