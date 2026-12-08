# The capture recipe

For a company that keeps no traces of its AI calls yet. It records them with standard
OpenTelemetry and the providers' own logging, into files on the company's own storage that the
audit kit's OpenTelemetry reader reads (`crates/cledion-traces/src/otel.rs`, copied unchanged into
`kit/crates/cledion-traces/`). Nothing is sent to us or to anyone else. The files stay where the
company puts them, and the kit reads them on the company's machine.

```text
the company's app ──OTLP──▶ collector (on the company's machine) ──▶ traces.jsonl ──▶ kit reader
   instrumented               drops credential headers,                 OTLP JSON lines
   by the guides               masks secrets
```

Recording starts on the day the company switches it on. Calls made before that day are not
captured.

| Guide | For |
| --- | --- |
| [Python and OpenAI](guides/python-openai.md) | the `openai` Python SDK, also against Azure OpenAI and other OpenAI-compatible APIs. Tested end to end here. |
| [Anthropic](guides/anthropic.md) | the `anthropic` SDK. It names the look-alike package that records content by default. |
| [Node](guides/node.md) | the `openai` and `@anthropic-ai/sdk` packages on Node.js |
| [Cloud providers' logging](guides/clouds.md) | Bedrock invocation logging, Vertex AI request-response logging, Azure API Management LLM logs (no kit reader yet) |

## The collector

`collector/config.yaml` runs the official OpenTelemetry Collector distribution that holds the
file exporter and the redaction processor:
`otel/opentelemetry-collector-contrib:0.166.0`, pinned by its image index digest
`sha256:3e18fe04181de50bdd72e23ad4a4d6214b54351e63d496f1c58127cc4541ad7f` (released
24 Nov 2026). It does three things:

1. **Receives OTLP** over HTTP on port 4318 and over gRPC on port 4317. Neither port has TLS or
   authentication. Publish them on loopback, as below. A private network the apps share does not
   encrypt this traffic: apps on other machines need TLS on the receiver (its `tls:` settings) or
   an encrypted tunnel, or a collector of their own. Loopback does not tell the company's app
   from any other program on the machine: whatever reaches the ports is written, under the
   service name it gives itself, and the kit reads that name as the process. On a machine others
   use, limit who can run programs there, or who can reach the ports.
2. **Redacts before writing.**
   - It deletes the attributes that carry credentials: `authorization`, `proxy-authorization`,
     `x-api-key`, `api-key`, `cookie`, `set-cookie`, `x-goog-api-key`,
     `ocp-apim-subscription-key` and `x-amz-security-token`, bare or as `http.request.header.*`
     and `http.response.header.*`, on resources, instrumentation scopes, spans, span events and
     log records.
   - It clears each span's status message, where the instrumentation writes the error text. The
     kit reads only the status code.
   - It masks the whole value of a field named as a credential, whatever its type, in attributes
     and at every level of a log body: a name ending in `password`, `passwd`, `passphrase` or
     `pwd` becomes `[PASSWORD]`; in `api_key`, `application_key`, `client_secret`, `secret_key`
     or `private_key` (with `_`, `-` or nothing between the words) `[API_KEY]`; in
     `access_token`, `refresh_token`, `auth_token`, `id_token`, `session_token` or
     `authorization` `[TOKEN]`. These are the kit's names. A field named `pass` loses a string
     only, so a grader's `{"pass": true}` or a score stays; it is masked in attributes and at the
     top of a log body, not deeper in one.
   - It masks every secret kind the kit's redaction knows, each with the kit's placeholder: private
     keys `[PRIVATE_KEY]`; JWTs, OAuth tokens, Slack webhooks, bearer tokens and Basic credentials
     `[TOKEN]`; connection strings `[CONNECTION]`; `password` values `[PASSWORD]`; API keys
     (`sk-…`, AWS, Google, GitHub, Slack, `api_key=` and like assignments, `?key=` in a URL)
     `[API_KEY]`; IBANs `[IBAN]` and card numbers `[CARD]`. A password or key under a quoted
     JSON key is masked with its key, as `"password":"[PASSWORD]"`, so the JSON stays valid. A
     card written as a JSON number after a key becomes the string `"[CARD]"`, for the same
     reason; as a bare element of a JSON array inside a string it is masked unquoted.
   - Masking covers resource, scope, span, span event and log attributes, log bodies and span
     names. It also covers arrays and maps: one that held a match is written as a JSON string.
     The kit does not read span names; it takes the process from the service name.
   - The patterns are regular expressions with no checksum, so a long number or an IBAN-shaped code
     can be masked by mistake. An integer or decimal attribute is never masked, nor a run of 13
     digits starting with 1 (a time in milliseconds). An IBAN is caught compact or in
     groups of four; one written in lower case or spaced another way is not caught here. "Bearer"
     and "basic" before an ordinary word stay. The kit redacts again, with checksums, when it
     reads the file.
3. **Writes OTLP JSON lines.** Traces go to `/data/traces.jsonl` and logs to `/data/logs.jsonl`,
   one `ExportTraceServiceRequest` (or logs request) per line. At 100 MB a file is renamed with
   its UTC time (`traces-2026-12-05T10-00-00.000-size.jsonl`) and a new one is started. The
   newest 100 renamed files are kept. Change `max_backups` to the company's retention. A restart
   adds to the current file and does not empty it (checked on the test machine).

Every setting is written out in the file, defaults included.

Run it on the machine whose disk keeps the files, with Docker. The folder is owner-only: the file
exporter writes its files with mode 0644 and has no setting to change that (0.166.0), so the
folder is what keeps other local users out. Keep any copy made for the audit owner-only too.
`/srv` usually belongs to root, so the folder is made with `sudo` and given to the user and group
the container runs as (`--user`); a folder root keeps would leave the collector running with
nothing written, the error only in its log (`docker logs ai-capture`).

```bash
sudo install -d -m 0700 -o "$(id -u)" -g "$(id -g)" /srv/ai-traces
docker run --detach --name ai-capture --restart unless-stopped \
  --user "$(id -u):$(id -g)" \
  --publish 127.0.0.1:4317:4317 --publish 127.0.0.1:4318:4318 \
  --volume "$PWD/capture/collector/config.yaml:/etc/otelcol-contrib/config.yaml:ro" \
  --volume /srv/ai-traces:/data \
  otel/opentelemetry-collector-contrib:0.166.0@sha256:3e18fe04181de50bdd72e23ad4a4d6214b54351e63d496f1c58127cc4541ad7f
```

For the audit, give the kit the folder `/srv/ai-traces` (or a copy of it) as an OpenTelemetry
source. The reader takes every `.json` and `.jsonl` file in the folder, gzipped or not. A logs
file in the folder yields no rows.

## How it is tested

- `app/` is the test app. `run.py` makes 7 chat completions as a process `invoice-reader` and 3
  as `ticket-router` through the OpenAI SDK:
  - plain calls;
  - two calls whose message carries every kind of planted fake secret, built at run time as
    `example/traces/secrets.py` builds them, which the fake server echoes back;
  - a tool call and its result;
  - an HTTP 500;
  - a stream.

  The calls go to `fake_server.py`, an OpenAI-compatible server on loopback that needs no key. The
  app has no OpenTelemetry code: `opentelemetry-instrument` and the Python guide's environment
  instrument it. Its dependencies are its own, in `app/requirements.txt`, locked with hashes. They
  stay out of the repository's `uv.lock`, whose telemetry check refuses them.
- `tests/fixtures/collector-traces.jsonl` is the golden file: the collector's output from one
  run of the app.
- `tests/test_golden.py` checks the golden file against what the reader needs. It runs everywhere.
- `tests/test_guides.py` checks that the Vertex request body in the cloud guide is JSON and
  changes only `loggingConfig`. It also checks that each of the three instrumentation guides says
  once how an app sets the prompt's name, that the cloud guide says once what the providers' logs
  hold, where the kit keeps their text and what the test sets replace, and that the check itself
  fails on a missing, changed or doubled sentence. It runs everywhere.
- `tests/test_collector.py` sends OTLP requests with planted secrets in every place a value can
  sit and checks that none reaches a file, that masked JSON stays JSON, that look-alikes and
  numbers are left alone, and that the folder stays owner-only. It needs Docker.
- `tests/test_app.py` runs the whole chain and compares the result with the golden file, without
  ids, times or the fake's port. It needs Docker.
- The Docker tests run only with `CLEDION_CAPTURE_DOCKER=1`, on the test machine (Docker 29.10.0)
  and in CI. They never run on a laptop.
- `reader_check/` runs the kit's reader itself over the golden file and prints its counts, not
  its rows. That is a Rust build, done on the test machine (`reader_check/run.sh`).

```bash
uv venv /tmp/capture-app --python 3.12
uv pip install --python /tmp/capture-app/bin/python --require-hashes -r capture/app/requirements.txt
CLEDION_CAPTURE_DOCKER=1 CLEDION_CAPTURE_PYTHON=/tmp/capture-app/bin/python \
  uv run --locked pytest capture/tests
```

`CLEDION_CAPTURE_WRITE_GOLDEN=1` writes a new golden file from the run.
