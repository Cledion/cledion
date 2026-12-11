# The capture recipe

For a company that keeps no traces of its AI calls yet. It records them with standard
OpenTelemetry and the providers' own logging, into files on the company's own storage that the
audit kit's OpenTelemetry reader reads (`kit/crates/cledion-traces/src/otel.rs`). Nothing is sent
to us or to anyone else. The files stay where the company puts them, and the kit reads them on
the company's machine.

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
| [litellm](guides/litellm.md) | calls through `litellm` in Python, on every route tested, with OpenLLMetry's instrumentation. Beside a direct `openai` SDK, it replaces the Python guide's package. Content is on by default. |
| [Google Gen AI SDK](guides/google-genai.md) | `google-genai` in Python, for Gemini and Vertex AI: one instrumentation below version 3, another from 3. |
| [Ollama and Cohere](guides/openllmetry.md) | the `ollama` and `cohere` Python SDKs, with OpenLLMetry's instrumentation. The kit reads these calls (with no price), and the scan names this guide for them. Content is on by default. |
| [Bedrock from Python](guides/bedrock.md) | `boto3`'s Bedrock calls under the launcher, with the botocore instrumentation: the second route beside Bedrock's own logging. |
| [Node](guides/node.md) | the `openai` (4.19 to 7) and `@anthropic-ai/sdk` (0.134.0 or later) packages, the AI SDK and LangChain.js over OpenAI or Anthropic on Node.js, under the kit's preload, `node/`: CommonJS, ES modules, tsx and Next.js. Not Edge routes, calls from the browser or a worker thread, `openai` under tsx in CommonJS, or a call just before `process.exit()`. |
| [Cloud providers' logging](guides/clouds.md) | Bedrock invocation logging, Vertex AI request-response logging, Azure API Management LLM logs (no kit reader yet) |

Each guide covers only the libraries it names. Do not count on them to record a call made through
another library, such as LlamaIndex or Mistral's SDK, or by a raw HTTP request. LangChain is
recorded through the SDK of the provider under each of its classes, where that SDK's guide covers
it. A call that
reaches Bedrock or Vertex AI is still recorded by that provider's own logging. The kit's
`scan` names, for each library the app uses, the guide that covers it, or says that none does yet.

## What you need

- **Docker**, to run the collector, and a user in the `docker` group, or `sudo` in front of
  `docker run`. Outside that group, `docker run` fails with `permission denied while trying to
  connect to the docker API`. With `sudo`, the `$(id -u)` in the command below still gives your
  own user, so the folder keeps the right owner.
- **The repository's root as the working folder** for the commands below: the `docker run` names
  `$PWD/capture/collector/config.yaml`.
- **The app's own virtual environment** for the Python guides' `pip install`. On Ubuntu 24.04 the
  system's Python has no pip, and refuses to install packages outside a virtual environment.
- **Node.js 22.15 or later** for the Node guide's packages. Ubuntu 24.04's own `nodejs` package
  is 18, older than they need.
- **uv** (https://docs.astral.sh/uv/) for the tests in "How it is tested".
- `reader_check/run.sh` takes two arguments, a scratch copy of the kit's Cargo workspace and the
  collector's file or folder: `capture/reader_check/run.sh <kit-workspace-copy> <file-or-folder>`.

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
     and at every level of a log body: a name ending in `password`, `passwd`, `passphrase`, `pwd`,
     `passwort`, `kennwort`, `contraseña`, `wachtwoord`, `senha` or `mot_de_passe`, or in a part
     `pass`, `pw` or `mdp` (`db_pass`, `user.pw`), becomes `[PASSWORD]`; in `api_key`,
     `application_key`, `client_secret`, `secret_key` or `private_key` (with `_`, `-` or nothing
     between the words) `[API_KEY]`; in
     `access_token`, `refresh_token`, `auth_token`, `id_token`, `session_token` or
     `authorization` `[TOKEN]`. These are the kit's names. A field named `pass` loses a string
     only, so a grader's `{"pass": true}` or a score stays; it is masked in attributes and at the
     top of a log body, not deeper in one.
   - It masks what the kit's one set of rules masks, each with the kit's placeholder. Most of its
     patterns are made from the kit's rules, between the lines `BEGIN the patterns made from the
     kit's rules` and `END …`, by the kit's own test of this file
     (`kit/crates/cledion-redact/tests/collector.rs`); that test also sends every rule's sample,
     at its usual length and at its longest, through the collector's patterns and fails if any
     run of eight of its characters is left. A processor runs its patterns one after another,
     so a rule that can take a longer key from the same start runs before a shorter one, the last
     run of a key's characters is open-ended (a rule takes the whole run, never stops inside a
     longer key and leaves its end), and the kit's fixed-shape tokens run before the card and
     IBAN patterns, which would otherwise take the digits a token starts with. The collector
     reads `${…}` in its configuration as a variable and `$$` as one `$`, so every `$` in this
     file is written `$$`; the test fails on one that is not. Go's `\b` is ASCII and never falls
     after a letter outside it, so after a word that ends in one ("é", "clé") the patterns write
     the boundary out; the test sends Portuguese, Spanish, German and French sentences through
     them as Go reads them. A key whose fixed start an ordinary word can end with (`sk_`, `rk_`,
     `hf_`, `r8_`) is masked only at a word's start, so a name, path or call that holds one
     (`ask_the_customer_…`, `TASK_SCHEDULER_…`, `/mnt/disk_usage_…`) is kept, and gitleaks'
     Freemius key is masked only in the PHP line gitleaks reads it in. They are: every default
     rule of
     gitleaks, each read for what can be masked without gitleaks' keyword, entropy and
     allow-list checks; the keys of AI and developer services by their prefixes (Stripe, Hugging
     Face, LangSmith, Langfuse, Groq, xAI, Replicate, GitLab, npm, SendGrid and others); a
     password under a label in the kit's languages (`Passwort:`, `contraseña:`), in a sentence
     ("the admin password is …", "das Passwort lautet …") or given to a name with a password or
     token word in it (`db_pass = "…"`, `pw = "…"`); a URL's password or token and its key-like
     query parameters (`?token=`); a password on a command line; and a random-looking value after
     a key-like word on its line. Private keys become `[PRIVATE_KEY]`; JWTs, OAuth tokens, Slack
     webhooks, bearer tokens and Basic credentials `[TOKEN]`; connection strings, a Redis URL's
     password with no user among them, `[CONNECTION]`; passwords `[PASSWORD]`; API keys
     `[API_KEY]`; IBANs `[IBAN]` and card numbers `[CARD]`. A password or key under a quoted
     JSON key is masked with its key, as `"password":"[PASSWORD]"` or `"secret":"[API_KEY]"`, so
     the JSON stays valid. A card written as a JSON number after a key becomes the string
     `"[CARD]"`, for the same reason; as a bare element of a JSON array inside a string it is
     masked unquoted.
   - Masking covers resource, scope, span, span event and log attributes, log bodies and span
     names. It also covers arrays and maps: one that held a match is written as a JSON string.
     The kit does not read span names; it takes the process from the service name.
   - The patterns are regular expressions with no checksum and no entropy test, so a long number
     or an IBAN-shaped code can be masked by mistake, and so can a value the kit would keep: a
     key-like word, a sign and a run of letters with a digit in it after them, a service's name
     and a value after it, any word after `pass:` (`pass: true`), any word or call given to a name
     with a password, token or secret word in it (`pwd = os.getcwd()`, `pw = None`,
     `is_secret = True`, a tokenizer's `eos_token = "</s>"`, a model's
     `{"token": "Hello", "logprob": -0.31}`), and every value after a password or token word and
     a joining word or a colon ("the password is incorrect", "the first token is generated",
     "the token count is 512", "the token limit is 4096"). The kit
     keeps a word that says how a password is, `None`, a call, a tokenizer's or a model's token,
     and a sentence about a limit or a count, but a pattern here cannot leave one out. A key
     whose fixed start no ordinary word ends with (`glpat-`, `AKIA`, `eyJ`) is masked even glued
     to the word before it, and so is a password word of five letters or more inside a longer
     name (`mypassword: …`). A masked value can take its label or the words before it with it
     (`url_token: …` becomes `[API_KEY]`), or leave the first parts of a name before its
     password word (`db_password = …` becomes `db[PASSWORD]`). A password or token word inside
     a longer word starts a mask in prose and code too: "The subtoken is 42 characters long."
     becomes "The sub[PASSWORD] characters long.", and `csrftoken = get_token(request)` becomes
     `csrf[PASSWORD](request)`. An integer or decimal attribute
     is never masked, nor a run of 13 digits starting with 1 (a time in milliseconds). An IBAN
     is caught compact or in groups of four; one written in lower case or spaced another way is
     not caught here. "Bearer" and "basic" before an ordinary word stay. As in the kit, a random
     value with no known shape and no key-like word on its line is not masked. The collector
     deletes the character U+FDD0 (a noncharacter no text should hold) from every value it
     writes. The kit redacts again, with checksums, when it reads the file.
   - Inside a value that holds JSON, such as `gen_ai.input.messages`, a line break, a tab and
     every character outside ASCII that Python's `json.dumps` writes (a typographic quote, a
     no-break space, a full-width colon) is an escape that ends in a letter or a digit (`\n`,
     `\u201c`), which Go's `\b` reads as part of the next word. So the collector marks each such
     escape first, with U+FDD0, and deletes the marks last: a key, a card or a password right
     after one is masked as anywhere else, and the escape is written back as it was. A word
     outside ASCII that the patterns key on (`contraseña:`, `lösenord`, "a senha é") is read as
     written and as such an escape spells it (`contrase\u00f1a`). An array or a map attribute is
     read in its JSON form, where a line break inside one of its strings is such an escape too,
     and is not marked: a key there right after one, when its pattern needs a word's start, is
     written in clear; the kit masks it when it reads the file.
   - The patterns are written so that the collector can skip through a value. Go's regular
     expressions find a pattern's fixed start with a fast search, but step through every byte of
     every value for a pattern that starts with anything else (a word boundary, a letter in
     either case, a class). So most patterns start with a fixed character or two: a key's
     prefix, or a keyword's first two letters, written once for each case. The rules that must
     start at a word's start are one pattern per processor. The rule for a random-looking value
     after a label needs a run of sixteen letters and digits with a digit among them, so it
     leaves a value with no such run alone. A quoted JSON key is read as a label within 100
     characters of its label word. What a call costs is under
     [What the collector costs](#what-the-collector-costs).
3. **Writes OTLP JSON lines.** Traces go to `/data/traces.jsonl` and logs to `/data/logs.jsonl`,
   one `ExportTraceServiceRequest` (or logs request) per line. At 100 MB a file is renamed with
   its UTC time (`traces-2026-12-05T10-00-00.000-size.jsonl`) and a new one is started. The
   newest 100 renamed files are kept. Change `max_backups` to the company's retention: an older
   renamed file is deleted, with its calls. The trace and the log files rotate apart, each at its
   own size, so an old log file, with the prompts and replies of Node's OpenAI calls, can be
   deleted while the spans it belongs to are kept: keep both kinds of file for the whole audit
   period. A restart adds to the current file and does not empty it (checked on a machine kept
   for tests). Keep the `rotation:` settings: without them the
   exporter writes one file that only grows, and a very large file is slow to read or skipped.
   Give the kit the folder: it reads the renamed files with the current one (checked with the
   collector 0.166.0 on 9 Dec 2026, 3,000 calls over seven files).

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
file yields no calls of its own: `read` gives a span with no content the prompt and reply of the
`gen_ai.*` log records that carry its ids, which is where Node's OpenAI instrumentation writes
them ([Node](guides/node.md)), and `probe` counts that content the same way.

## What the collector costs

The collector reads every value through its patterns before it writes it, so each call costs it
CPU time, more for long prompts and replies. It was measured on a build machine with 8 threads (4
cores with 2 hyperthreads each, an Intel Xeon 6975P-C), all of them busy, with the official
`otelcol-contrib` 0.166.0, the build the image holds, against the collector of 0.1.2 on the same
machine, with synthetic chat calls whose input and output messages each hold about 1, 8 or 32 KB
of business prose and no secret, written as paragraphs or with a line break after every sentence
(which the messages' JSON writes as the escape `\n`, so the collector marks each one):

| Messages (each) | CPU time a call | Calls a second | Against the collector of 0.1.2 |
| --- | --- | --- | --- |
| about 1 KB | 3.1 ms | 2,500 | 1.8 times |
| about 8 KB | 21.6 ms | 370 | 1.6 times |
| about 32 KB | 83.6 ms | 93 | 1.6 times |
| about 1 KB, a line break a sentence | 3.2 ms | 2,400 | 1.9 times |
| about 8 KB, a line break a sentence | 23.0 ms | 350 | 1.7 times |
| about 32 KB, a line break a sentence | 88.5 ms | 88 | 1.7 times |

The collector of 0.1.2 masked far fewer kinds of secret. A value that holds long random-looking
runs of letters and digits (keys, ids, base64) costs more than prose: the rule for a random
value after a label then reads it too.

The collector handles one export on one thread, so its time does not shrink with more cores.
An OpenTelemetry SDK sends up to 512 calls in one export (`OTEL_BSP_MAX_EXPORT_BATCH_SIZE`), and
gives it up after 10 seconds (`OTEL_EXPORTER_OTLP_TIMEOUT`, 10000 milliseconds), with an export
error in the app's log. One export of 512 calls, with nothing else running, was written in
1.0 s with 1 KB messages and 6.5 s with 8 KB ones (6.8 s with a line break a sentence); with
32 KB ones it would take about 25 s. An
export the app gave up on is still written whole, and the SDK may send it again: the kit reads a
call sent twice (the same trace and span ids) as one call, so its money counts once. If the
app's prompts and replies are often longer than about 10 KB, or the collector's machine is busy
or slower per core than this one, set the app's export timeout higher
(`OTEL_EXPORTER_OTLP_TIMEOUT=30000`), or send smaller exports
(`OTEL_BSP_MAX_EXPORT_BATCH_SIZE=128`).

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
  stay out of the repository's Python project (`pyproject.toml`), which holds no OpenTelemetry
  SDK, exporter or instrumentation: they go only into the app's own environment, as below.
- `tests/fixtures/collector-traces.jsonl` is the golden file: the collector's output from one
  run of the app.
- `tests/test_golden.py` checks the golden file against what the reader needs. It runs everywhere.
- `tests/test_guides.py` checks that the Vertex request body in the cloud guide is JSON and
  changes only `loggingConfig`. It also checks that each of the seven instrumentation guides says
  once how an app sets the prompt's name, that the cloud guide says once what the providers' logs
  hold, where the kit keeps their text and what the test sets replace, and that the check itself
  fails on a missing, changed or doubled sentence. It runs everywhere.
- `tests/test_collector.py` sends OTLP requests with planted secrets in every place a value can
  sit, and the provider keys, URL tokens and passwords a test campaign once found in clear, and
  checks that none reaches a file, that masked JSON stays JSON, that look-alikes and numbers are
  left alone, and that the folder stays owner-only. It needs Docker.
- The kit's `kit/crates/cledion-redact/tests/collector.rs` needs no Docker: it reads
  `collector/config.yaml`, runs every rule's sample of the kit through the redaction processors
  in the pipeline's order (their patterns read as Go reads them), alone and inside a message,
  and checks that no sample is left and the message stays JSON; it also checks that the patterns
  made from the kit's rules are the kit's current ones. It runs with the kit's tests.
- `tests/test_app.py` runs the whole chain and compares the result with the golden file, without
  ids, times or the fake's port. It needs Docker.
- The Docker tests run only with `CLEDION_CAPTURE_DOCKER=1`, and are skipped without it. They pull
  the collector's image and start containers, so run them on a machine kept for tests, never on
  a laptop that holds other work. They were checked with Docker 29.10.0.
- On a machine kept for tests without Docker, `CLEDION_CAPTURE_COLLECTOR` can name the official
  `otelcol-contrib` 0.166.0 binary for that machine instead, from the release page of
  `open-telemetry/opentelemetry-collector-releases`, checked against the release's `.sha256`
  file. The same tests then run the binary with the same configuration file: the collector's own
  `--set` flags put its ports on loopback and its two files in the test's folder.
- `reader_check/` runs the kit's reader itself over the golden file and prints its counts, not
  its rows. That is a Rust build of the kit's reader (`reader_check/run.sh`).

```bash
uv venv /tmp/capture-app --python 3.12
uv pip install --python /tmp/capture-app/bin/python --require-hashes -r capture/app/requirements.txt
CLEDION_CAPTURE_DOCKER=1 CLEDION_CAPTURE_PYTHON=/tmp/capture-app/bin/python \
  uv run pytest capture/tests
```

`uv run` installs the tests' runner, pytest, at the version the repository's Python project pins.
Without the two variables, `uv run pytest capture/tests` runs the tests that need no Docker and
skips the others.

`CLEDION_CAPTURE_WRITE_GOLDEN=1` writes a new golden file from the run.
