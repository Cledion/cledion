---
name: cledion-audit
description: Build the cledion-audit tool from source and run an audit of a company's AI processes on this computer. Use when asked to audit, map or measure a company's AI calls, code or traces with Cledion's audit kit.
---

# Installing and running `cledion-audit`

This skill builds the `cledion-audit` tool from the source of github.com/Cledion/cledion, then
hands over to the kit's own guide for agents, `kit/AGENTS.md`.

## Rules

- Ask the person before installing anything, before reading any file, folder or repository of
  theirs, and before any step that reaches the network.
- Never print, copy or write a key. Keys stay in the environment variables the person names.
- Add `--offline` to every `cledion-audit` command, unless a step must reach a trace source, a
  model or a git host (`scan --git`) and the person has said yes to that step. `scan --git`
  leaves a plain copy of the repository, neither redacted nor encrypted, under the audit folder's
  `repos/` until `close`: say so when you ask.
- Add `--json` to every `cledion-audit` command and read the one JSON object it prints. When it
  stops, act on `error.code`, and tell the person `error.message`: the reason, in words (after a
  crash or Ctrl-C, which give none, it says what the exit means).
- A step that asks a model uses only the company's own key. Tell the person what it sends and
  what it costs first.
- `scan --understand` and `card draft` with a model send only the plan the person approved:
  show them the preview it prints (what is sent, to which provider and address, with the key
  from which variable) and the plan file it names (`scan/<name>.plan.txt`, or
  `drafts/<name>.plan.txt` for `card draft`: every request, masked, exactly as it would be
  sent, with ollama its context and the one resend, and for `card draft` the one more request,
  at the same context with a fixed sentence it writes out, sent if the answer cannot be read),
  then run it again with `--yes --plan <hash>`, the hash from that preview. For `card draft`,
  the plan also states the fixed text a second request adds when the model's answer cannot be
  read or does not fit the card, and that this request may be sent. If the
  server refuses the key,
  the run stops with `llm_auth` and names the variable: ask the person to check it, never for
  the key.
- `close` deletes the store, the key and the measuring job's answers in clear (the verdict keeps
  their hash); ask the person first. After it, every command on the folder but `init` refuses
  with `not_an_audit_folder`, its message saying the audit was closed (`init` refuses with
  `folder_not_empty`): read the report and the verdicts as files.
- After a `scan`, tell the person each of `result.warnings`: `zero_not_trustworthy` or
  `leads_not_explained` means calls may hide behind the leads until they are read, and
  `languages_not_read` names the languages whose files the scan does not read, so their calls
  are not counted, `model_reads_failed` says the model did not read some processes, and why,
  and `readings_replaced` says a scan without `--understand` dropped the model's readings;
  `kit/AGENTS.md`, "Checking a scan", says what to do.
- Show `cledion-audit outbox` to the person before anything leaves the computer. Its samples are
  previews cut at 240 characters: the files it lists hold the cases in full.
- The tool reads trace files of kind `otel`, `bedrock` and `vertex`, and Langfuse, LangSmith and
  Datadog through their APIs. It does not read Langfuse's blob storage exports or LangSmith's
  bulk exports yet, and `probe` looks at file sources only: tell the person so, and read those
  services through their API instead.
- A `read` again passes over each trace file unchanged since the source's last complete read
  (same path, size, modified time and content) and counts it: that is not a file missed.
- A read holds up to about 20 KB a call in memory. A folder that needs more than is free is
  refused with `not_enough_memory`, naming both: tell the person to read it in parts, moving its
  files into subfolders by time, each period's trace files and log files together, each subfolder
  a source of its own in `audit.toml`. A call whose records fall into two parts is read in each
  part apart, so a period's files stay together.
- One trace file may hold 512 MB. `probe` and `read` name a larger one with its size; `probe`
  then gives no switch to turn on. Tell the person to split the file, not to turn on content
  capture.
- Ctrl-C stops `read` and `probe` at their next file, batch or page, with the store closed (a
  second Ctrl-C at once), and any other command at once; each exits 130.
- Vertex AI's log keeps no status: a Vertex call with no logged response is neither a failure
  nor priced, so the tool counts no Vertex error rate. Do not tell the person one.
- A person decides consent, what a process card says and every settled answer. Never fill these
  in yourself, and never add `--replace` to `card draft` unless the person says to replace their
  draft file or confirmed card.

## 1. Check the build tools

Run each check. If a tool is missing, stop: name it and give its official page. Install nothing
without the person's yes.

- git: `git --version` (https://git-scm.com/downloads).
- Rust: `cargo --version` and `rustup --version` (https://rustup.rs). On the first build rustup
  installs the Rust version that `kit/rust-toolchain.toml` names.
- Right after Git or rustup is installed, `git` and `cargo` are found only in terminals opened
  after it: open a new one (a new PowerShell window on Windows), or in a POSIX shell run
  `. "$HOME/.cargo/env"` for `cargo`.
- A C compiler, because the encrypted store is compiled in:
  - Windows: the Build Tools for Visual Studio with "Desktop development with C++"
    (https://visualstudio.microsoft.com/visual-cpp-build-tools/), installed before rustup. Not
    Visual Studio Community, which rustup's installer offers when the build tools are missing:
    its licence may not suit a company. Check them in PowerShell with
    `& "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property displayName`:
    it prints a name, such as `Visual Studio Build Tools 2022`, when they are there. Nothing
    printed, or no `vswhere.exe`, means they are missing. `rustup-init.exe -y` installs Rust
    without them and only warns, and the build then fails at its link step;
  - macOS: the Xcode command-line tools (`xcode-select --install`);
  - Linux: `build-essential`.
- OpenSSL: on Linux the packages `libssl-dev` and `pkg-config`; on Windows and macOS, as
  `kit/README.md` says under "Requirements and install".

## 2. Get the source

Ask the person which folder to use. Build from the newest release tag, never from `main`:

```sh
git ls-remote --tags --refs https://github.com/Cledion/cledion 'v*'
git clone --depth 1 --branch <newest v tag> https://github.com/Cledion/cledion <folder>
```

## 3. Build

```sh
cd <folder>/kit
cargo build --release --locked -p cledion-kit --bin cledion-audit
```

The first build compiles many crates and takes several minutes. The program is
`<folder>/kit/target/release/cledion-audit` (`cledion-audit.exe` on Windows). Check it runs:

```sh
<folder>/kit/target/release/cledion-audit --version
```

If the build fails, read `kit/README.md`, "If the build fails" (the last part of "Requirements and
install"), before trying anything else: it names the usual first errors and their fixes. Never
change the source or the lock file to make it build.

## 4. Run the audit

Read `<folder>/kit/AGENTS.md` and follow its steps in order. In short:

1. **Make the audit folder** (`kit/AGENTS.md` step 1), with the person's answers to its questions.
2. **Scan the company's code first, always** (step 2). Ask where the company's code is, and ask
   before reading it; then run `cledion-audit scan <the company's repository> --dir
   <audit-folder> --offline --json` and check it as `kit/AGENTS.md`'s "Checking a scan" says.
   The scan needs no traces. (`<folder>` is the tool's own source, not the company's code.)
   A second repository whose folder has a name scanned already (`one/app`, then `two/app`) is
   refused with `scan_name_taken`, and the first one's scan is kept. Ask the person which it is:
   another repository, scan it again with `--name <another name>`, such as the one the message
   suggests; the same repository moved or cloned again, remove the old scan file at the path the
   message names (or move it out of the audit folder), then scan again, so its processes are not
   counted twice. A repository already scanned under another name is refused with
   `scan_source_taken`: scan it under that name, or remove that file first. A scan file an
   earlier version wrote names no folder: it is replaced as before, unchecked.
3. **Then the traces, if the company has any:** name them with the person's consent (step 2),
   and go on with `kit/AGENTS.md`'s steps from step 3. A later `read` stores no call twice; from
   an `otel` source it fills in what a stored call lacked (an outer span written after its inner
   one), redacted as any new call is, and changes no stored value. A read that sees only the
   outer span counts the call twice once the inner one is read: read once the app has stopped.
4. **No traces yet? Go on; do not stop.** Run `map`, then `report` (steps 5 and 14). They name
   each process the scan found, as found by the scan and not measured yet. Then tell the person
   where each tracer goes ("Checking a scan", step 6), and keep the audit folder: once traces are
   recorded, the audit goes on from step 3 in it. A `--window-end` set at step 1 leaves out the
   traces recorded after it: check `window_end` in `audit.toml` first, as `kit/AGENTS.md` step 4
   says, and change it only with the person's yes.

`kit/README.md` explains the tool to the person; `kit/crates/cledion-kit/SKILL.md` is the full
command reference.

If the person wants to see the tool first, run the README's "Quick start on the synthetic
traces": invented data, nothing real.

When you show the figures, say what they rest on, as `money` prints it:
- a cost counts only the calls with a known price; a call without one (no token counts, a local
  model, a failed call, a dated model id of another generation than the one priced, such as
  `mistral-large-2512`) adds nothing and is never priced at the average, and `map`, `money` and
  the report say how many there are;
- every rate a day and cost a month is over the days from the window's first call to its last,
  which `map` and the report name ("calls observed from 9 Nov 2026 to 29 Nov 2026");
- a process is measured only from 300 usable cases in the window (calls with input and answer
  recorded);
- it is worth measuring when its expected saving a month is at least the larger of $250 and 10%
  of today's cost, if quality holds.

When the audit folder holds a code scan, the report's section 9 lists what the scan found, each
process in its repository and decided by the code alone. Two repositories may each hold a process
of the same key: name the repository with the key. Show it beside the measured figures, never
instead of them.

When you scan the company's code, follow `kit/AGENTS.md`, "Checking a scan", to its end: the
scan finds only the calls its catalog knows. Read the manifests' dependencies (`package.json`,
`pyproject.toml`, `requirements*.txt`) for AI wrapper packages the scan does not follow, and add
their calls as that section says. Minified and bundled files (by their name) are left out and
named in `result.files_left_out`; `--exclude <glob>` leaves out more (`**/` stands for whole
folders), and an excluded file is read for nothing, not as a manifest and not as a prompt file
for `--understand`. An added call whose method the scan does not know is kept with a warning in
`result.additions_warned`: check that call. A client passed to a function as a parameter with no
type (`def ask(client, text)`) gives no call, and its file's import stays `not_explained` only when
the scan found no other call of that library in the file: a lead is explained by one call found in
its file, not all. So read every file that imports an AI library once, whatever its lead's state,
follow such a function's callers to the client they pass, and add the call. A client a class keeps (a field
typed with the SDK's class, a TypeScript constructor's parameter property, a property, a class
attribute) gives calls in that class, and in a class that names it as a base in the same file,
never in a class beside it. Every file that imports an AI library keeps a lead of it, even when the
import brings in types only: read each `not_explained` one, and write a `no_calls` entry where
the library reaches no model. A model call with no lead (a
raw call to a provider outside the catalog, a call inside a dependency or through an SDK the
catalog does not know, an app's call into a framework's registry) is added on the app's own line
with the real package name (`other` for a raw call outside the catalog), no lead and a reason:
it is kept unpriced and listed "added without a lead". Never leave such a call out of what you
tell the person. A call's `priced` follows the provider it names, whatever the client's class:
the OpenAI SDK or `ChatOpenAI` pointed at Groq, at a local server (`ollama`, `self-hosted`) or at
an address the kit does not know (`openai-compatible (...)`) is `priced: false`; tell the person
why. The scan does not price such a call; once its traces are read, its cost counts when they
record a cost or a model the price list holds, and `unpriced_calls` counts the rest. The rule
applies to what the label names: a class the catalog cannot map to a provider says `unknown`,
which counts as priced. A lead follows the calls it explains: it is
priced only when each of them is (every `ollama` lead is `priced: false`), and section 9 names
the libraries of such leads among those the kit cannot price. A library that only a call added
without a lead reaches has no lead, so section 9 does not name it: name such calls yourself.

## 5. Recording the app's calls

If the app records no traces yet, `cledion-audit scan` says how to record them, in
`result.tracer` ("Checking a scan", step 6, in `kit/AGENTS.md`). Its advice follows the AI
libraries the app uses:

- When `result.tracer`'s `line` starts with "This app may already send traces to <X>", ask the
  person first which of the app's processes send their traces there. Name that service as a
  source, of the kind the sentence names, for those, and add the tracer to the other processes.
- Follow only the guide that `result.tracer`'s `libraries` names for each library. Each guide
  covers some libraries only: `capture/guides/python-openai.md` Python's `openai`,
  `capture/guides/anthropic.md` Python's `anthropic`, `capture/guides/litellm.md` Python's
  `litellm`, `capture/guides/google-genai.md` Python's `google-genai`,
  `capture/guides/openllmetry.md` Python's `ollama` and `cohere` (its instrumentations record
  prompts and replies by default, `TRACELOOP_TRACE_CONTENT` their switch: tell the person),
  `capture/guides/node.md` Node's `openai`, `@anthropic-ai/sdk` (from 0.134.0: an older one records nothing, so it must be
  upgraded), the AI SDK and LangChain.js over OpenAI or Anthropic,
  through the kit's preload in `capture/node/`, and `capture/guides/clouds.md` the Bedrock and
  Vertex AI clients, with `capture/guides/bedrock.md` as boto3's second route (one of the two,
  never both). LangChain follows the guide of the provider under each of its classes, for OpenAI
  (Azure OpenAI too), Anthropic, Bedrock and Vertex AI; over any other provider, Ollama and Cohere
  included, it has `guide: null`.
- An app with litellm and the `openai` SDK follows `litellm.md` for both: its
  `opentelemetry-instrumentation-openai` goes in instead of the Python guide's
  `opentelemetry-instrumentation-genai-openai`, or calls are recorded twice (and counted twice
  where the server sends no response id). Tell the person that
  the litellm guide's instrumentation records prompts and replies by default, and that
  `TRACELOOP_TRACE_CONTENT` is its switch.
- The AI SDK's spans, through `@ai-sdk/otel`, carry prompts and replies whatever the Node
  guide's content switches say. Tell the person: a company that keeps no content leaves out
  `@ai-sdk/otel`, and its AI SDK calls are then not recorded.
- A library with `guide: null` (LlamaIndex, `mistralai`, the Claude Agent SDK, whose own process
  calls the model so that Anthropic's guide does not record it, and others) has no guide yet, and
  the guides cannot be counted on to record its calls. Tell the person so, naming each
  one: the money figure may not cover those calls.
- `not_covered` names the places no guide covers yet: an Edge route, a file that runs in the
  browser, a raw HTTP call such as `fetch`, and `openai` in an app tsx runs as CommonJS. Give no
  guide's command there. Tell the person,
  naming each place, that its calls will not be recorded for now.
- For Python, the launcher goes in front of the command that starts each process: the program
  that loads the code, such as a web app's server (uvicorn or gunicorn), not the file itself.
- For Node, the preload goes in with `--require` for a CommonJS app, `--import` for an ES-module
  app, `NODE_OPTIONS` for a tsx start, and `instrumentation.ts` for a Next.js app, which has no
  start file. `result.tracer`'s `line` says which. A Node process that calls `process.exit()`
  less than half a second after a call loses that call, and a call in a worker thread is not
  recorded: tell the person where the app does either.
- Several processes the scan finds in one program merge into one process in the map, as their
  traces share the program's one service name: tell the person, and keep them apart with a fixed
  prompt name or `gen_ai.agent.name` per task on each call's span, or with each task run as a
  process of its own under its own `OTEL_SERVICE_NAME`.
- The scan's start file is a guess, never the whole app, and is set only when it is the one
  candidate with no other start beside it (for a Django project, `wsgi.py` and `asgi.py`, never
  `manage.py`). In a Node workspace, a library package the other packages (or the workspace's
  root) name among their `dependencies` is never a start file: the packages that run it are
  named instead (a build output in `built`). A member whose start is its `main`, with no `start`
  script, is at most a candidate. Act on each of `checks`, and name every process that calls a
  model, each Procfile process in `starts` included.

## 6. When the company's model reads the code

`scan --understand` (and `card draft` with a model) sends code or samples, masked, to the model
the person names; ask first. `--provider` is `anthropic`, `openai`, `ollama` or
`openai-compatible`. The key comes from the variable `--key-env` names, else `ANTHROPIC_API_KEY`
or `OPENAI_API_KEY` (`openai-compatible` sends `OPENAI_API_KEY` only when it is set; ollama
sends none). Without `--model`: `claude-sonnet-5-5`, `gpt-6.2-sol`, or `qwen3.5:4b` for ollama
(`ollama pull qwen3.5:4b` first). A model on this computer or a company server takes
`--base-url`: `https` on any host, or `http` on 127.0.0.1 or localhost at any port (ollama's
default is `http://127.0.0.1:11434`). For ollama, give the server's root, without `/v1`;
`openai-compatible` takes the root or the root with `/v1`, both work:

```sh
cledion-audit scan <folder> --dir <audit-folder> --understand --provider ollama --json
cledion-audit scan <folder> --dir <audit-folder> --understand --provider openai-compatible --base-url http://127.0.0.1:8080 --model <model> --json
```

The first run sends no code and no key (for ollama it only asks the server, with no key, which
models it has and how long a context the model has) and ends with `yes_required`: show the
person `lines[0]`, and with their yes run the same command again with `--yes --plan <hash>`. A
slow local model may need `--model-timeout <seconds>` (600 for ollama and `openai-compatible`
unless given). With ollama the plan states the context the tool asks for (`num_ctx`), long
enough for the largest request and its answer, and the one resend at twice it if ollama's answer
shows it cut a request; exactly that is sent. A request too long for the model is not sent
(`llm_context_too_small`; for a scanned process, `context_too_small`), and an answer ollama gave
after cutting a request is not kept (`llm_prompt_cut`, `prompt_cut`), `card draft`'s repair
request included, which goes at the same context with the same resend: its count of the prompt
reached half the context asked for, or fell under 70% of the tool's estimate (85% when ollama did
not give the model's context length). Neither calls for a larger model: one with a longer
context, or check that nothing between the tool and ollama drops `num_ctx`. When ollama did not
give the model's context length or a count of the prompt, the answer is kept and the warnings say
so (`context_unchecked`, `prompt_uncounted`): tell the person. `openai-compatible` cannot ask for
a context: give an Ollama server as `--provider ollama`, not its OpenAI API (`/v1`).

| Code or status | Where | What it means, and what to do |
|---|---|---|
| `provider_missing`, `key_env_invalid`, `max_processes_zero` | exit 2 | the command line lacks a provider, names the store key's variable, or caps at 0: fix the command |
| `yes_required` | exit 2 | the preview, no code and no key sent: show it, ask, then `--yes --plan <hash>` |
| `offline` | exit 1 | a model step with `--offline`: run it without, only with the person's yes |
| `scan_name_taken` | exit 1 | any `scan`: the scan file of this name holds another source's scan; nothing sent: another repository, run it again with `--name <another name>`; the same repository moved or cloned again, remove the old scan file the message names, then run it again |
| `scan_source_taken` | exit 1 | any `scan`: another scan file holds this repository's scan under another name; nothing sent: run it under that name, or remove that file first |
| `model_key_missing` | exit 1 | the key's variable is not set: ask the person to set it, never for the key |
| `host_not_allowed`, `not_configured` | exit 1 | `--base-url` not allowed or missing, or a model the provider lacks: `lines[0]` says what is allowed |
| `model_not_found` | exit 1 | ollama lacks the model: `ollama pull <model>` there |
| `plan_changed` | exit 1 | not the plan approved: no code and no key sent; show the new preview and ask again |
| `model_reads_failed` | exit 1, or a warning | the model read none (exit 1, no scan file written) or not all (a warning) of the processes; the message says why |
| `no_traces` | exit 1 | `card draft`: no traces to draft from |
| `llm_auth` | exit 1 | the key was refused: nothing more sent; the person checks the variable `lines[0]` names |
| `llm_rate_limited`, `llm_http`, `llm_transport`, `llm_timeout` | exit 1 | the server slowed down, failed, could not be reached, or did not answer in time: `lines[0]` says what to do |
| `llm_decode`, `llm_schema_invalid`, `llm_refused` | exit 1 | `card draft`: the answer was unreadable or off its shape twice, or the model declined: a larger model, or `--template`; `llm_decode` also when ollama's list of models was unreadable before the preview (`scan --understand` too): check `--base-url` |
| `llm_context_too_small`, `llm_prompt_cut` | exit 1 | `card draft` with ollama: the samples need a longer context than the model has (nothing sent), or ollama cut them (answer not kept): a model with a longer context, or check that nothing drops `num_ctx` |
| `read`, `not_read_by_a_model`, `answer_invalid`, `call_failed`, `over_the_cap` | `read_status` | each process: read, no `--understand`, answer off the schema twice, call failed, past `--max-processes` |
| `auth`, `rate_limited`, `http`, `transport`, `timeout`, `refused`, `context_too_small`, `prompt_cut` | `read_error` | why a process's call failed (`understanding.calls_failed` counts them); the last two: too long for ollama's model, not sent, or cut by ollama, not kept |
| `readings_replaced` | warning | a scan without `--understand` dropped the model's readings |
| `context_unchecked`, `prompt_uncounted` | warning | ollama did not give the model's context length, or a count of the prompt: a cut could not be fully checked; the readings, or the card draft (`result.warnings`), kept |

`kit/AGENTS.md`, "Every error code", gives each one in full.
