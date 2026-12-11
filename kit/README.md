# The audit kit: `cledion-audit`

`cledion-audit` is a command-line tool that audits a company's AI processes on the company's own
computer. It reads the records the company keeps of its calls to AI models (its "traces"), finds
the AI processes in them, and writes a map of those processes with their cost and an estimated
outcome for each, the money figures, a test set per process and a report. If the company also runs
the measuring job on its own GPU, the tool takes the measured answers back and adds a verdict per
process. To find the AI calls in the company's code, `scan` reads a repository and lists each call
and the process it belongs to, even when the company keeps no traces yet.

One audit is one folder. Everything the tool keeps lives in that folder, and `close` deletes the
private parts at the end.

If you are an AI agent running an audit, read [AGENTS.md](AGENTS.md) after this page.

## Contents

- [Traces, and what to do if you have none yet](#traces-and-what-to-do-if-you-have-none-yet)
- [What it reads, and what leaves the computer](#what-it-reads-and-what-leaves-the-computer)
- [Requirements and install](#requirements-and-install)
- [Quick start on the synthetic traces](#quick-start-on-the-synthetic-traces)
- [A real audit, step by step](#a-real-audit-step-by-step)
- [Connecting traces](#connecting-traces)
- [Settings in plain words](#settings-in-plain-words)
- [Estimates only, or measured on the company's own GPU](#estimates-only-or-measured-on-the-companys-own-gpu)
- [The outputs](#the-outputs)
- [Closing and deleting](#closing-and-deleting)
- [Troubleshooting](#troubleshooting)

## Traces, and what to do if you have none yet

A trace is the record of one call to an AI model: what was sent, what came back, the model, the
tokens, the cost and the time. Today the kit reads traces: exported trace files, or a trace
service the company already uses.

**Reading your repository's code.** `cledion-audit scan` reads a repository's code and lists the
places that call an AI model (the call sites) and the processes they belong to. It reads Python,
JavaScript and TypeScript where they are and never runs or writes anything in the repository;
with `--offline` it makes no network call. It keeps its result in the audit folder, sealed under
the audit's key, so `init` comes first:

```sh
cledion-audit init <audit-folder> --name "<audit name>" --json --offline
cledion-audit scan <your-repository> --dir <audit-folder> --offline --json
```

The scan prices nothing. The money figure covers only the calls read from traces, so put a tracer
in each process the scan lists: a trace service, or the capture recipe below. Until a trace is
read, `map` and `report` say that no traces have been read yet, make no estimate, and name each
process the scan found as "found by the scan, not measured yet" (`found_by_scan` in their
`--json` results, each process by its repository and key: two repositories may each hold a
process of the same key, and both are named). When traces are read but none falls in the
audit's window, `map` says how
many calls the store holds and that none is in the window: check `window_end` in `audit.toml`.

The result goes to `scan/<name>.json.sealed`, `<name>` being the folder's name (or the `--git`
address's last part), and the map and the report name each process in that repository. A scan of
the same repository again replaces its file, by whatever path you reach its folder (a link, or on
Windows another case). Two repositories in folders of one name (`one/app` and `two/app`) would
share a file, so the second is refused with `scan_name_taken` (exit 1), naming both folders and
the old file's path, and the first one's file is kept. If the second is another repository, give
it a name of its own:
`cledion-audit scan <two/app> --dir <audit-folder> --name two-app --offline --json`. If it is the
same repository, moved or cloned again (a folder and a `--git` address are two sources), remove the
old scan file at the path the message names, or move it out of the audit folder, and scan again:
two files of one repository would count its processes twice. For that reason a repository
scanned already under one name is refused under another (`scan_source_taken`, exit 1), naming
the file that holds it. A scan file an earlier version wrote names no folder: it is replaced as
before, unchecked.

Minified and bundled files by their name (`*.min.js`, `*.bundle.js`), files over 2 MiB and files
whose reading passes the fixed count of steps one file may take (a count, not a time, so the
result is the same on any machine) are left out and listed in `result.files_left_out` with the
reason (at most 1,000 named; the counts hold them all, and `excluded` there every file
`--exclude` took out, of any language). A file with long lines, such as a long
prompt in one string, is read. `--exclude <glob>` (repeatable) leaves out more:
`--exclude "*.generated.ts"` by name, `--exclude "web/public/**"` by path; a folder it leaves
out is listed too. `**/` stands for whole folders only (`**/generated.ts` never leaves out
`notgenerated.ts`). An excluded file is not counted as another language, not read as a
`package.json`, and never sent by `--understand` as a prompt file. The scan follows the
AI libraries its catalog knows; check your manifests (`package.json`, `pyproject.toml`,
`requirements*.txt`) for wrapper packages it does not, and add their calls by hand (below).

Each call site's `provider` is where its prompts go. An OpenAI client pointed at another server
by its base URL names that server's provider (`groq`, `deepseek`, `openrouter`...),
`self-hosted` for a local or private address, or `openai-compatible (base URL from <name>)` when
the address comes from a setting: check where that setting points. `priced` follows that label,
not the client's class: a call the label names as Groq's, a local server's (`ollama`,
`self-hosted`) or an address the kit does not know (`openai-compatible (...)`, since it cannot
tell who serves it) is `priced: false`, even through the OpenAI SDK or `ChatOpenAI`. The rule
applies to what the label names: a class the catalog cannot map to a provider (LlamaIndex's
`Groq` or `OpenAILike`, the AI SDK's `createOpenAICompatible`) says `unknown`, which counts as
priced. The scan does not price a `priced: false` call; once its traces are read, its cost
counts when they record a cost or a model the price list holds, and `unpriced_calls` counts the
rest. A call whose client or function
is chosen by an `if` or a `switch` keeps every choice: one call site per library on its line, or
one call site naming every provider (`anthropic or vertex or bedrock`), priced only if each one
is.

A handler written in place in an Express or Fastify route is its own process, named by its route
(`POST /summarize`). A function called from two places or more is a wrapper, and each caller is
a process. A method called on what a factory of the repository returns is linked too, and a
function called from one place only is passed through on the way up, so each task that calls a
shared helper is its own process, named by the task. A caller that receives the wrapper's object
as a parameter is linked only when the parameter's type names the class (`def answer(assistant:
Assistant)`); with no type it is not listed, a known limit. Search for the wrapper's method name
to find such callers. The same holds for an SDK client passed in: `client: AsyncOpenAI` gives
calls, an untyped `client` none (its file's import stays an unexplained lead only when no other
call of that library was found in the file: follow the function's callers).
A client a class keeps gives calls too: a field typed with the SDK's class (a pydantic model's or
a dataclass's `client: AsyncOpenAI`, a TypeScript field), a TypeScript constructor's parameter
property (`constructor(private readonly openai: OpenAI)`), what a `@property`,
`@cached_property` or `get` accessor returns, and a class attribute (`_shared = OpenAI()`, read
as `cls._shared`, `self._shared` or `Pool._shared`). A class reads only its own, or a base's it
names in the same file: a class beside it gives it none, so a Twilio class's `self.client` is
never the Anthropic client of a class beside it.
A call that only ends in an SDK's method name, on an object the scan cannot tie to that SDK's
client (`sms.messages.create`), is no call.

A client made at the top of one module and imported by name into others (`export const openai =
new OpenAI()` used through `import { openai } from "@/lib/openai"`, through an alias your
`tsconfig.json` declares in `compilerOptions.paths`, or through an index that re-exports it with
`export { openai } from "./openai"` or `export * from`, or `from app.llm import
client` in Python) is followed: its calls are found where they are made, and flagged
`no_timeout` when the module made it with none. So is a client a function or method returns
(`self._get_client()`, a helper module's `get_bedrock_client()`), and an SDK method passed by
reference to a retry helper, `functools.partial` or a thread
(`self.retryer(self.client.chat.completions.create, ...)`): the call it is passed to is the call.
An SDK loaded when it is needed (`await import("openai")`, `importlib.import_module("openai")`)
is followed too. `import boto3` is a lead only in a file that names a Bedrock, AgentCore or
SageMaker runtime client or calls a helper that returns one. A `tsconfig.json`'s `extends` is not
followed. Only the nearest `tsconfig.json` or `jsconfig.json` that declares
`compilerOptions.paths` is read, so the aliases a `tsconfig.base.json` declares are not. A
namespace re-export (`export * as ns from "./client"`) is not followed. In such code, also
search for the AI libraries' names.

**Which tracer.** `result.tracer` says how to record the calls, with no change to your code, for
Python and for Node, each when that language calls a model. Its advice follows the AI libraries
your code uses:

- When `line` starts with "This app may already send traces to <X>" (your code imports
  Langfuse, LangSmith, `@vercel/otel` or `@opentelemetry/sdk-node`, or sets LangSmith's
  tracing), check that first: for the processes whose traces go there, name that service as a
  source; add the tracer to the others.
- `libraries` names each one with the guide of the capture recipe that records its calls:
  `capture/guides/python-openai.md` for Python's `openai`, `capture/guides/anthropic.md` for
  Python's `anthropic`, `capture/guides/litellm.md` for Python's `litellm`,
  `capture/guides/google-genai.md` for Python's `google-genai`, `capture/guides/openllmetry.md`
  for Python's `ollama` and `cohere` (its instrumentations record prompts and replies by default;
  `TRACELOOP_TRACE_CONTENT` is their switch), `capture/guides/node.md` for Node's `openai`,
  `@anthropic-ai/sdk` (from 0.134.0, the first release that traces itself), the
  AI SDK and LangChain.js over OpenAI or Anthropic, and
  `capture/guides/clouds.md` for the Bedrock and Vertex AI clients, with
  `capture/guides/bedrock.md` as boto3's second route (one of the two, never both). LangChain
  follows the guide of the provider under each of its classes, for OpenAI (Azure OpenAI too),
  Anthropic, Bedrock and Vertex AI; over any other provider, Ollama and Cohere included, the scan
  names no guide for it. Follow only those guides.
- An app that uses litellm and calls the `openai` SDK directly follows the litellm guide for
  both: its `opentelemetry-instrumentation-openai` goes in instead of the Python guide's
  `opentelemetry-instrumentation-genai-openai`, or calls are recorded twice (and counted twice
  where the server sends no response id). That guide's instrumentation records prompts and
  replies by default; `TRACELOOP_TRACE_CONTENT` is its switch.
- The AI SDK's spans, through `@ai-sdk/otel`, carry prompts and replies whatever the Node
  guide's content switches say: to keep no content, leave out `@ai-sdk/otel`, and the AI SDK's
  calls are then not recorded.
- A library with `guide: null`, such as LlamaIndex, `mistralai` or the Claude Agent SDK (its own
  process calls the model), has no guide yet: do not count on the guides to record its calls, or
  on the money figure to cover them.
- `not_covered` names the places no guide covers yet, with no command for them: an Edge route,
  a file that runs in the browser, a raw HTTP call such as `fetch`, and `openai` in an app tsx
  runs as CommonJS (in ES modules, the preload records it).
- A Node process starts under the kit's preload, `capture/node/`: `node --require
  <kit>/capture/node/preload.cjs` in front of the file it runs, its `--import` form for an
  ES-module app, `NODE_OPTIONS` for a tsx start, and `instrumentation.ts` for a Next.js app,
  as the Node guide shows. A process that calls `process.exit()` less than half a second after a
  call loses that call, and a call in a worker thread is not recorded.
- A Python process starts under `opentelemetry-instrument`, put in front of the command that
  starts it. That is the program that loads your code, not the file itself: for a web app, its
  server (`opentelemetry-instrument uvicorn app.main:app`).
- The start file the scan names is a guess, never the whole app, and is named only when it is
  the one candidate with no other start beside it. For a Django project it names `wsgi.py` and
  `asgi.py`, never `manage.py`; for a console script, the module its `[project.scripts]` entry
  names; for a tool run as `python -m`, its package's `__main__.py`. In a Node workspace, a
  library package that the other packages, or the workspace's root, name among their
  `dependencies` (`"@mono/llm": "workspace:*"`; `devDependencies` do not count) is never a
  start file: the packages that run it are, and their start files are named (a build output in
  `built`). A member whose start is its `main`, with no `start` script, is at most a candidate,
  since a package may reach it through a path alias. `checks` says what to look at by hand,
  such as several processes (a Next.js app counts as one) or a start file that is build output,
  and `starts` names each process a Procfile starts. Put the tracer on every process that calls
  a model.

The summary prints the same, for example:

```text
tracer (python): start file app/main.py
  No guide covers mistralai yet: do not count on the guides to record its calls.
```

**Leads.** The scan finds the calls its catalog knows. Every import of an AI library, and every
string holding a provider address from its catalog, is also a lead: a place to look. So is a read
of a provider's key variable (`os.environ["OPENAI_API_KEY"]`, `process.env.ANTHROPIC_API_KEY`) in
a file with no other lead of that library, and an import of a framework's model base type
(LangChain's `BaseChatModel`, LlamaIndex's `LLM`), where a model object made elsewhere is used.
Every file that imports an AI library keeps a lead of it, even when the import brings in types
only (TypeScript's `import type`, a Python import under `if TYPE_CHECKING:` or from a module of
types such as `openai.types...`, or names used only in type annotations): a client so typed may
be called there in a way the scan does not follow. Such an import makes no lead of its own only
beside another import of the same library in the file. Each lead in
`result.leads` has `path`, `line`, `library`, `kind`
(`import`, `provider_url`,
`key_variable` or `model_type`), `priced` and `state`:

- `explained_by_scan`: a call the scan found in that file has its library. That is one call, not
  every one: read every file that imports an AI library once, whatever its lead's state;
- `explained_by_agent`: an entry you added explains it;
- `not_explained`: a place to read. A call may hide behind a helper, a wrapper or a raw HTTP call.

`result.counts.leads` counts the leads by state (`explained_by_agent` includes the leads read as
no model call), and `result.warnings` says what to know before
trusting the calls listed: `leads_not_explained` while a lead is not explained;
`languages_not_read` when files are in languages the scan does not read (Go, C#, Java and the
others, counted in `result.counts.not_scanned`), whose calls it neither finds nor counts; and
`zero_not_trustworthy` when the scan found no call but found unexplained leads or such files.

One limit: in JavaScript and TypeScript, a `require` makes a lead only in a declaration
(`const c = require("openai")`, not `this.c = require("openai")`), and `export ... from "openai"`
makes none.

A call site with `priced: false` is one the scan does not price: audio, images, video,
moderation, OCR, batches, realtime and live sessions, a SageMaker endpoint's call, hosted agent
turns, the Claude Agent SDK's `query` (its own process calls the model), a library it does
not price (`groq`, `mistralai`), whose calls the scan finds and names, or any call whose
`provider` the kit does not price, whatever the client's class: a provider other than OpenAI,
Azure OpenAI (an Azure AI Foundry address, `azure`, too), Anthropic (its Foundry and AWS clients
too), Bedrock, Vertex AI and Gemini (LangChain's `ChatMistralAI`, litellm's `groq/...` model,
the OpenAI SDK pointed at Groq), a local server (`ollama`, `self-hosted`) or
`openai-compatible (...)`. Once its traces are read, its cost counts when they record a cost or
a model the price list holds, and `unpriced_calls` counts the rest. A lead with
`priced: false` names a library the kit cannot price yet (`groq-sdk`, `mistralai`, `ollama`, a
LangChain package of such a provider such as `langchain_mistralai`), or one whose calls are not
all priced: a lead the calls explain is priced only when each of them is, so an `openai` import
whose call points at Groq is `priced: false`. The report's scan section names these libraries.
If it is a real model call, add it like any other with that library and a `reason`: it is kept,
named by its library and marked `priced: false`. Tell the person it is not priced.

Some model calls leave no lead at all: a raw HTTP call to a provider outside the catalog, a call
inside a dependency (a vector store's embedding function) or through an SDK the kit does not
know (`azure-ai-inference`), and an app's call into a framework that holds the model call behind
a registry (semantic-kernel). Add each on the app's own line, with the real package name as
`library` (`other` for a raw call to a provider outside the catalog), `explains: []` and a
`reason`, which is required: it is kept, never priced, marked `without_lead`, and the summary
lists it as "added without a lead", with its reason. Never leave these calls out of what you tell
the person.

**Adding the calls you read.** Follow each `not_explained` lead, priced or not, to each call that
reaches a model; a `provider_url` lead is explained only by an entry that names it. Write one
entry per call, on the line that starts it, in a file outside the repository and the audit
folder (an entry on a call of a helper whose call the scan found, or of a function that leads,
through any number of calls, to such a helper, is refused `already_counted`: that call is
counted already; a model call whose
argument calls the helper is its own, and kept).
An added call explains every lead of its library in its file:

```json
{"calls": [{"path": "app/reply.py", "line": 27,
            "text": "reply = self._ask(question)",
            "call": "self._ask",
            "library": "<the lead's library>", "method": "<the method it reaches>",
            "explains": ["app/reply.py:4"]}]}
```

`path` is relative to the repository, with `/`. `line` is the line where the call starts, and
`text` is that line exactly as written in the file, with the white space at both ends removed.
`call` is the callee as written, `library` the lead's library, `method` the library's method the
call reaches, and `explains` lists the leads the call explains, each `path:line`. For a library
the kit prices, a `method` the catalog does not know reaches a model (it knows
`chat.completions.create`, `messages.create`, `invoke`...) is kept with a warning in
`result.additions_warned`, code `method_unknown`, which lists the methods it knows: check the
call, and drop the entry if it reaches no model. An entry written for an earlier version is
never refused for its method. Each lead it explains must be in the call's file or a file that
file imports, a module imported from its package (`from app import conf`) included (else
`lead_out_of_reach`); an entry of a
framework (`langchain`, `@langchain`, `llama-index`, `litellm`, `ai`) may explain the lead of the
provider it wraps. An optional `reason`, one line, says why it is a model call, and the scan prints
it beside the call. Then scan again:

```sh
cledion-audit scan <your-repository> --dir <audit-folder> --offline --json --add <file>
```

The scan checks each entry on its own and lists a refused one in `result.additions_rejected`
with its code; the others are kept. An entry in a file the scan left out is refused `not_walked`
with `left_out`, the reason (`minified`, `excluded`, `tests`...). After the code changes, an
entry is refused with
`no_matching_call` when no call with its callee starts on its line any more, and with
`line_changed` when one does but the line no longer reads as its `text`. So an old entry is
refused rather than read as another call, unless its line reads exactly as before. After a
change, check the scan again and write the entries afresh.

**A lead with no model call.** If you open a lead's line, read the code that uses the library,
and find it makes no model call (it is imported for its errors only, say), write a `no_calls`
entry for the lead in the same file instead of a call entry:

```json
{"no_calls": [{"path": "app/errors.py", "line": 3,
               "text": "from openai import OpenAIError",
               "library": "openai",
               "reason": "imported for its errors only; nothing here calls a model"}]}
```

`path`, `line` and `library` are the lead's, `text` its line as written with the white space at
both ends removed, and `reason` one line of at most 200 characters. The lead becomes
`explained_by_agent`, its `no_call` holds your reason, and the scan prints `read: no model call
here: <reason>`. The entry is refused like a call entry when the lead is not on its line any more
(`lead_not_found`), its line changed (`line_changed`), the lead is of another library
(`library_mismatch`) or the reason is not one line (`reason_invalid`); a refused entry's `list` is
`no_calls`.
[AGENTS.md, Checking a scan](AGENTS.md#checking-a-scan) has every step and code.

**The company's own model reads each process (`--understand`).** With it, the scan sends each
process's code, cut to the process and masked, to the model the company names, and keeps what
the model says the process does. It needs the network, so leave out `--offline`. Name the
provider with `--provider`: `anthropic`, `openai`, `ollama` (a model on this computer or a
company server) or `openai-compatible` (llama.cpp, or any server that speaks the OpenAI API):

```sh
# Anthropic, its key in ANTHROPIC_API_KEY (openai: OPENAI_API_KEY).
cledion-audit scan <your-repository> --dir <audit-folder> --understand --provider anthropic --json
# Ollama on this computer, with its default model (run "ollama pull qwen3.5:4b" first).
cledion-audit scan <your-repository> --dir <audit-folder> --understand --provider ollama --json
# A llama.cpp server on this computer, at port 8080.
cledion-audit scan <your-repository> --dir <audit-folder> --understand --provider openai-compatible --base-url http://127.0.0.1:8080 --model <model> --json
```

- **The key.** It is read from the variable `--key-env <VARIABLE>` names, else from
  `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`. `openai-compatible` sends `OPENAI_API_KEY` only when it
  is set; ollama sends none unless `--key-env` names one.
- **The model.** Without `--model`: `claude-sonnet-5-5` for `anthropic`, `gpt-6.2-sol` for
  `openai`, `qwen3.5:4b` for `ollama`. For `openai-compatible`, give the name the server serves.
  Ollama is asked first, with no key, whether it has the model and how long a context the model
  has.
- **The address.** `anthropic` and `openai` send only to their own address. For `ollama` and
  `openai-compatible`, `--base-url` is `https` on any host, or `http` on this computer only
  (`127.0.0.1` or `localhost`, any port). Ollama's default is `http://127.0.0.1:11434`;
  `openai-compatible` needs `--base-url`. For `ollama`, give the server's root, without `/v1`
  (`http://127.0.0.1:11434`); `openai-compatible` takes the root or the root with `/v1`
  (`http://127.0.0.1:8080` or `http://127.0.0.1:8080/v1`): both work.
- **The plan, then the yes.** The first run sends no code and no key: for `ollama` it only asks
  the server, with no key, which models it has and the model's context length (the model's name
  is all that goes with it). It prints the plan: the processes, the provider and the address, the
  key's variable, each file sent with its size, the tokens and the cost, for `ollama` the context
  it is asked for, and the plan's hash. It writes every request exactly as it would be sent,
  masked, to the plan file it names (`scan/<name>.plan.txt`, or `drafts/<name>.plan.txt` for
  `card draft`), with `ollama` its context and the one resend; the plan's hash is that file's
  SHA-256. To send exactly that plan, run the same command again with
  `--yes --plan <hash>`. If anything changed since, it sends no code and prints the new plan.
- **The time limit.** `--model-timeout <seconds>`: 120 for `anthropic` and `openai`, 600 for
  `ollama` and `openai-compatible` unless given. A request not answered in time is asked once
  more.
- **The context (ollama).** Ollama keeps a context of 4,096 tokens unless it is asked for
  another, and cuts a longer request without saying so. So the tool asks for a context long
  enough for each request and its answer (`num_ctx`), one for the run, decided before the preview
  from the model's context length. The plan file states it for each request, with the one resend
  at twice it for a request ollama cuts at half that context; after the yes, exactly that is
  sent. A process too long for the model is not sent (the plan file says so): its
  `read_error` is `context_too_small`. An answer ollama gave after cutting a request is not
  kept: `prompt_cut`. The tool sees a cut when ollama's count of the prompt reaches half the
  context asked for, or falls under 70% of the tool's estimate (85% when ollama did not give the
  model's context length, as the model may then keep less than it was asked for; a text in
  another alphabet that the model counts in far fewer tokens may then be taken for a cut).
  Neither means a larger model would do better: give `--model` one with a
  longer context (`ollama show <model>` prints it), or check that nothing between the tool and
  ollama drops `num_ctx`. When ollama did not give the model's context length, or a count of the
  prompt, the readings are kept and the warnings say so: `context_unchecked`,
  `prompt_uncounted`. `openai-compatible` has no way to ask for a context: Ollama's OpenAI
  API (`/v1`) keeps its own, so give an Ollama server as `--provider ollama`.

Every code and status of the steps that call a model:

| Code or status | Where | What it means, and what to do |
|---|---|---|
| `provider_missing`, `key_env_invalid`, `max_processes_zero` | exit 2 | No `--provider`, a `--key-env` naming the store's key, or `--max-processes 0`. Fix the command. |
| `yes_required` | exit 2 | The plan, printed and written to the plan file it names; no code and no key was sent. Read both, then run the same command again with `--yes --plan <hash>`. |
| `offline` | exit 1 | A step that calls a model, run with `--offline`. Leave `--offline` out. |
| `scan_name_taken` | exit 1 | Any `scan`: the scan file of this name holds another source's scan, as the reason names, with the old file's path. Nothing was cloned, read, sent or written. Another repository: run it again with `--name <another name>`. The same repository, moved or cloned again: remove the old scan file (or move it out of the audit folder), then run it again. |
| `scan_source_taken` | exit 1 | Any `scan`: another scan file holds this repository's scan under another name, as the reason names. Nothing was sent or written. Run it under that name, or remove that file first. |
| `model_key_missing` | exit 1 | The key's variable is not set. Set it. |
| `host_not_allowed`, `not_configured` | exit 1 | `--base-url` is not allowed or is missing, or the provider has no such model. The reason says what is allowed. Nothing was sent. |
| `model_not_found` | exit 1 | Ollama does not have the model. Run `ollama pull <model>` there. |
| `plan_changed` | exit 1 | Not the plan approved: no code and no key was sent. Read the new plan. |
| `model_reads_failed` | exit 1 | The model read none of the processes; the reason says why. No scan file was written. As a warning, it read some but not all. |
| `no_traces` | exit 1 | `card draft`: the process has no traces to draft from. |
| `llm_auth` | exit 1 | The server refused the key. Nothing more was sent. Check the variable the reason names. |
| `llm_rate_limited`, `llm_http`, `llm_transport`, `llm_timeout` | exit 1 | The server asked to slow down, gave an error, could not be reached, or did not answer within `--model-timeout`. |
| `llm_decode`, `llm_schema_invalid`, `llm_refused` | exit 1 | `card draft`: the answer could not be read or did not fit the card, twice, or the model declined. Try a larger model, or `--template`. `llm_decode` also comes from `scan --understand` and `card draft` with ollama when its list of models could not be read, before the plan: check `--base-url`. |
| `llm_context_too_small`, `llm_prompt_cut` | exit 1 | `card draft` with ollama: the samples and the answer need a longer context than the model has, so nothing was sent; or ollama cut the request to fit its context, so its answer was not kept. Give `--model` one with a longer context, or check that nothing drops `num_ctx`. |
| `read`, `not_read_by_a_model`, `answer_invalid`, `call_failed`, `over_the_cap` | `read_status` | For each process: read; no `--understand`; the answer failed the schema twice; the call failed; past `--max-processes`. |
| `auth`, `rate_limited`, `http`, `transport`, `timeout`, `refused`, `context_too_small`, `prompt_cut` | `read_error` | Why a process's call failed; `understanding.calls_failed` counts them. The last two are ollama's: the request did not fit the model's context and was not sent, or ollama cut it and its answer was not kept. |
| `readings_replaced` | warning | A scan without `--understand` replaced a file that held the model's readings: they were dropped. |
| `context_unchecked`, `prompt_uncounted` | warning | Ollama did not give the model's context length, or a count of the prompt, so a cut could not be fully checked. The readings, or the card draft, are kept; `card draft` gives these in `result.warnings`. |

**If your app records no traces yet,** the audit still starts, from the code:

1. Make an audit folder with `cledion-audit init`, and scan your code (above).
2. Run `cledion-audit map`, then `cledion-audit report`. They name each process the scan found,
   as found by the scan and not measured yet, and say what the scan found.
3. Put a tracer in each process, as the scan's result says: the capture recipe in
   [`capture/`](../capture/README.md), with the guide the scan names for each library your app
   uses (see "Which tracer" above), records your app's AI calls with standard OpenTelemetry into
   files on your own storage. Recording starts the day it is switched on; earlier calls are not
   captured. Do not count on it for a library no guide covers yet.
4. Run your app as usual, so its calls are recorded.
5. In the same audit folder, name the sources ([Connecting traces](#connecting-traces)): the
   capture folder as an `otel` source, and for the cloud providers' own logging (`clouds.md`)
   the folder their logs are exported to as a `bedrock` or `vertex` source. Then run
   `cledion-audit read`, `map`, `money` and `report`. If `init` set `--window-end`, the window
   ends there and leaves out the traces recorded since: first set `window_end` in `audit.toml` to
   a later time, or remove the line so the window ends now, or make a new audit folder.

**How you know you have no traces yet.** Run `probe`, then `read` (steps 3 and 4 of
[A real audit](#a-real-audit-step-by-step)). `probe` counts 0 calls, and `read` refuses (exit 1).
For a source folder that holds no trace file yet:

```text
$ cledion-audit probe --dir <audit-folder> --offline
source 1 (otel): 0 calls in 0 files
  input      0 of 0; to fill it: turn on message content capture as capture/guides/ in the kit's repository says: (...)
  ...
$ cledion-audit read --dir <audit-folder> --offline
read: source 1 (otel): refused: no_files
cledion-audit read: no_files: source 1 (otel): no .json, .jsonl or .ndjson files there, gzipped or not
```

For a folder whose files hold no call yet (`0 calls in 1 files` from `probe`), `read` refuses
with `no_calls`:

```text
cledion-audit read: no_calls: source 1 (otel): the files hold no model calls this source writes
```

Both mean "no traces yet": run your app for a while with the capture on, then read again. A trace
service that holds no call since the window's start is refused with `no_calls` too: an empty
project, or keys that reach another project. An audit folder with no source at all gets
`no_sources` from `probe` and from `read`. When a file could not be read,
the refusal names it and says why (`1 skipped (<path>: a broken gzip stream)`), and so does
`read`'s line when other files were read: that is not "no traces yet" but a file to fix. A
source's `path` that does not exist or cannot be read is refused with `unreadable`, naming the
path and why (`<path> does not exist`, `<path> cannot be read: permission denied`); a subfolder
that cannot be read is named among what was skipped. A `path` that starts with `~` is read from
the home folder.

Files are read by their bytes, not their names: gzip is told by its first bytes (any `.gz` file
is read), a UTF-8 byte order mark is passed over, and UTF-16 with its byte order mark is read.
zstd, the only compression the OpenTelemetry collector's file exporter offers, is not read yet: a
`.zst` file is named as skipped, so turn the exporter's compression off. Folders more than 32
deep are not entered, and `read` counts them. One file may hold 512 MB
uncompressed: a larger one refuses the read with `file_too_large`, naming the file and its size,
and `probe` names it too; when no other file holds a call, `probe` gives no switch to turn on,
since the fields were not read, not found missing. A link inside the source's folder
is not followed, so nothing outside the folder is read; `read` counts the links it passed over.
A call's start time is read in the unit its size tells (seconds, milliseconds, microseconds or the
nanoseconds OpenTelemetry names); `read` counts the calls stamped in another unit than
nanoseconds, the calls left out for want of a usable start time or span id, and the calls dated
after the window's end, which are stored and kept out of the window until their time.

A `read` again of a file source passes over each file that is as the source's last complete read
found it: the same path, size, modified time and content (its SHA-256), read by the same version
with the same privacy and content settings. Its calls are stored already, so reading it again would
add nothing; `read`'s line counts these files (`3 files unchanged since the last read, passed
over`). A file that changed, a new file, and a file that could not be read last time are read. A
read stopped part way (Ctrl-C, an error) records nothing of its files, so the next one reads
them again. A consent withdrawn deletes the source's calls and what its reads found of its files,
so once it is given again the next `read` reads every file.

### How large a read can be

A read of a file source holds all of its files' documents, then all of its calls, in memory before
it stores them: up to about 20 KB a call of about 1 KB, so up to about 20 times the files' bytes
uncompressed (calls of about 1 KB with content need 17, short calls with none 20, long prompts far
less). Before it reads, `read` adds up the files it will read (not those passed over as unchanged)
at 20 times their bytes, an upper bound, and when that is more than the memory free, refuses the
source with `not_enough_memory`, naming both; `probe` says the same. Read the files in parts then:
move them into subfolders by time, each period's trace files and log files together, and name
each subfolder as a source of its own in `audit.toml`. Sources are read one after another, so each
needs only its own memory. A call's records are joined only within one source's read: a call whose
spans, log records or two tracers' records fall into two parts is read in each part apart (counted
twice, or without its content), so keep each period's files together and split where no call runs.
The capture recipe's folder is flat: its trace and log files rotate apart, so move both into each
part. The free memory is Linux's `MemAvailable` or Windows' available physical memory; on macOS it
is not checked yet, so go by the 20 KB rule.

Measured on a Linux machine with 32 cores and 64 GB of memory, release build, synthetic
OpenTelemetry calls of about 1 KB each in one file:

| Calls | Folder | First `read` | Peak memory | `read` again, no file changed |
|---|---|---|---|---|
| 100,000 | 101 MB | 30 s | 1.7 GB | 2.1 s, 0.1 GB |

That is about 17 KB a call (300,000 such calls peaked at 5.1 GB); short calls with no content
need about 20 KB. A million calls would
need up to about 20 GB: on most computers, read a folder that large in parts.

The 2.1 s for a read again holds with a warm file cache, the files and the store read just
before. Cold, after a restart, the same read again took 19 s at 100,000 calls and 3.5 minutes at
1,000,000 on a cloud machine's disk, and `map`, `money` and `report` took about as long, as each
reads the whole store from disk.

## What it reads, and what leaves the computer

**What it reads.** Only the sources named in the audit folder's settings file, `audit.toml`, and
only those a person has allowed with `consent = true`. A source is either a folder of exported
trace files or a trace service the company uses (Langfuse, LangSmith or Datadog).

**What it keeps.** Before anything is stored, the tool removes secrets, at every privacy setting:
every format of gitleaks' default rules (cloud and service keys, tokens, private keys), the keys
of AI and developer services (OpenAI, Anthropic, Hugging Face, LangSmith, Langfuse, Groq, xAI,
Replicate, Stripe, GitLab, npm, SendGrid and others), passwords (also written `Passwort:`,
`contraseña:` and the like), connection strings, the password or token in a URL, key-like query
parameters (`?token=`, `&sig=`), and a random-looking value after a word such as key, token,
secret or signature on the same line, or in the next item of a list (`["--token", "<value>"]`,
`{"name": "X-Api-Key", "value": "<value>"}`). A value after a password or token word and a
joining word ("The admin password is …", "Das Passwort lautet …", "le mot de passe est …", "la
contraseña es …", "the token is …") is removed whatever it looks like, a plain word, a short one
or a number, unless it is one of a short list of words that say how a password is rather than
what it is ("The password is incorrect", "Das Passwort ist falsch", "the token is valid", "la
contraseña es incorrecta"; `STATE_WORDS` in `crates/cledion-redact/src/named.rs`), or the words
before the joining word make the sentence about a limit, a type or a count ("The token limit is
4096"); a value typed in after such a word ("the password is now …") is removed too. Right after
a password word, with no joining word, a value is removed when it reads as a password. A value
given to a name with a password, token or secret word in it (`db_pass = "…"`, `pw: …`,
`mot_de_passe = "…"`, `passwort_de: …`, `api_token = "…"`, `app_secret = '…'`) is removed
whatever it looks like; a number written bare, a boolean, `None`, a call, a template or a lookup
there is no value given (`token_count = 12`, `pwd = os.getcwd()`, `pw = None`), nor is a name that
only describes one (`password_min_length`, `token_type`, `secret_name`, `eos_token`), nor a
`token` beside a model's log-probability (`{"token": "Hello", "logprob": -0.31}`). In code, a
bare name after the sign is a name the code refers to (`password = settings.db_password`). So a
password stays when its label is on another line, or when it is itself one of the listed words.
The same rules run
again before a test set is frozen, before `outbox` shows a sample, on every request `card draft`
and `scan --understand`
send, on the card and the reading a model sends back (at the audit's privacy level), and on the
measuring job's answers as `answers import` stores them. The copy of the job's answers it keeps
in `answers/`, and the copy `verdict` makes in `verdicts/<process>/exchange-<id>/`, stay exactly
as the job wrote them (the job's hash binds them) until `close`, which removes both; the verdict
keeps their hash. A random value with no known shape and no such word on its line is not found:
keep such values out of prompts. These rules cost time: on a release build reading 10,000 calls
(three runs each way), `read` takes about 34 % longer than without them, and about twice as long
when every call holds a key-like word. With the default privacy setting the tool also removes
email addresses and phone numbers. What remains is kept encrypted in the folder's store,
`store.db`. The key to the store is the folder's `key` file. The folder is made readable by its
owner only.

**What reaches the network.** Nothing, when you add `--offline` to a command. Without it, three
kinds of step make network calls:

- `read`, for a trace service source: it pulls the traces from the company's own service, with
  the keys the company gives it.
- A model provider's calls. `card draft` with a model (`--provider`) sends a few redacted sample
  calls to the model provider you name, and, as `scan --understand` below, only the plan a
  person approved, its request written first, masked, to `drafts/<name>.plan.txt`, with the
  one more request it sends if the answer cannot be read; with `--template` instead, no model
  is asked. `scan --understand` sends each
  process's capped, masked slice of code to the company's own model (a value written in the code
  is masked; a name the code refers to, as in `api_key=key`, is kept as written), and only the
  plan a person approved: a first run prints the plan (the processes, the provider and the
  address the requests go to, the key's variable, the tokens, the cost and each file sent) with
  its hash, writes the provider, the model, the address, the key's variable and every request
  exactly as it would be sent, masked, to `scan/<name>.plan.txt` for the person to read, and
  sends no code and no key (for ollama it only asks the server, with no key, which models it
  has and the model's context length). The hash is the SHA-256 of that file. The run that sends
  is given `--yes --plan <hash>`, and sends no code if the plan changed since. `close` removes the
  file, and `card draft`'s too.
- `scan --git <url>`: it clones the company's repository from its git host, with the system git,
  into `repos/` in the audit folder. The clone is a plain copy of the code, neither redacted nor
  encrypted, and stays there until `close` removes it. A later scan of it, with `--add` say, takes
  `--git <url>` again, and the same `--name` if the first had one: it clones again.

With `--offline`, `scan --git <url>` and `scan --understand --provider <p>` refuse with the code
`offline` (exit 1).

**What is meant to leave.** Only the frozen test sets under `testsets/`, and only if the company
decides to send them to the measuring job. The tool never uploads them; a person moves them. Each
case in a test set holds its input and its reference answer (the answer the company's live
system gave), so both leave with the set. Before anything leaves, run `cledion-audit outbox`: it
lists every file that would leave, with its size and SHA-256 hash, and previews three cases of
each test set: their start only, cut at 240 characters and marked ` [...]`. The plain output shows
each preview's input on one line, a line break written as `\n`; `--json` shows its input and its
reference as they are. To read every case in full
before approving, open the files the outbox lists (`cases.jsonl`, one case per line, and
`manifest.json`) in a text editor.

**What never leaves.** The store, the key, `audit.toml`, the map, the money file and the drafts.
`close` overwrites and deletes the store, the key and the measuring job's answers in clear,
deletes the rest of these, and writes a record of what it deleted.

Keep the audit folder out of synced folders (OneDrive, Dropbox, iCloud Drive and the like): a
sync client would copy the store and the key to another computer.

## Requirements and install

<!-- Release download: a prebuilt download of cledion-audit will be described here. Until then, build it from source as below. -->

Today the tool is built from source. Each release is built and tested on Linux and on Windows
before it is published; the steps for macOS below have not been tried on a Mac.

### What every system needs

- A copy of this repository.
- Rust, installed with [rustup](https://rustup.rs). The file `kit/rust-toolchain.toml` names the
  Rust version (1.100.1). The first build **downloads**: rustup downloads that Rust version, and
  cargo downloads the crates (the libraries the tool is built from) that `kit/Cargo.lock` names.
  Later builds reuse them. rustup puts `cargo` in `.cargo/bin` in your home folder and adds that
  folder to the `PATH` of new terminals only: after installing it, open a new terminal, or in a
  POSIX shell run `. "$HOME/.cargo/env"`, before `cargo build`.

### Linux

The build needs a C compiler and its linker (`cc`). The encrypted store (SQLCipher) and the
network calls use OpenSSL. Install the compiler, OpenSSL's headers and `pkg-config` (on Debian or
Ubuntu: the packages `build-essential`, `libssl-dev` and `pkg-config`). Then:

```sh
cd <repository>/kit
cargo build --release --locked -p cledion-kit --bin cledion-audit
export PATH="<repository>/kit/target/release:$PATH"
cledion-audit --version
```

It prints `cledion-audit 0.1.3`.

### Windows

Install these first, in this order:

1. Git for Windows, from <https://git-scm.com/downloads>.
2. The Build Tools for Visual Studio, with the workload "Desktop development with C++", from
   <https://visualstudio.microsoft.com/visual-cpp-build-tools/>. Choose the Build Tools, not
   Visual Studio Community. When the build tools are missing, rustup's installer
   (`rustup-init.exe`) offers to install them through the Visual Studio Community installer
   (its option 1, "free for individuals, academic uses, and open source"), whose licence may not
   suit a company.
3. rustup, from <https://rustup.rs>. With the Build Tools in place, it does not ask about them.

To check that the C++ build tools are there before you build, in PowerShell:

```powershell
& "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property displayName
```

It prints the name of each installation that has them, such as `Visual Studio Build Tools 2022`.
If it prints nothing, or PowerShell cannot find `vswhere.exe`, they are missing: install them
before you build. rustup does not stop for them. Run with `-y`, so that it asks nothing,
`rustup-init.exe` only warns `installing msvc toolchain without its prerequisites` and installs
Rust anyway, and the build then stops at ``error: linker `link.exe` not found``.

A PowerShell window finds a program only if the window was opened after the program was
installed. After installing Git or rustup, open a new PowerShell window before you run `git` or
`cargo`.

The encrypted store needs OpenSSL's crypto library: the steps below build it with vcpkg
(Microsoft's C and C++ library manager) at a fixed release, as a static library, so the finished
`cledion-audit.exe` needs no OpenSSL file beside it. They **download** vcpkg and the OpenSSL
source. The network calls use Windows' own TLS.

In PowerShell (for Git Bash, see [Windows, in Git Bash](#windows-in-git-bash)):

```powershell
$vcpkg = "$HOME\vcpkg"
git init -q $vcpkg
git -C $vcpkg fetch -q --depth 1 https://github.com/microsoft/vcpkg.git 9eec002df1cd109f8f104cd966a763daf9751489
git -C $vcpkg checkout -q FETCH_HEAD
& "$vcpkg\bootstrap-vcpkg.bat" -disableMetrics
& "$vcpkg\vcpkg.exe" install --disable-metrics --classic "openssl:x64-windows-static-md"
```

The commit is vcpkg's release 2026.10.16. Then, in the same PowerShell window (the two variables
last only as long as the window):

```powershell
$env:OPENSSL_DIR = "$vcpkg\installed\x64-windows-static-md"
$env:RUSTFLAGS = "-C link-arg=crypt32.lib -C link-arg=user32.lib -C link-arg=ws2_32.lib -C link-arg=advapi32.lib"
cd <repository>\kit
cargo build --release --locked -p cledion-kit --bin cledion-audit
$env:Path = "<repository>\kit\target\release;$env:Path"
cledion-audit --version
```

`OPENSSL_DIR` tells the build where OpenSSL is; without it the build stops and asks for it.
`RUSTFLAGS` adds the Windows libraries OpenSSL calls. The program is
`kit\target\release\cledion-audit.exe`. It needs Microsoft's Visual C++ 2015-2022 runtime, which
the build tools install; another computer may need the "Visual C++ Redistributable" from
Microsoft.

### Windows, in Git Bash

The same build, in a Git Bash window opened after the three installs above:

```sh
vcpkg="$HOME/vcpkg"
git init -q "$vcpkg"
git -C "$vcpkg" fetch -q --depth 1 https://github.com/microsoft/vcpkg.git 9eec002df1cd109f8f104cd966a763daf9751489
git -C "$vcpkg" checkout -q FETCH_HEAD
"$vcpkg/bootstrap-vcpkg.bat" -disableMetrics
"$vcpkg/vcpkg.exe" install --disable-metrics --classic "openssl:x64-windows-static-md"
export OPENSSL_DIR="$vcpkg/installed/x64-windows-static-md"
export RUSTFLAGS="-C link-arg=crypt32.lib -C link-arg=user32.lib -C link-arg=ws2_32.lib -C link-arg=advapi32.lib"
cd <repository>/kit
cargo build --release --locked -p cledion-kit --bin cledion-audit
export PATH="$PWD/target/release:$PATH"
cledion-audit --version
```

The two variables last as long as the window. In Git Bash, `$HOME` and `$PWD` are paths such as
`/c/Users/...`. Git Bash turns such a path into `C:\Users\...` when it starts a Windows program
such as `cargo`, in the program's arguments and its variables, so these lines work as they are.
It cannot do that for a path written into a file. In `audit.toml`, write a path as `C:/...`, the
form `pwd -W` gives, as the quick start below does. If `probe` or `read` says a source cannot be
read (`unreadable`) because a path such as `\\?\C:\c\Users\...` does not exist, that is the cause:
the message goes on with the path as `audit.toml` holds it (`/c/Users/...`) and the form to write
there instead (`c:/Users/...`).

### macOS

On macOS the encrypted store uses Apple's own crypto library and the network calls Apple's own
TLS, so OpenSSL is not needed. Install Apple's command-line developer tools
(`xcode-select --install`) and rustup, then build as on Linux. Nobody has built the kit on a Mac
yet.

### Building without the internet

Every build after the first can run offline: add `--offline` to `cargo build`. That needs the
Rust version of `kit/rust-toolchain.toml` installed already, and every crate already downloaded.
To download the crates ahead, run `cargo fetch --locked` in `kit/` once on a computer that may
download.

### If the build fails

Find the first `error` in the build's output.

- **`cargo: command not found`**, or in PowerShell **`The term 'cargo' is not recognized`**,
  right after installing rustup (and the same for `git` after installing Git): the terminal was
  opened before the install. Open a new one. In a POSIX shell, `. "$HOME/.cargo/env"` also puts
  `cargo` on the `PATH`.
- **``error: linker `cc` not found``** (Linux): there is no C compiler. Install it, on Debian or
  Ubuntu with the package `build-essential`, then build again.
- **``Could not find directory of OpenSSL installation, and this `-sys` crate cannot proceed
  without this knowledge``**, from `openssl-sys`:
  - on Linux, OpenSSL's headers or `pkg-config` are missing: install the packages `libssl-dev`
    and `pkg-config` (Debian, Ubuntu). When `pkg-config` is the one missing, the message also
    says that `pkg-config` could not be found;
  - on Windows, `OPENSSL_DIR` is not set in the window that runs `cargo build`: run vcpkg's
    steps, then set `OPENSSL_DIR` and `RUSTFLAGS` in that same window, as in
    [Windows](#windows) or [Windows, in Git Bash](#windows-in-git-bash).
- **``error: linker `link.exe` not found``** (Windows): the Build Tools for Visual Studio with
  "Desktop development with C++" are missing. Install them ([Windows](#windows)), then open a new
  window and build again.

Build from a release tag, and never change the source or `Cargo.lock` to make it build.

## Quick start on the synthetic traces

The repository holds synthetic traces made for testing: 505 invented calls of three invented
processes, as OpenTelemetry, Amazon Bedrock and Vertex AI exports, in
`kit/crates/cledion-kit/tests/fixtures/traces`. Nothing in them is real. The calls end on
29 November 2026, so the audit's window is set to end on 30 November 2026. Only one of the three
processes has enough calls for a test set.

The commands below are for a POSIX shell (bash or zsh on Linux or macOS, or Git Bash on Windows).
[On Windows in PowerShell](#the-quick-start-in-powershell) has the same steps with PowerShell's
own commands.

First, from the repository's `kit` folder, note where the traces are, and put the built tool on
the `PATH` of this shell:

```sh
cd <repository>/kit
TRACES="$PWD/crates/cledion-kit/tests/fixtures/traces"
export PATH="$PWD/target/release:$PATH"
```

In Git Bash on Windows, `$PWD` is a path such as `/c/Users/...`, which the Windows program cannot
open once it is in `audit.toml`. There, set `TRACES` with `pwd -W`, which gives `C:/Users/...`:

```sh
TRACES="$(pwd -W)/crates/cledion-kit/tests/fixtures/traces"
```

Then run these eight commands.

**1. Make the audit folder.**

```sh
cledion-audit init ~/quick-audit --name "Synthetic audit" --window-end 2026-11-30T00:00:00Z
```

```text
audit folder made: audit.toml, key, store.db
key: in the key file; the folder is owner-only
content: redacted (redacted prompt and answer content is stored, encrypted)
next: add each source to audit.toml (see its header), then cledion-audit read
```

**2. Name the three sources and give consent.** This adds three `[[source]]` blocks to the end of
`audit.toml`. In a real audit a person gives consent; here the traces are synthetic.

```sh
cat >> ~/quick-audit/audit.toml <<EOF

[[source]]
kind = "otel"
path = "$TRACES/otel"
consent = true

[[source]]
kind = "bedrock"
path = "$TRACES/bedrock"
consent = true

[[source]]
kind = "vertex"
path = "$TRACES/vertex"
consent = true
EOF
```

It prints nothing.

**3. Look at what each source holds.**

```sh
cledion-audit probe --dir ~/quick-audit --offline
```

```text
source 1 (otel): 435 calls in 1 files
  input      428 of 435; to fill it: turn on message content capture as capture/guides/ in the kit's repository says: (...)
  ...
source 3 (vertex): 34 calls in 1 files
  ...
  sessions   0 of 34; to fill it: set labels session_id and user_id on each request (for Claude, metadata.user_id also names the user); stored only as keyed hashes
```

**4. Read the traces into the store.**

```sh
cledion-audit read --dir ~/quick-audit --offline
```

```text
source 1 (otel): 435 calls in 1 files, 435 new
source 2 (bedrock): 36 calls in 34 files, 36 new
source 3 (vertex): 34 calls in 1 files, 34 new
store: 505 calls of 3 processes in the 30-day window
content: redacted (redacted prompt and answer content is stored, encrypted)
```

Progress lines starting with `read:` also appear, on the error stream. Reading again stores
nothing twice (`0 new`). From an `otel` source, a later read fills in what a stored call lacked
and the same call now carries, such as the counts and content of an outer span written after its
inner one; it changes no stored value, and the call is not counted as new. The other way round
is not caught: a call whose two nested tracers write apart, read when only its outer span is
written, is counted twice once its inner span is read. Read once the app has stopped.

**5. Make the map.**

```sh
cledion-audit map --dir ~/quick-audit --offline
```

```text
3 processes, 505 calls in 30 days; written map/map.json and map/map.html
calls observed from 9 Nov 2026 to 29 Nov 2026 (20.5 days): every rate a day and cost a month is over those days
  name:doc-type-classify  21.2 calls a day  $23.67 a month (730 hours; 9 of 435 calls unpriced)  card: none  outcome: unlikely to pay (estimated)
  prompt:ticket-fields  1.8 calls a day  $0.03 a month (730 hours)  card: none  outcome: out of scope (too few cases)
  template:6ef8c350b0b2  1.7 calls a day  $0.02 a month (730 hours)  card: none  outcome: out of scope (too few cases)
No process is worth measuring on this estimate.
```

Open `~/quick-audit/map/map.html` in a browser to see the same table with the flags and the
ranking. A month is 730 hours everywhere ([Settings](#settings-in-plain-words), "Months").

**6. Price the measurable processes.**

```sh
cledion-audit money --dir ~/quick-audit --offline
```

```text
1 process priced with the defaults bundled (sha256 c7ed6cecdee0); written map/money.json
the figure covers only the calls read from traces: a process that records none is not in it
  name:doc-type-classify  unlikely to pay  saving a month (730 hours) -$2396.14 / -$1971.94 / -$1759.72 (low / expected / high), 1 GPU(s) expected; if quality holds; 9 of 435 calls unpriced, not in today's cost
  prompt:ticket-fields  not priced: out_of_scope (too_few_cases)
  template:6ef8c350b0b2  not priced: out_of_scope (too_few_cases)
the bar: a process is worth measuring when its expected saving a month is at least the larger of $250.00 and 10% of today's cost a month, if quality holds
too few cases: a process is measured from at least 300 usable cases in the window, calls whose input and answer are both recorded
```

A negative saving means the small model on the company's own GPU would cost more a month than
today's calls. A `not priced` line names a process `money` did not price, with the map's reason.
The second line says what the figure leaves out. In an audit folder that holds a scan, it says
instead to put a tracer in each process the scan lists.
`money` takes these figures from the map, which `map` made with the money model's bundled
defaults, or with `money-defaults.json` in the audit folder if you put one there before `map`.

**7. Write the report.**

```sh
cledion-audit report --dir ~/quick-audit --offline
```

```text
3 AI processes were found in the 30 days to 30 Nov 2026: $24 a month (730 hours) at the rate of the calls observed from 9 Nov 2026 to 29 Nov 2026 (20.5 days), a partial cost: it counts only the calls with a known price; 9 of 505 calls have no known price and add nothing.
No provider's bill was checked, so the share of the bill these processes explain is not known.
Outcomes: 1 unlikely to pay, 2 out of scope; none was measured on the company's own cases, 1 is the map's estimate.
No process is worth measuring on this estimate.
An estimated saving holds only if the candidate model's quality holds on the company's own cases.
written report/report.json, report/report.html, report/report.pdf
```

"$24" counts only the calls whose price is known, as the map's $23.67, $0.03 and $0.02 do: the
9 unpriced calls failed and record no output tokens, so they add nothing, and nothing prices them
at the average of the others. Open `~/quick-audit/report/report.html` or `report.pdf`.

**8. Close the audit.**

```sh
cledion-audit close --dir ~/quick-audit --yes --offline
```

```text
deleted 6 files (the store and the key overwritten first); kept 3 files; all verified: true
written deletion-record.json, sha256 <hash>
```

The folder now holds the report and `deletion-record.json`. Delete `~/quick-audit` when you are
done with it.

The quick start skips the process card, the test set and the outbox. The next section has every
step.

### The quick start in PowerShell

The same eight steps in Windows PowerShell. `audit.toml` is a TOML file: inside a double-quoted
TOML string a backslash starts an escape, so a Windows path such as `"C:\traces\otel"` breaks the
file. Write paths with forward slashes (`"C:/traces/otel"`), or in single quotes, where a
backslash is just a backslash (`'C:\traces\otel'`). The commands below turn the backslashes into
forward slashes. Keep the paths to plain letters, digits and the usual punctuation: `Add-Content`
writes the file in the system's code page.

```powershell
cd <repository>\kit
$TRACES = (Resolve-Path crates\cledion-kit\tests\fixtures\traces).Path -replace '\\', '/'
cledion-audit init "$HOME\quick-audit" --name "Synthetic audit" --window-end 2026-11-30T00:00:00Z
Add-Content -Encoding ascii -Path "$HOME\quick-audit\audit.toml" -Value @"

[[source]]
kind = "otel"
path = "$TRACES/otel"
consent = true

[[source]]
kind = "bedrock"
path = "$TRACES/bedrock"
consent = true

[[source]]
kind = "vertex"
path = "$TRACES/vertex"
consent = true
"@
cledion-audit probe --dir "$HOME\quick-audit" --offline
cledion-audit read --dir "$HOME\quick-audit" --offline
cledion-audit map --dir "$HOME\quick-audit" --offline
cledion-audit money --dir "$HOME\quick-audit" --offline
cledion-audit report --dir "$HOME\quick-audit" --offline
cledion-audit close --dir "$HOME\quick-audit" --yes --offline
```

Each prints what the POSIX steps above show. If `cledion-audit` is not found, add its folder to
the `PATH` of this window first (`$env:Path = "<repository>\kit\target\release;$env:Path"`), or run
it by its full path, `<repository>\kit\target\release\cledion-audit.exe`.

## A real audit, step by step

`<audit-folder>` is the audit's folder and `<process>` a process as the map names it (see
[Processes](#processes) below). "Person" means someone at the company with the authority for that
decision. The tool never asks for input; each decision is made before the command is run.
[AGENTS.md](AGENTS.md) numbers its steps the same way.

| # | Step | Command | Who decides | What it writes |
|---|---|---|---|---|
| 1 | Make the folder | `cledion-audit init <audit-folder> --name "<audit name>"` | A person chooses the name, the window and the settings ([Settings](#settings-in-plain-words)) | `audit.toml`, `key`, `store.db` |
| 2 | Scan the code, then name the sources | `cledion-audit scan <repository> --dir <audit-folder> --offline` ([Reading your repository's code](#traces-and-what-to-do-if-you-have-none-yet)); then, if the company has traces, edit `<audit-folder>/audit.toml` ([Connecting traces](#connecting-traces)) | A person allows reading the code, and gives consent for each source (`consent = true`) | `scan/<name>.json.sealed`; `audit.toml` |
| 3 | Probe: look before reading | `cledion-audit probe --dir <audit-folder> --offline` | The tool | nothing |
| 4 | Read | `cledion-audit read --dir <audit-folder> --offline` (without `--offline` for a trace service) | The tool | the store |
| 5 | Map | `cledion-audit map --dir <audit-folder> --offline` | The tool | `map/map.json`, `map/map.html`; it removes `map/money.json` |
| 6 | Money | `cledion-audit money --dir <audit-folder> --offline` | The tool | `map/money.json` |
| 7 | Card: draft | `cledion-audit card draft --dir <audit-folder> --process <process> --template --offline` | The tool writes a blank card | `drafts/<name>.card.json` |
| 8 | Card: fill and confirm | edit the draft, then `cledion-audit card confirm --dir <audit-folder> --process <process> --file <audit-folder>/drafts/<name>.card.json --offline` | A person fills the card and approves it | `cards/<name>.json` |
| 9 | Freeze a test set | `cledion-audit freeze --dir <audit-folder> --process <process> --offline` | The tool | `testsets/<name>/<label>-test-set-v<N>/` |
| 10 | Outbox: check what would leave | `cledion-audit outbox --dir <audit-folder> --offline` | A person approves before any file leaves | nothing |
| 11 | Measure, then import the answers | the measuring job, outside this tool; then `cledion-audit answers import --dir <audit-folder> --process <process> --from <predictions-folder> --offline` | The company runs the job; the tool imports | `answers/<name>/` |
| 12 | Settle disagreements | `cledion-audit settle queue ...` and `cledion-audit settle import ...`, or the review page | Two people answer the cases | `settle/`, then `labels/<name>/` |
| 13 | Verdict | `cledion-audit verdict --dir <audit-folder> --process <process> --margin <margin> --bar <bar> --offline` | A person gives the margin and the bar | `verdicts/<name>/` |
| 14 | Report | `cledion-audit report --dir <audit-folder> --offline` | The tool | `report/report.json`, `.html`, `.pdf` |
| 15 | Close | `cledion-audit close --dir <audit-folder> --yes --offline` | A person says yes: this deletes the store for good | `deletion-record.json` |

Which steps to run:

- **Every audit** starts with steps 1 and 2: the scan of the company's code comes first, and
  traces are not needed to start.
- **No traces yet:** steps 1 and 2 (the scan), then 5 and 14: the map and the report name each
  process the scan found, as found by the scan and not measured yet. Then put a tracer in each
  process, and once traces are recorded go on from step 3 in the same folder; run step 15 only
  when the audit is done.
- **Estimates only:** steps 1 to 6, then 14 and 15. If the company may measure later, run steps
  7 to 10 for the test sets it will need, and do not run step 15 until it has measured: `close`
  removes `audit.toml`, the key and the store, so `answers import`, `settle` and `verdict` cannot
  run in the folder after it.
- **Measured:** every step.
- **With `content = "none"`** ([Settings](#settings-in-plain-words)): steps 1 to 6, then 14 and
  15. `freeze`, `outbox` and the measured steps refuse with `content_not_stored`, and every
  process is mapped only, so `money` refuses with `money_nothing_to_price`: go on to the report.

**Running `map` and `money` again.** `map` records the money defaults it used and the last
`read`, and removes `map/money.json`, whose figures came from the map it replaces. `money` takes
its figures from the map as it is now. So:

- after the money defaults change (`money-defaults.json` in the folder edited, added or removed),
  or after another `read`, `money` and `report` refuse with `map_file_mismatch`: run `map`, then
  `money`, then `report`;
- after `map` runs again, run `money` again before `report`;
- a `map/money.json` that was not made from this map (one copied back from an earlier run, say)
  makes `report` refuse with `money_file_mismatch`: run `map`, then `money`, then `report`.

`<name>` in file names is the process's label followed by a hash, for example
`doc-type-classify-550a1ea1612ffa76bb0ec821adf5bf9f`. Each command prints the exact file it wrote
(and gives it as `result.file` or `result.folder` with `--json`), so copy the name from there.

### Processes

The map names each process by a key and a label. The key's first part says where the process's
name came from in the traces, so it depends on the source: for example
`name:doc-type-classify`, `prompt:ticket-fields` or `template:6ef8c350b0b2`. `--process` takes the
key or the label. Put a label with spaces in quotes: `--process "Unnamed prompt 6ef8c3"`. If two
processes share a label, the tool refuses with `process_ambiguous`: give the key.

Before the card is filled, the tool shows a process's numbers offline (the map: calls a day, cost,
models, latency, errors), but no sample call. To see sample calls, either draft the card with a
model (it reads a few redacted samples, over the network), or look at the source's own records.

### The map and its estimate

`map` writes, for each process, its calls a day, cost a month, models, latency, errors and
repeated inputs, and:

- **flags:** what the traces show could be cheaper or better today (repeated requests, errors and
  retries, a long shared prefix, a top-tier model on a short output, a source that deletes its
  traces soon), each with its evidence;
- **the ranking:** each process is either measurable, with an estimated outcome, or mapped only,
  with its reasons (for example `too_few_cases`, `free_text_output` or `output_not_recorded`). A
  process is measurable from 300 usable cases in the window (calls whose input and answer are
  both recorded): fewer is `too_few_cases`, so trace it for longer.

A cost counts only the calls with a known price, from the source or from the price list by the
model and its token counts. The list finds a model by its name without what clouds add to it: a
provider path or region, a version (`-v1:0`, `@001`, `-001`), a release date (`-20261101`,
`-2026-11-01`, and Mistral's `-2512`) or `-latest`, so `gpt-4o-mini-2024-07-18` is priced as
`gpt-4o-mini`. A dated id takes a price only when it belongs to that price's generation. Each
Mistral name the list prices names the dates of its generation (`generation_dates`), so
`mistral-small-2603` (Mistral Small 4) takes Mistral Small's price, while `mistral-large-2512`
(Mistral Large 3), `ministral-8b-2410` and `ministral-3b-2410` (the Ministral 8B and 3B of
October 2024, not Ministral 3) and an older dated Mistral Small have no price known: their calls
stay unpriced. `mistral-large-latest` is priced as Mistral Large 4, but no dated `mistral-large`
id is, since no source the list read names Large 4's date. The list holds some models of
Anthropic, OpenAI, Google, Mistral, Groq, Together AI and Cohere: only the ones it names, so a
model of these providers it does not name stays unpriced. `kit/config/models/prices.json` gives each price's source and the day it was
read: most from the provider's own page; Anthropic's list rates from a model table, and
`claude-fable-5-2`, `gpt-5.6-terra` and `gpt-5.6-luna` from a planning table of Nov 2026, both
named there. Cohere's current models publish no per-token price, so their calls stay unpriced; so
do the calls of a model several hosts price differently (gpt-oss, GLM, DeepSeek), since a trace
does not say which host served it. Input tokens read from a prompt cache are priced at the list's
cache read rate for that model (`cache_read_per_mtok_usd`), and where the list has none they add
nothing, so the cost is a floor. Tokens written to a cache are priced at its cache write rate
(`cache_write_per_mtok_usd`), and where the list has none at the model's input rate, as a
provider with no extra write charge (OpenAI) bills them. The rest of the input is priced at the
input rate. In OpenTelemetry traces, the tokens read from a cache are
`gen_ai.usage.cache_read.input_tokens`. The tokens written to one are
`gen_ai.usage.cache_write.input_tokens`, the name Anthropic's SDK and its official
instrumentation write, or `gen_ai.usage.cache_creation.input_tokens`. Each is also read with
`_input_tokens` in place of `.input_tokens`. A call left out of the counts (one whose process or model name is not plain text,
or whose token counts, cost or latency are out of
range, listed on the map's page) adds nothing to any cost either. A call without a known price
adds nothing, and is never priced at the average
of the others: a call that records no token counts (no `gen_ai.usage`, as some instrumentations
write a call that is not streamed, or a stream without usage) or only the input's (as a failed
call often does), a local model the price list leaves out on purpose (Ollama and the like), or a
model the list does not hold. `map` says how many calls of each process are unpriced (`unpriced_calls` in
its JSON), and its page gives the share priced. `money` says it again beside each process it
prices (`unpriced_calls` in its JSON), since the cost of today it compares with leaves those calls
out, and the report gives the same count.

The estimate reads only the traces and the money defaults, never a card. It never states a
quality figure and never says to move a process to another model. Each estimated outcome means:

| Outcome | What it means for you |
|---|---|
| `worth_measuring` | If quality holds, a small model on the company's own GPU would save at least the money model's bar a month: the larger of $250 and 10% of today's cost (the money defaults' `outcome`; `money` prints it). Measure it on the company's own cases to know. |
| `unlikely_to_pay` | Even if quality holds, the expected saving is below that bar (or negative). Measuring it is unlikely to change that. |
| `measure_to_know` | The money model has no estimate at this process's speed goal. Only a measurement tells. |
| out of scope | Mapped only: the process cannot be measured this way, for the reasons given. |

"If quality holds" means: the saving is real only if the small model answers as well as today's
model on the company's own cases, which only the measured path shows.

### The process card

The card says what the process does and how to judge it. `card draft --template` writes a blank
card as a JSON file; a person fills it. Keep every member the draft has and add none: a file with
a member removed or added at its top refuses with `card_file_invalid`. A file saved by Windows
PowerShell reads as well: UTF-8 with a byte-order mark (`Set-Content -Encoding utf8`) or UTF-16
(`Out-File`), for the card and every other JSON file you give the tool (the `--add` file, a settle
queue, `money-defaults.json`, a verdict or the measuring job's files). Running `card draft` again
while the draft file is there, or once the card is confirmed, refuses with `card_exists`, names
which one is there (the draft file, the confirmed card, or both), and leaves it as it is, before
any model is asked. `--replace` writes the draft again; drafted with a model, it also turns a
confirmed card back into a draft, to confirm again.

`card confirm` checks these, and refuses with `card_incomplete`, naming the ones missing:

| Field | What to write |
|---|---|
| `task` | What the process does, in one sentence. Must not be empty. |
| `error_cost` | What a wrong answer costs: `low`, `medium` or `high`. |
| `labelers` | Who at the company can tell a right answer: a job title, never a person's name. Must not be empty. |
| `data_rights` | Whether the company may use these calls for a test set: `allowed` or `restricted` (`unknown`, the draft's value, is refused). `freeze` refuses with `data_restricted` when it is `restricted`. |
| `output_fields` | The parts of the answer to check. Required only when `output_kind` is `json`; for `label`, `text` or `other`, `card confirm` accepts an empty list. |

`card confirm` checks nothing else about the fields' content.

The other fields:

- `input_kind` and `output_kind`: `text`, `json`, `label` (one value from a fixed set; it may hold
  spaces, such as `credit note`) or `other`.
- `users_are_subjects`: `true` when the people in the traces are the people the data is about (a
  customer chat, say). `freeze` then keeps each user's cases together: an older call of a person
  whose calls are in the test set is held back, not counted as free for training. The draft says
  `false`; a person sets it.
- `error_cost_note`, `data_rights_note`: a sentence each, if the person has more to say.
- `open_questions`: a list of sentences.
- `input_fields`, `output_fields` and `rules`, below.

**A field** (in `input_fields` or `output_fields`) has four members it must have, `name`,
`kind`, `required` and `description`. A field without `description` makes `card confirm` refuse
with `card_file_invalid`.

- `kind` is `text`, `name`, `number`, `date`, `boolean`, `choice`, `quote`, `list` or `object`.
- A `choice` field has no member for its allowed choices: write them in its `description`.
- For JSON answers, `name` is the member's name at the top of the answer. A field elsewhere also
  has `path`, a JSON Pointer to it (`"/order/total"`).
- A field inside a list of objects: give `path` the list and `item` the member inside each
  object, for example `{"name": "category", "kind": "choice", "required": true, "description":
  "...", "path": "/requirements", "item": "/category"}`. Add `"key": true` to the member that
  identifies an item. A `list` field with no `item` (`{"name": "requirements", "kind": "list",
  ...}`) is checked member by member: each member its items hold becomes a field of its own. A name
  such as `requirements[].category` is not a path: `card confirm` accepts it, but `freeze` then
  finds no such field in the answers and refuses with `test_set_no_output_fields`.

```json
  "output_fields": [
    {"name": "category", "kind": "choice", "required": true,
     "description": "The document's type: one of invoice, delivery_note, credit_note, reminder, order_confirmation"}
  ],
  "input_fields": [
    {"name": "document", "kind": "text", "required": true, "description": "The document's text"}
  ],
```

**A rule** (in `rules`) has `text`, the rule in one sentence, and `evidence`, a list of trace ids
that show it (it may be empty):

```json
  "rules": [
    {"text": "The answer is exactly one of the five types, in lower case", "evidence": []}
  ],
```

A filled card for the synthetic `doc-type-classify` process (the fields that changed from the
blank card):

```json
  "task": "Sort each incoming document into one of five types",
  "output_kind": "label",
  "output_fields": [
    {"name": "category", "kind": "choice", "required": true,
     "description": "The document's type: one of invoice, delivery_note, credit_note, reminder, order_confirmation"}
  ],
  "error_cost": "medium",
  "labelers": "document intake staff",
  "data_rights": "allowed",
```

With a model instead of `--template`, `card draft` drafts the card from a few redacted sample
calls. It needs the network, so leave out `--offline`:

```sh
cledion-audit card draft --dir <audit-folder> --process <process> --provider anthropic --model <model-name>
```

That first run sends no samples and no key (for `ollama` it only asks the server, with no key,
which models it has and the model's context length). It prints the plan: the provider and the
address the call goes to, the key's variable, how many samples, the tokens and the cost, for
`ollama` the context it is asked for, and the plan's hash. It writes the request exactly as it
would be sent, the samples in it masked, to `drafts/<name>.plan.txt` (its `<name>` the card
draft's, `drafts/<name>.card.json`: the process's label and the start of its key's SHA-256) for
the person to read, with `ollama` its context and the one resend. The file also states the one
more request the draft sends if the model's answer cannot be read as the card: the same request,
at the same context, with one fixed sentence, written out in the file, added to the end of its
user text. The plan's hash is that file's SHA-256. To send exactly that plan, run the same
command again with `--yes --plan <hash>`; if anything changed since (a sample, a setting or an
option), it sends no samples, writes the new plan to the same file and prints it. The run that
sends says the tokens and the
cost it used. When the model's answer cannot be read or does not fit the card, the draft sends
the request once more with a fixed text added that says so: the plan states that text and
that this second request may be sent, so read it there before the yes. `card_exists` comes before the plan, so no one approves a draft that is then
refused; `--replace` is part of the plan, so a yes to a plan without it does not send with it.

The provider is `anthropic`, `openai`, `ollama` or `openai-compatible`. The key is read from
the variable `--key-env <VARIABLE>` names, else from `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`.
`openai-compatible` reads `OPENAI_API_KEY` when it is set and sends no key when it is not.
`--base-url <address>` gives the address of an Ollama or OpenAI-compatible server: `https` on
any host, or `http` on this computer only (`127.0.0.1` or `localhost`, any port), with no user
name, password, query or fragment. Ollama's default is `http://127.0.0.1:11434`;
`openai-compatible` has none, so it needs `--base-url`. Give ollama the server's root, without
`/v1`; `openai-compatible` takes the root or the root with `/v1`. `anthropic` and `openai` send only to
their own address. A setting that cannot work is refused before anything is sent, and the
refusal says what is allowed. Ollama is asked first, with no key, whether it has the model and
how long a context the model has; if it has not the model, the refusal (`model_not_found`) gives
the `ollama pull` command to run.
`--model-timeout <seconds>` is how long the model may take to answer: 120 for `anthropic` and
`openai`, 600 for `ollama` and `openai-compatible` unless you give it. A model that does not
answer in time is asked once more; then the draft stops with `llm_timeout`. With `ollama`, the
plan states the context the draft asks for (`num_ctx`), long enough for the samples and the
answer, and the one resend at twice it. A model too short for them stops the draft with
`llm_context_too_small` at the preview, before anything is sent. An answer ollama gave
after cutting the samples is not kept: `llm_prompt_cut`. The repair request goes at the same
context, with the same resend, and is checked the same way: an answer to it that ollama cut is
not kept either, and, one sentence longer, it is refused `llm_context_too_small` without being
sent when the context was capped at the model's length within a few tokens of the request's
need. When ollama did not give the model's context length or a count of the prompt, the draft is
kept and `result.warnings` says so. A person still checks and confirms the drafted card.

`cledion-audit card show --dir <audit-folder> --process <process>` prints the stored card.

### The test set

`freeze` cuts the newest weeks of a process's calls into a test set, after removing failed calls,
calls without an input or an answer, and near-duplicates. A test set needs at least 300 usable
cases. Without `--weeks`, the tool takes the fewest weeks that hold 300. On the synthetic traces:

```text
test set v1 of name:doc-type-classify: 409 cases over 3 weeks, sha256 <hash>
written to testsets/doc-type-classify-550a1ea1612ffa76bb0ec821adf5bf9f/doc-type-classify-test-set-v1; see what would leave with cledion-audit outbox
```

The other two synthetic processes have too few calls for a test set.

### The outbox

```sh
cledion-audit outbox --dir <audit-folder> --offline
```

On the synthetic traces, after the `freeze` above:

```text
testsets/doc-type-classify-550a1ea1612ffa76bb0ec821adf5bf9f/doc-type-classify-test-set-v1/cases.jsonl  434338 bytes  409 cases  sha256 <hash>
testsets/doc-type-classify-550a1ea1612ffa76bb0ec821adf5bf9f/doc-type-classify-test-set-v1/manifest.json  2005 bytes  sha256 <hash>
2 files, 436343 bytes would leave
sample <case-id> (testsets/doc-type-classify-550a1ea1612ffa76bb0ec821adf5bf9f/doc-type-classify-test-set-v1/cases.jsonl): Kelderin Handel KG\nSteinbruchstraße 115, 22800 Kelderingen\n\nLieferschein Nr. R-550991\nDatum: 26.10.2026\n\n21 x Packband je 81,98 EUR\n40 x Spannband je 15,65 EUR\n21 x Druckerpatrone je 33,68 EUR\n\nBitte prüfen Sie die Ware bei Anlieferung.\nWar [...]
sample <case-id> (testsets/doc-type-classify-550a1ea1612ffa76bb0ec821adf5bf9f/doc-type-classify-test-set-v1/cases.jsonl): Kelderin Bau AG\nMühlgrabenstraße 7, 50019 Tolvanstedt\n\nGutschrift Nr. G-884980\nDatum: 31.10.2026\n\n14 x Schlauchschelle je 64,07 EUR\n12 x Kabelbinder je 35,87 EUR\n\nWir schreiben Ihnen den Betrag gut.
sample <case-id> (testsets/doc-type-classify-550a1ea1612ffa76bb0ec821adf5bf9f/doc-type-classify-test-set-v1/cases.jsonl): Brisketon Werke GmbH & Co. KG\nWeberstraße 62, 29631 Qadrixhausen\n\nZAHLUNGSERINNERUNG Nr. A-400654\nDatum: 22.11.2026\n\n30 x Etikettenrolle je 57,70 EUR\n13 x Kühlmittelfilter je 70,13 EUR\n23 x Druckerpatrone je 94,34 EUR\n35 x Gummipuffer je 61 [...]
```

`<case-id>` and `<hash>` change with every freeze: each case gets a new id, so the files' hashes
differ too. The byte counts and the previews were the same in two audit folders with two keys.

The samples are previews: the first, middle and last case of each `cases.jsonl`, cut at 240
characters, each on one line with its line breaks written as `\n`. With `--json`, each sample
holds the case's input as it is but for a masked secret, and also the case's `reference` answer,
and each file says how many secrets (by kind), email addresses and phone numbers a strict pass
still finds in its cases' content (`found`; each case's own id, group, time and trace and span ids
are the tool's and are not counted); `warnings` name each kind, and `warnings` and `flagged` list
anything to resolve first. A secret in a sample is masked, so the outbox never prints it. A person
reads this, and the full files, before any file leaves.

## Connecting traces

Each source is one `[[source]]` block at the end of `audit.toml`. The file's header, written by
`init`, has the consent sentence and two examples. Keys are never written in `audit.toml`: it
names the environment variables that hold them. A source can also have a `name`, which two
sources of the same kind need, to tell them apart.

**Paths on Windows:** in a double-quoted TOML string a backslash starts an escape, and
`"C:\Users\..."` makes `audit.toml` invalid (`config_invalid`). Use forward slashes, or single
quotes:

```toml
path = "C:/Users/me/traces/otel"
path = 'C:\Users\me\traces\otel'
```

### Exported files

For a folder (or one file) of exported traces. `path` is absolute, or relative to the audit
folder. The tool reads the files where they are and never changes them.

```toml
[[source]]
kind = "otel"          # OpenTelemetry: OTLP JSON or JSON lines, gzipped or not
path = "<path-to-export>"
consent = true
```

`kind` is `otel`, `bedrock` (Amazon Bedrock model invocation logs, the `AWSLogs/...` folder) or
`vertex` (Vertex AI request-response logging exports). Langfuse's blob storage exports and
LangSmith's bulk exports are not read yet: no `kind` names them, so read those services through
their API sources below.

Vertex AI's request-response log keeps no status: a call that failed and a call whose response
was not logged (the log can leave a response out) look the same. So the audit does not count
Vertex error rates: a Vertex call is an error only when its logged response is one. A call with
no logged response has no token counts, so it is not priced, and not counted in the average cost.

### Trace services

The tool pulls from the service when you run `read` without `--offline`. One `read` pulls every
trace service in `audit.toml` that has consent. Set the variables in the shell before running it;
the tool refuses with `source_key_missing` if one is not set.

```toml
[[source]]
kind = "langfuse"
host = "https://cloud.langfuse.com"
public_key_env = "LANGFUSE_PUBLIC_KEY"
secret_key_env = "LANGFUSE_SECRET_KEY"
consent = true

[[source]]
kind = "langsmith"
host = "https://api.smith.langchain.com"   # EU: https://eu.api.smith.langchain.com
api_key_env = "LANGSMITH_API_KEY"
tenant_id_env = "LANGSMITH_TENANT_ID"   # only for a key scoped to an organisation
consent = true

[[source]]
kind = "datadog"
host = "https://api.datadoghq.eu"       # your Datadog site's API address
api_key_env = "DD_API_KEY"
app_key_env = "DD_APP_KEY"
consent = true
```

A Datadog `host` is the site's API address (`https://api.datadoghq.eu`), not the address in the
browser (`https://app.datadoghq.eu`): given the latter, `read` refuses with
`datadog_web_address`, naming the API address. The variable names are your choice: capital
letters, digits and `_`. None of them may be
`CLEDION_AUDIT_KEY`, which is the store key's variable. Use read-only keys where the service has
them. With `--offline`, `read` skips a trace service (its result says `skipped`, code `offline`)
without checking its address.

`host` is the service's own API address, at its root: `https://`, or `http://` only for
`127.0.0.1` or `localhost`, with no user name, password, path, query or fragment. A self-hosted
service needs an https address. Any other address makes `read` refuse with `host_not_allowed`,
naming the source, before anything is sent.

A later `read` continues each service from an hour before the newest call its last complete pull
read: a call reaches the service when it ends, or when its exporter sends it, so one that started
earlier can arrive after a pull. Calls read again are not stored twice. A call that reaches the
service more than an hour late is read only after `--reset-resume` (below). A page the service
answers only in part (Datadog's `timeout`) is asked for again, then refused with
`source_partial`; the pull's resume point does not move, so the next `read` reads it all again.
A LangSmith workspace's projects are all read, page by page; its experiment projects (those
made from a dataset, holding evaluation runs) are left out, and `read` counts them. A workspace
with more than 100,000 projects is refused with `too_many_projects`.
One pull reads at
most 5,000 pages; a service with more is refused with `pull_too_long`. What to do depends on when:

- **The first pull of a source is too long.** Nothing has been read from it yet, and every next
  pull reads the same window again, so it is refused again. Shorten the window: set a smaller
  `window_days` in `audit.toml` (or make a new audit with `--window-days`), then `read` again.
  Traces older than the shorter window are then left out of the audit. Or read the same traces
  from exported files instead.
- **A later pull is too long** (the backlog since the last complete pull grew too big). Run
  `cledion-audit read --dir <audit-folder> --reset-resume <source-number>`, where the number is
  the source's place in `audit.toml`, counting from 1. The next pull reads the whole window again.
  The result's `resume_reset_at` and `resume_reset_from` say when that was done and where traces
  may have been missed. The read that resets says so once: when the point it cleared is before
  the window's start, the traces that started between the two are not read; otherwise nothing is
  missed.

### Consent

`consent = true` means a person at the company confirms the sentence in `audit.toml`'s header for
that source, for example for files: "I'm allowed to read these logs for this company. Cledion
reads the files on this computer, redacts secrets before anything is stored, keeps no user ids,
and keeps everything encrypted on this computer." Without it, `probe` does not look at the source,
and `read` reads the other sources and then refuses (`consent_required`, exit 1). So a source the
person declines is best left out of `audit.toml`: do not add its block, or delete it. Setting
`consent = true` back to `false` withdraws it: the store records that and deletes every call
read from that source, so no map, report, card or new test set uses them, and `read` refuses
until the block is removed. A test set frozen before stays as it is.

### The probe

`probe` says, for each file source, how many calls carry each field (`input`, `output`, `tokens`,
`cost`, `latency`, `trace_ids`, `sessions`, `users`), and what to switch on at the source to fill a
missing one. It reads the files as `read` does: an OpenTelemetry folder's spans are joined to the
log records of all its files, where Node's OpenAI instrumentation writes the prompts and replies.
So a field `probe` counts as missing is missing from what `read` would store, and a call two
tracers wrote in two export batches is counted as `read` counts it. When the calls without content
came from OpenLLMetry's instrumentations (litellm's, its openai and anthropic ones, and its
ollama, cohere and mistralai ones), the switch it names is OpenLLMetry's own,
`TRACELOOP_TRACE_CONTENT`, as `capture/guides/litellm.md` says. When calls record their model and both token counts but have no cost, it names each model
the price list does not hold. A call two tracers wrote one inside the other (the anthropic SDK's
own tracing inside its instrumentation's span) is one call to `read`, and to `probe`. When two
tracers record each call in a way `read` cannot join (two instrumentations, the same process,
model and tokens, one within the other's time, but neither span inside the other and no shared
response id), it warns that each call is counted twice: keep one tracer. It reads
no trace into the store. It looks at file sources only: a trace service
shows `not_probed`, with the code `offline` under `--offline` (and `probe_api_not_built` without
it). Check a trace service with `read` instead.

### When nothing is recorded yet

See [Traces, and what to do if you have none yet](#traces-and-what-to-do-if-you-have-none-yet).
The capture recipe in [`capture/`](../capture/README.md) writes OpenTelemetry files on the
company's own storage; name its folder as an `otel` source. The cloud providers' own logging
(`capture/guides/clouds.md`) is read from the folder its logs are exported to, as a `bedrock` or
`vertex` source.

## Settings in plain words

Set at `init`; they are written to `audit.toml`.

| Setting | Values | What it means |
|---|---|---|
| `--privacy` | `strict` (default) or `standard` | `strict`: secrets, email addresses and phone numbers are removed before anything is stored. `standard`: secrets are removed; email addresses and phone numbers stay, encrypted, in the store. |
| `--content` | `redacted` (default) or `none` | `redacted`: the calls' prompts and answers are stored, redacted and encrypted. `none`: no prompt or answer is stored, only counts, models, costs, times, status and a keyed fingerprint of each input (to count repeats). See below. This is the company's choice. |
| `--window-days` | 1 to 365 (default 30) | How many days of traces the audit reads. |
| `--window-end` | a time such as `2026-11-30T00:00:00Z` | Where the window ends. Without it, the window ends now. Use it to audit a past period. |
| `--region` | default `eu-central-1` | Where the measuring job runs. |

**With `content = "none"`,** `map`, `money` and `report` work, but every process is mapped only
(no answer is stored, so no outcome can be estimated), `money` refuses with
`money_nothing_to_price`, and `freeze`, `outbox`, `answers import`, `settle` and `verdict` refuse
with `content_not_stored`. Changing the setting later:

- from `redacted` to `none`: the next `read` that writes clears the prompts and answers already
  stored from that source;
- from `none` to `redacted`: calls read from then on keep their content. A call already stored
  from an `otel` source gets its content, redacted at the current `--privacy`, when its files are
  read again (a later read fills in what a stored call lacks). A call stored from any other
  source stays without it, even when the same files are read again, and cannot go into a test
  set. To have those with content, make a new audit folder with `--content redacted`, name the
  sources again with the person's consent, read them, and do the map and the cards again before
  `freeze`.

**Months.** Every cost a month the tool shows is a month of 730 hours (30.4 days), the month the
money model prices GPUs in, at the window's daily rate: `map`'s lines and page, `money`, the
report and the review page all give the same figure for a process, and each names the month
beside it ("$23.67 a month (730 hours)"). The daily rate is over the observed days, from the
window's first call to its last, at least one day: cost a month = cost of the window's priced
calls ÷ observed days × 730 ÷ 24, and calls a day = calls ÷ observed days. So traces that start
late in the window, or stop before its end, are not read as a quiet month. `map` and the report
say which days ("calls observed from 9 Nov 2026 to 29 Nov 2026 (20.5 days)"). A call falls in the
window by its time, whatever offset or fraction of a second its source wrote. The money
defaults' `hours_a_month` sets the month, so a `money-defaults.json` in the audit folder changes
it everywhere at once. This one month is the basis of every figure a month the tool gives:
`map`'s lines, page and JSON, `map/map.json` (its inventory, flags and ranking, the month named
in its `month_hours` since its version 1.2.0), `money` and the report.

**The store key** is the `key` file that `init` writes. If you set `CLEDION_AUDIT_KEY` (64 hex
characters) before `init`, the tool uses that instead and writes no key file. If the folder cannot
be made owner-only, `init` refuses with `owner_only_unavailable`: set `CLEDION_AUDIT_KEY` and run it
again.

**Who may write the audit folder.** The audit folder, and the folder it sits in, must be writable
only by the person running the audit. `init` makes the audit folder owner-only, and the tool
refuses links where its own files belong; those checks protect against another account or
program only when no one else can write these two folders.

## Estimates only, or measured on the company's own GPU

**Estimates only** (steps 1 to 6, then 14 and 15). The report gives what the traces show: the
processes, their calls a day, their cost a month (from the traces' costs, or from the model's price
and token counts), the models used and where the data goes. The map estimates, for each process,
whether a small model on the company's own GPU would likely pay, if quality holds
([The map and its estimate](#the-map-and-its-estimate)). `money` prices each measurable process
with the money model and writes `map/money.json`, which the report reads. Put a
`money-defaults.json` in the audit folder to change its defaults, then run `map`, `money` and
`report` again. `money` prices estimates only. No provider's bill is checked: the report says so.

**The money defaults file.** Start from the file the kit ships: copy
`kit/config/audit/money-defaults.json` from the kit's repository into the audit folder, as
`money-defaults.json`, and change only values. Keep every member and add none: a member missing,
added or out of range makes `map` and `money` refuse with `money_defaults_invalid` (or
`map_money_defaults_invalid`), naming it. Its `notes` explain each part. The values a company
most often changes:

| Member | What it sets |
|---|---|
| `gpus[]` | Each GPU a candidate may run on: `id`, `usd_per_gpu_hour` (its price an hour), `instance`, `region`, and `checked_on` and `source` (when and where the price was read). |
| `default_gpu` | The `id` of the GPU a candidate runs on when nothing else names one. |
| `region` | Where every GPU is priced. |
| `commitment_discount` | A Savings Plan's share off the always-on GPUs (0.3 is 30%; at most 0.8; 0 is on demand). |
| `hours_a_month` | The month every cost a month is given in (730; at most 744). |
| `operations` | One deployment's running work: `hours` and `usd_an_hour`, `times_a_year`. |
| `upkeep` | Each recurring task (labelling, evaluation, retraining and the others): its GPU-hours, people's hours, rate and times a year. |
| `outcome` | The bar a saving must meet: `move_min_usd_month` and `move_min_share_of_today`. |

The report says when the file differs from the one the kit ships, and prints its SHA-256.

**Measured** (all steps). The company runs the measuring job on its own GPU or in its own AWS
account, on the frozen test sets. Its runbook ships with the `cledion` package once that package
is published. Then:

1. `answers import` takes the job's folder holding `predictions.json` and `predictions.jsonl`
   (`--deletion-record <file>` also keeps the job's deletion record). A refused import leaves
   nothing under `answers/`.
2. Two people settle the cases where answers disagree, without seeing which system gave which
   answer. Either with files:
   - `cledion-audit settle queue --dir <audit-folder> --process <process> --pass first --offline`
     writes `settle/<name>-first.json` for the first person, who answers every case;
     `--pass second` writes the second person's file, with the cases two people must answer.
   - Each person writes their job title in `role` and, for each case, either `choice` (the
     number of the right answer in `options`, counting from 0) or `own_answer`, never both. Do
     not change `options`.
   - `cledion-audit settle import --dir <audit-folder> --file <first-file> --file <second-file> --offline`
     writes the labels once both are done.

   Or with the review page: `cledion-audit review --dir <audit-folder> --offline` serves a page on
   this computer only (127.0.0.1) and prints one address for each person, on the error stream
   while it runs; with `--json`, the result printed when it stops after 30 minutes without a
   request repeats them as `desks` (stopped by Ctrl-C, it exits 130 with no result). Give
   each person only their own address. It stops on Ctrl-C, or after 30 minutes without a request. While it runs,
   every other command on the folder is refused with `audit_folder_busy`.
3. `verdict` runs `cledion verdict` and keeps the verdict under `verdicts/<name>/`. `cledion` is
   the platform's Python package, and it is not published yet, so this step cannot run yet;
   `map`, `money` and `report` do not need it. Without `cledion` on the `PATH`, `verdict` refuses
   with `cledion_not_on_path`, says so, and prints the two commands to run with `cledion`; the
   second imports the result with `--file`.

## The outputs

| Output | Where | Kept after `close` |
|---|---|---|
| The report | `report/report.json` (machine-readable, kind `cledion.audit_report`), `report/report.html`, `report/report.pdf` | yes |
| The map and the money | `map/map.json`, `map/map.html` (one page, no script, loads nothing), `map/money.json` | no: run `report` before `close` |
| Confirmed cards | `cards/` | yes |
| Test sets | `testsets/<name>/<label>-test-set-v<N>/cases.jsonl` and `manifest.json` | yes |
| Answers, labels, verdicts | `answers/`, `labels/`, `verdicts/`, `measuring-job/` | yes, but for the measuring job's answers in clear: `close` removes `predictions.json` and `predictions.jsonl` from `answers/<process>/<id>/` and from `verdicts/<process>/exchange-<id>/` (an answer may echo a secret); the verdict keeps their hash |
| Drafts and queues | `drafts/`, `settle/` | no |

The report has eight sections: the summary, the map, the money, where the data goes today, what
was not measured and why, the method, when each figure was measured, and the data-handling record.
When the audit folder holds a code scan, a ninth section says what the scan found: each process
with its decision by the code alone (can move, test first or keep), the rules behind it and its
problems, the calls to a model, the places no call explains, the libraries the kit cannot price
and the scan's warnings. That list of libraries comes from the scan's leads, so a library that
only a call added without a lead reaches is not named in it (the scan's summary lists such a call
as "added without a lead"). It sits beside the measured part and is not joined to it, so a process
there may also be in the map under the name its traces give it. It reads the map and the money file, so run `map` and `money` before `report`, and run all three
again after anything changes. Each process says its outcome, whether it is estimated or measured,
and why: a mapped-only process is "out of scope", with the reason ("Mapped only, nothing
estimated: it has too few usable cases."). A process with no outcome is "not judged":
`report.json` gives it `outcome` null and a reason (for a process the map holds no estimate for,
"Not judged: the map holds no estimate for this process."), and `report.html` counts it as "not
judged" in the summary and, when the map estimated nothing at all, says "The map supplied no
estimate."

## Closing and deleting

```sh
cledion-audit close --dir <audit-folder> --yes --offline
```

`close` overwrites and deletes the store and the key, and the measuring job's answers in clear
(`predictions.json` and `predictions.jsonl` in `answers/<process>/<id>/` and in
`verdicts/<process>/exchange-<id>/`: an answer may echo a secret; the verdict keeps their hash),
deletes `audit.toml`, the map, the money file, the drafts and the settle queues, and keeps the rest
of the folders in the table above. It writes `deletion-record.json`: each deleted file with its
size and whether its deletion was checked, and each kept file with its SHA-256 hash. Without
`--yes` it refuses with `yes_required` (exit 2) and deletes nothing. If `close` stops part way,
run it again to finish; until then every other command refuses with `close_unfinished`. After
`close` the folder is no longer an audit folder: every command but `init` refuses with
`not_an_audit_folder` (exit 2), and its message says the audit was closed and points to
`deletion-record.json` (`init` refuses with `folder_not_empty`, as the folder is not empty); no
command reads what `close` removed. The verdict and the report files
stay readable.

If the key came from `CLEDION_AUDIT_KEY`, `close` cannot delete it: remove it from wherever it is
kept.

## Troubleshooting

This section is about the tool's own stops. For a build that stops, see
[If the build fails](#if-the-build-fails).

Every refusal (exit 1), and every wrong call the command itself finds (exit 2), ends with a line
`cledion-audit <command>: <code>: <reason>` on the error stream. A command line the tool cannot
parse (an unknown or missing option: code `usage`, exit 2) ends instead with the command line's
own error and usage text; with `--json`, the envelope gives that error on one line, without its
tips and usage text, in `error.message` and `lines[0]`: a missing option is named there. With
`--json`, every stop's `error.message` is its reason, the same as `lines[0]`, except a crash's or
an interrupt's: a panic or a tool that cannot start (exit 4, `error.type` `panic` or `runtime`)
and Ctrl-C (exit 130) give no reason of their own, so `error.message` says what the exit means and
`lines` is empty. Ctrl-C ends with `cledion-audit <command>: interrupted`. The exit code says what
kind of stop it was:

| Exit | Meaning |
|---|---|
| 0 | Done. |
| 1 | Refused: the tool will not do it as things stand (a check failed, a setting or a person's answer is missing). |
| 2 | The call itself is wrong: an unknown option, a wrong setting in `audit.toml`, a folder that is not an audit folder, a missing `--yes`. Fix the command or the setting. |
| 4 | An unexpected error: a bug in the tool. |
| 130 | Interrupted (Ctrl-C). `read` and `probe` stop at the next file, batch of calls or page, close the store, then exit; what was stored stays whole, and the next `read` goes on. A second Ctrl-C ends them at once, without waiting for that point. Every other command stops at once. |

[AGENTS.md, Every error code](AGENTS.md#every-error-code) lists every code with its exit. The
common ones:

| Code | What it means | Fix |
|---|---|---|
| `not_an_audit_folder` | The folder has no `audit.toml`, or the audit was closed (the message says so and points to `deletion-record.json`). Exit 2. | Check `--dir`, or run `init` first; a closed audit stays closed: read its report and `deletion-record.json`. |
| `config_invalid` | A field of `audit.toml` is missing or wrong; the reason names it, with its line when the file does not parse, and what it expects. It never repeats a value from the file, which may be a key pasted in the wrong place. Exit 2. | Fix that field. On Windows, check the paths' backslashes ([Connecting traces](#connecting-traces)). |
| `unreadable` | A file source's path does not exist or cannot be read; the reason names it and why (`<path> does not exist`), the path as `audit.toml` gives it, and for a path as Git Bash writes it (`/c/Users/...`) the Windows form to write instead (`c:/Users/...`). | Fix `path` in `audit.toml`. |
| `no_files` | A file source's path holds no `.json`, `.jsonl` or `.ndjson` file, gzipped or not, and no other `.gz` file; the reason names the path. | Check `path`; if nothing is recorded yet, see [Traces](#traces-and-what-to-do-if-you-have-none-yet). |
| `file_too_large` | A file source holds a file past the 512 MB one file may hold uncompressed; the message names it and its size, and nothing of the source is stored. | Split the file, or set `rotation:` on the OpenTelemetry collector's file exporter so it writes smaller files, then read again. |
| `not_enough_memory` | A file source's files to read need more memory than is free (up to about 20 times their bytes uncompressed); the message names the estimate and the free memory, and nothing of the source is read. `probe` says the same. | Read the files in parts: move them into subfolders by time, each period's trace and log files together, name each subfolder as a source of its own in `audit.toml`, and read again. A call whose records fall into two parts is read in each part apart. See [How large a read can be](#how-large-a-read-can-be). |
| `no_calls` | A file source's files, or a trace service since the window's start, hold no model call. | No traces yet, or a service's keys that reach another project: see [Traces](#traces-and-what-to-do-if-you-have-none-yet). |
| `consent_required` | A source has no `consent = true`. | Ask the person; set `consent = true` if they agree, or remove the source's block. |
| `source_key_missing` | An environment variable a trace service needs is not set. | Set it in the shell, then run `read` again. |
| `host_not_allowed` | A trace service's `host` is not an address the tool may call; the reason names the source. | Give its https root address ([Trace services](#trace-services)). |
| `process_unknown` | No process has that key or label. | Run `map` and copy the key. |
| `card_incomplete` | The card lacks the fields the reason lists. | Fill them in, then run `card confirm` again. |
| `card_not_confirmed` | `freeze` needs a confirmed card. | Draft, fill and confirm the card first. |
| `test_set_too_small` | Fewer than 300 usable cases. | Read more traces (a longer window), or choose other `--weeks`. |
| `content_not_stored` | `audit.toml` says `content = "none"`. | Only the company can choose content; see [Settings](#settings-in-plain-words) for what changing it does. |
| `money_nothing_to_price` | The money model priced no process: none is measurable, or none could be priced; the reason names each measurable process's code. | Nothing to do: go on to `report`. |
| `money_file_mismatch` | `map/money.json` was not made from this audit's `map/map.json`, store and money defaults. | Run `map`, `money`, then `report` again. |
| `audit_folder_busy` | Another `cledion-audit` (often the review page) holds the folder. | Wait for it, or stop the review page with Ctrl-C. |
| `write_failed` | A file or folder could not be written or deleted; the reason ends with the system's error code, such as `(OS error 13)`. With `--json`, `error.details` gives it as codes: `os_error` and `kind`. On Windows the tool first tries again, for about five seconds in all for one write or delete, when a file another program holds for a moment refuses it (an antivirus scan, codes 5 and 32). | Fix what the code names (13 on Linux and macOS is a permission). For `close`, run the same `close --yes` again: it is safe, and it finishes what it started. |
