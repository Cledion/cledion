# Node.js

Applies to code that calls, on Node.js, the `openai` package (4.19 to 7), `@anthropic-ai/sdk`
(0.134.0 or later), the Vercel AI SDK (`ai` 7), or LangChain.js through its OpenAI or Anthropic
classes. None of them is run by the test app in `capture/app/`, which is Python.

All of them are recorded by one file of this repository, the kit's preload:
`capture/node/preload.cjs`, and `capture/node/preload.mjs` for apps written as ES modules. Below,
`<kit>` stands for the folder of a copy of this repository on the machine that runs the app. The
preload changes no line of the app's code. It:

- starts OpenTelemetry's Node SDK with OpenTelemetry's OpenAI instrumentation, which it lets
  record `openai` 7 too (the instrumentation itself declares `>=4.19.0 <7`);
- registers OpenTelemetry's hook for ES modules from the same copy of
  `@opentelemetry/instrumentation` that the OpenAI instrumentation uses, so that an `import` of
  `openai` is recorded as a `require` of it is;
- lets `@anthropic-ai/sdk` trace itself into the tracer provider it starts, from the SDK's
  release 0.134.0, the first that traces itself: an older one records nothing, so upgrade it;
- registers the AI SDK's own telemetry, `@ai-sdk/otel`, when the app has it;
- starts once per process, in the main thread only;
- sends each call within half a second of its end, and what is left when the process has nothing
  more to run, or on `SIGTERM` or `SIGINT` when the app has no handler of its own for them. On
  such a signal, the process ends with the signal's code once what is left is sent, or after at
  most 3 seconds, so a slow or unreachable collector never holds a signalled app; a signal that
  comes while what is left is sent at the natural end does the same. At the natural end the
  preload ends nothing, so work the app's own `beforeExit` listeners start still runs; a
  collector that does not answer then holds the exit until the exporter gives up
  (`OTEL_EXPORTER_OTLP_TIMEOUT`, 10 seconds by default). A
  process that calls `process.exit()` less than half a second after a call loses that call:
  `process.exit()` does not wait for anything to be sent. A short job that ends with
  `process.exit()` right after its calls loses them all;
- describes the process in its files by `OTEL_SERVICE_NAME` and the SDK only, with
  `OTEL_NODE_RESOURCE_DETECTORS=env`: not the host's name or id, the OS user or the command line,
  which can hold a secret.

It makes these settings in `process.env` (`OTEL_NODE_RESOURCE_DETECTORS` always, and
`OTEL_BSP_SCHEDULE_DELAY` and `OTEL_BLRP_SCHEDULE_DELAY` at 500 when the app sets neither), so the
app's own OpenTelemetry set-up, if it has one, and the processes it starts see them too.

It loads its packages from the app's own `node_modules`, found from the working folder: start the
app from its own folder, the one that holds `node_modules`. When they are missing, it prints
`cledion-preload: @opentelemetry/sdk-node or @opentelemetry/instrumentation-openai is not
installed in this app; nothing is recorded`, and the app runs as before. With
`CLEDION_PRELOAD_DEBUG=1` it prints `hook ...` and `started` once.

## Packages and versions

| Package | Version | Licence | Page |
| --- | --- | --- | --- |
| `@opentelemetry/sdk-node` | 0.302.0 (needs `@opentelemetry/api` `>=1.10.0 <1.11.0`) | Apache-2.0 | https://www.npmjs.com/package/@opentelemetry/sdk-node/v/0.302.0 |
| `@opentelemetry/api` | 1.10.0 | Apache-2.0 | https://www.npmjs.com/package/@opentelemetry/api/v/1.10.0 |
| `@opentelemetry/instrumentation-openai` | 0.24.1; declares `openai` `>=4.19.0 <7` | Apache-2.0 | https://www.npmjs.com/package/@opentelemetry/instrumentation-openai/v/0.24.1 and its source, `packages/instrumentation-openai/src/` in https://github.com/open-telemetry/opentelemetry-js-contrib |
| `@ai-sdk/otel`, with the AI SDK only | 1.0.193 | Apache-2.0 | https://www.npmjs.com/package/@ai-sdk/otel/v/1.0.193 |
| `@anthropic-ai/sdk`, built-in tracing (beta) | the app's own, 0.134.0 or later (14 Oct 2026, the first that traces itself) | Apache-2.0 | https://platform.claude.com/docs/en/manage-claude/opentelemetry/sdk |

The OpenTelemetry packages need Node.js 22.15 or later. The preload was run on 9 Dec 2026 with
Node.js 24.19.0 and 26.15.0, against a fake model server on the same machine, with `openai`
7.71.0 and 6.49.0, `@anthropic-ai/sdk` 1.18.0, `ai` 7.1.3 with `@ai-sdk/openai` 4.0.132 and
`@ai-sdk/anthropic` 4.0.118, `@langchain/openai` 1.8.7 and `@langchain/anthropic` 1.6.8 with
`@langchain/core` 1.5.3, `tsx` 4.23.15, and Next.js 16.5.1 (on Node.js 26.15.0): in CommonJS and
in ES modules, under `node`, `tsx` (in ES modules) and Next.js, each call was recorded once, with
its tokens, and read by the kit.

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

## Steps

1. Run the collector (see `capture/README.md`).
2. Install, in the app's folder:

   ```bash
   npm install --save-exact @opentelemetry/sdk-node@0.302.0 @opentelemetry/api@1.10.0 \
     @opentelemetry/instrumentation-openai@0.24.1
   ```

   An app that uses the AI SDK adds `@ai-sdk/otel@1.0.193` to the same line.

3. Set the environment:

   ```bash
   export OTEL_SERVICE_NAME=ticket-router
   export OTEL_TRACES_EXPORTER=otlp
   export OTEL_LOGS_EXPORTER=otlp                 # carries openai's content records
   export OTEL_METRICS_EXPORTER=none
   export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
   export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
   export OTEL_TRACES_SAMPLER=parentbased_always_on
   export OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true   # openai's; default: false
   export ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE=content      # default: metadata_only
   ```

   The two content switches record prompts and replies. A company that would rather keep no
   content leaves both out and sets `OTEL_LOGS_EXPORTER=none`; the calls are still counted. The
   AI SDK is the exception: its spans carry prompts and replies whatever these switches say, and
   the preload has no setting to stop that (the AI SDK's `recordInputs` and `recordOutputs` are
   set call by call, in the app's code). So a company that keeps no content leaves out
   `@ai-sdk/otel`, and the app's AI SDK calls are then not recorded.

   Check the app's own environment first, with `env | grep '^OTEL_'`. A signal's own variable,
   such as `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` or
   `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, wins over the lines above and sends the calls, with their
   prompts and replies, somewhere else: the collector then gets none. Unset those for the audit,
   or ask the company where they send their traces: the kit may read them there.

4. Start each process under the preload, from the app's folder, in the form that fits how it
   starts:

   - With `node`:

     ```bash
     node --require <kit>/capture/node/preload.cjs app.js
     ```

     The same command records an app written as ES modules (`import`, with `"type": "module"`
     in its `package.json`, or `.mjs` files), and an `import("openai")` in a CommonJS app: the
     preload registers the hook for ES modules itself. An ES-module app can also start with
     `node --import <kit>/capture/node/preload.mjs app.mjs`. A TypeScript app built with `tsc`
     starts its built JavaScript this way.
   - With `tsx`:

     ```bash
     NODE_OPTIONS="--require <kit>/capture/node/preload.cjs" npx tsx server.ts
     ```

     Under tsx, `openai` is recorded only in ES modules: a package with `"type": "module"`, or
     `.mts` files. In a CommonJS package (no `"type"`, which is npm's default), tsx loads the
     app's modules past the hook the OpenAI instrumentation sets on `require`, and none of its
     `openai` calls are recorded, in any form of the preload. The Anthropic SDK and the AI SDK
     are recorded there all the same.
   - With Next.js (`next start`):

     ```bash
     CLEDION_PRELOAD=<kit>/capture/node/preload.cjs npm start
     ```

     with the two files below.

   A Next.js app has no file of its own to start. It loads the preload from its
   `instrumentation.ts`, at its root or in `src/`, which Next.js runs when the server starts:

   ```ts
   export async function register() {
     if (process.env.NEXT_RUNTIME === 'nodejs' && process.env.CLEDION_PRELOAD) {
       const { createRequire } = await import('node:module');
       createRequire(process.cwd() + '/')(process.env.CLEDION_PRELOAD);
     }
   }
   ```

   An app that has an `instrumentation.ts` already adds those lines to its `register()`. And
   `next.config.js` must leave `openai` out of the server bundle:

   ```js
   module.exports = { serverExternalPackages: ['openai'] };
   ```

   Without it, Next.js bundles `openai`, the instrumentation never sees it, and its calls are not
   recorded, also when the preload is in `NODE_OPTIONS`. A route on the Edge runtime
   (`export const runtime = 'edge'`) never runs in Node: no preload records it.

## What each library records

- **`openai`, 4.19 to 7**: chat completions and the Responses API, streamed or not. Each call is
  one span with the model, the token counts, the latency and any error. Its prompt and reply are
  not on the span: OpenTelemetry's instrumentation follows semantic conventions 1.36.0, which put
  them in **log records**, each carrying its call's trace and span ids (`gen_ai.user.message`,
  `gen_ai.choice` and the others for chat completions, one
  `gen_ai.client.inference.operation.details` record for the Responses API). The collector writes
  the spans to `traces.jsonl` and the log records, redacted, to `logs.jsonl`, in the same folder.
  The kit's `read` reads every file of the folder it is given, and a span with no content of its
  own takes it from the log records that carry its ids. Give the kit the folder: given
  `traces.jsonl` alone, it counts every call and stores no content. Name the folder as the source
  from the start: a call read from `traces.jsonl` alone gets no content later, since a read of the
  folder then passes over `traces.jsonl` as unchanged (a new audit folder that names the folder
  reads it whole). Never name two sources for the same files, such as the file and its folder:
  each stores every call, so every call is counted twice. `probe` reads the folder the same way,
  so it counts that content with the call. After
  `read`, its `calls_with_content` counts the calls that hold any content (a prompt, a reply, a
  system text or tools), over all sources: it does not show that each call has both its prompt
  and its reply. `logs.jsonl` holds prompts and replies as `traces.jsonl` does, so it needs the
  same access rules and retention. The collector writes both files readable by every local user
  (mode 0644, which it has no setting to change): the owner-only folder the capture README makes
  is what keeps them private.
- **`@anthropic-ai/sdk`, 0.134.0 or later**: it traces itself, with the same
  `anthropic.messages.create` spans as the Python SDK (see the Anthropic guide), the content on
  the span in content mode. A release before 0.134.0 has no tracing of its own, and its calls are
  not recorded: upgrade it, or `@langchain/anthropic`, which brings its own. Anthropic's
  page warns about `@opentelemetry/instrumentation-undici`, which adds a second `traceparent`
  header to each request; the preload does not load it. Passing `openTelemetry` to
  `new Anthropic(...)` in code overrides the `ANTHROPIC_OPEN_TELEMETRY*` variables, so content
  mode then goes in the code too: `traces: { contentMode: "content" }`.
- **The AI SDK, `ai` 7**: its own telemetry, through `@ai-sdk/otel`, one span per model call with
  the content on it, whichever provider package the call uses, and whatever the content switches
  of step 3 say (checked on 9 Dec 2026 with both unset and the logs off: the prompt and the reply
  were on the span). A company that keeps no content leaves out `@ai-sdk/otel`, and the AI SDK's
  calls are then not recorded. The kit counts the model calls, not the spans that wrap them.
  Below version 7, `ai` has no telemetry the preload can register, and the preload records none
  of its calls.
- **LangChain.js**: recorded through the SDK under it, one span per call: `ChatOpenAI` through
  `openai`, `ChatAnthropic` through `@anthropic-ai/sdk`, with that SDK's content. A streamed
  `ChatAnthropic` call has no output content on its span. Do not add OpenLLMetry's
  `@traceloop/instrumentation-langchain`: its spans are not parents of the SDK's, so every call
  would be recorded twice. LangChain.js's other providers (Google, Ollama) are not recorded;
  a call that reaches Bedrock or Vertex AI is recorded by that provider's own logging
  (`clouds.md`).

Not recorded:
- a route on the Edge runtime;
- a call made from the browser;
- a raw HTTP request to a provider's API (`fetch`, `axios`), which no SDK's instrumentation sees;
- a call made in a worker thread (`worker_threads`): the preload records the main thread only;
- a call less than half a second before the process calls `process.exit()`, which does not wait
  for the preload to send it: all the calls of a short job that ends that way;
- the calls of `@anthropic-ai/sdk` before 0.134.0.
