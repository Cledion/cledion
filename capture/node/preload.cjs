'use strict';
// The kit's capture preload for Node: it records an app's openai, Anthropic SDK, AI SDK and
// LangChain.js calls with no change to the app's code (capture/guides/node.md). Apache-2.0.
//   node --require <kit>/capture/node/preload.cjs app.js
//   node --import  <kit>/capture/node/preload.mjs app.mjs
//   NODE_OPTIONS="--require <kit>/capture/node/preload.cjs" npx tsx server.ts
// The packages it loads are resolved from the app's own node_modules (the working directory),
// so the kit's repository needs none. Exporters and content capture follow the standard
// OTEL_* and ANTHROPIC_OPEN_TELEMETRY_* environment variables.
const path = require('node:path');
const nodeModule = require('node:module');
const { pathToFileURL } = require('node:url');

const appRequire = nodeModule.createRequire(path.join(process.cwd(), 'cledion-preload.js'));
const resolve = (id, from) => {
  try { return appRequire.resolve(id, from ? { paths: [path.dirname(from)] } : undefined); } catch { return null; }
};
const log = (msg) => { if (process.env.CLEDION_PRELOAD_DEBUG) process.stderr.write('cledion-preload: ' + msg + '\n'); };

const sdkPath = resolve('@opentelemetry/sdk-node');
const openaiInstPath = resolve('@opentelemetry/instrumentation-openai');
if (!sdkPath || !openaiInstPath) {
  process.stderr.write('cledion-preload: @opentelemetry/sdk-node or @opentelemetry/instrumentation-openai is not installed in this app; nothing is recorded\n');
} else if (!globalThis.__cledionPreload && require('node:worker_threads').isMainThread) {
  // (Node also runs --require preloads in the thread of the ESM hooks; only the main thread records.)
  globalThis.__cledionPreload = true;
  // (1) ES modules: register the import hook from the SAME copy of @opentelemetry/instrumentation
  // that the OpenAI instrumentation uses (often a nested copy), so `import OpenAI from 'openai'`
  // is patched too. A hook registered from another copy patches nothing.
  const hook = resolve('@opentelemetry/instrumentation/hook.mjs', openaiInstPath);
  if (hook && typeof nodeModule.register === 'function') {
    nodeModule.register(pathToFileURL(hook).href, pathToFileURL(__filename));
    log('hook ' + hook);
  }

  const { NodeSDK } = require(sdkPath);
  const { OpenAIInstrumentation } = require(openaiInstPath);

  // (2) openai 4.19 to 7: the instrumentation declares <7; openai 7 records the same (tested on
  // 9 Dec 2026).
  const OPENAI_RANGE = ['>=4.19.0 <8'];
  class OpenAIInstrumentationWide extends OpenAIInstrumentation {
    init() {
      const defs = super.init();
      for (const d of [].concat(defs)) { if (d && d.name === 'openai') d.supportedVersions = OPENAI_RANGE; }
      return defs;
    }
  }

  // (3) The Anthropic SDK traces itself into the global provider started here: nothing to add.
  // (5) LangChain.js is recorded through the provider SDKs underneath it (openai, @anthropic-ai/sdk),
  // one span per call. OpenLLMetry's LangChain instrumentation is deliberately not loaded: its
  // spans are not parents of the SDK spans (no link to dedupe on), so every call would count twice.
  // (6) Each span and log record leaves within half a second of its call (the SDK's defaults hold
  // spans for 5 s and log records for 1 s), so a process that ends a moment after its last call,
  // by a signal its own handler answers with process.exit(), keeps its calls. An app's own
  // setting of these two variables wins.
  for (const name of ['OTEL_BSP_SCHEDULE_DELAY', 'OTEL_BLRP_SCHEDULE_DELAY']) {
    if (!process.env[name]) process.env[name] = '500';
  }
  // (7) The files describe the process by its service name and the SDK only: the host and process
  // detectors would write the host's name and id, the OS user and the whole command line, which
  // can hold a secret.
  process.env.OTEL_NODE_RESOURCE_DETECTORS = 'env';
  const sdk = new NodeSDK({ instrumentations: [new OpenAIInstrumentationWide()] });
  sdk.start();
  log('started');
  // (4) The AI SDK: its own OpenTelemetry integration, if the app has it.
  const aiPath = resolve('ai');
  const aiOtelPath = resolve('@ai-sdk/otel');
  if (aiPath && aiOtelPath) {
    try {
      const { registerTelemetry } = require(aiPath);
      const { OpenTelemetry } = require(aiOtelPath);
      if (typeof registerTelemetry === 'function') { registerTelemetry(new OpenTelemetry()); log('ai sdk telemetry registered'); }
    } catch (e) { log('ai sdk: ' + e.message); }
  }

  // (8) What is left is sent when the process has nothing more to run, and on SIGTERM or SIGINT
  // when the app has no handler of its own. On such a signal the process ends, with the signal's
  // code, once the send is done or DRAIN_MS has passed, so a slow or unreachable collector never
  // holds a signalled app; a signal that comes during the send at the natural end does the same.
  // At the natural end the preload ends nothing: work the app's own `beforeExit` listeners start
  // still runs, and the process ends by itself once the send is done or the exporter's own timeout
  // (OTEL_EXPORTER_OTLP_TIMEOUT, 10 s by default) gives it up.
  const DRAIN_MS = 3000;
  let drained = null;
  const drain = () => {
    if (!drained) {
      const deadline = new Promise((resolve) => setTimeout(() => resolve('late'), DRAIN_MS).unref());
      drained = Promise.race([sdk.shutdown().then(() => 'done', () => 'done'), deadline]);
    }
    return drained;
  };
  process.once('beforeExit', () => { drain(); });
  for (const sig of ['SIGTERM', 'SIGINT']) {
    process.once(sig, () => {
      if (process.listenerCount(sig) > 0) return;
      drain().then(() => process.exit(sig === 'SIGTERM' ? 143 : 130));
    });
  }
}
