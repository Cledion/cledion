// The kit's capture preload for Node, ES-module form (capture/guides/node.md). Apache-2.0.
//   node --import <kit>/capture/node/preload.mjs app.mjs
// It loads preload.cjs, which does the work for both module systems.
import { createRequire } from 'node:module';
createRequire(import.meta.url)('./preload.cjs');
