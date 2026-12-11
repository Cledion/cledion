//! An Express or Fastify handler is its own process, named by its method and path, so two
//! endpoints never merge into one.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::ScanFile;
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

fn scan(root: &Path) -> ScanFile {
    let rules = rules::bundled().unwrap();
    let estimates = estimates::bundled().unwrap();
    let money = defaults::bundled().unwrap();
    let cx = Context {
        rules: &rules,
        estimates: &estimates,
        money: &money,
    };
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    cledion_scan::scan(root, "routes", "2026-12-09T00:00:00Z".into(), &opts, &cx)
        .unwrap()
        .file
}

fn repo(tmp: &Path, files: &[(&str, &str)]) -> PathBuf {
    let root = tmp.join("repo");
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

const EXPRESS: &str = "import express from \"express\";
import OpenAI from \"openai\";
const app = express();
const router = express.Router();
const client = new OpenAI({ timeout: 20000 });
app.post(\"/summarize\", async (req, res) => {
  const r = await client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] });
  res.json(r);
});
router.get(\"/classify\", async function (req, res) {
  const r = await client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] });
  res.json(r);
});
app.listen(3000);
";

const FASTIFY: &str = "const fastify = require(\"fastify\")();
const Anthropic = require(\"@anthropic-ai/sdk\");
const anthropic = new Anthropic();
fastify.post(\"/a\", async (request) => {
  return anthropic.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [] });
});
fastify.route({
  method: \"PUT\",
  url: \"/b\",
  handler: async (request) => {
    return anthropic.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [] });
  },
});
fastify.listen({ port: 3001 });
";

/// Two routers in one file, each with the same method and path, and a middleware before the
/// handler: two endpoints still.
const VERSIONS: &str = "const express = require(\"express\");
const OpenAI = require(\"openai\");
const client = new OpenAI({ timeout: 20000 });
const v1 = express.Router();
const v2 = express.Router();
v1.post(\"/answer\", async (req, res) => {
  res.json(await client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] }));
});
v2.post(\"/answer\", requireUser, async (req, res) => {
  res.json(await client.chat.completions.create({ model: \"gpt-4o\", messages: [] }));
});
function requireUser(req, res, next) {
  next();
}
module.exports = { v1, v2 };
";

#[test]
fn each_express_or_fastify_handler_is_its_own_process() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("server/express.mjs", EXPRESS),
            ("server/fastify.cjs", FASTIFY),
            ("server/versions.js", VERSIONS),
        ],
    );
    let file = scan(&root);
    let keys: Vec<(&str, usize)> = file
        .processes
        .iter()
        .map(|p| (p.key.as_str(), p.call_sites.len()))
        .collect();
    assert_eq!(
        keys,
        [
            ("code:server/express.mjs::GET /classify", 1),
            ("code:server/express.mjs::POST /summarize", 1),
            ("code:server/fastify.cjs::POST /a", 1),
            ("code:server/fastify.cjs::PUT /b", 1),
            ("code:server/versions.js::POST /answer", 1),
            ("code:server/versions.js::POST /answer (line 9)", 1),
        ]
    );
    assert!(file.processes.iter().all(|p| !p
        .outcome
        .reasons
        .iter()
        .any(|r| r.rule == "several_calls")));
}
