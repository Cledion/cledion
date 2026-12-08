# cledion-engine

The audit path as a library: trace sources and their import, the inventory per process, process
cards, frozen test sets and their export, labelling, verdicts and the report. The `cledion-audit`
command-line tool and its review page are thin faces over it.

- Open a store with `Engine::open(path, key_hex, http)`: a 64-hex store key from the caller (the
  audit folder's `key` file or `CLEDION_AUDIT_KEY`, read by the tool, never by the engine). The
  SQLCipher key and the pseudonymiser's key are derived from it with HKDF (`cledion-crypto`).
  A store already open is wrapped with `Engine::new(db, &master_key, http)`.
- The caller must build `http` with `cledion_engine::http_client()`, and should build
  `cledion_llm`'s providers with it too: connect and request timeouts, so a stalled source or
  model fails instead of hanging a command, and redirects followed only on the same scheme, host
  and port, because the sources' and providers' keys travel in headers (`x-api-key`,
  `DD-API-KEY`) that a redirect to another host would carry along.
- Secrets arrive as parameters: API keys go to `check_api_source` and `pull_api_source`, the model
  to `draft_card` as a `cledion_llm::Provider`. The engine never reads the environment, a key
  store or a file for one, and never stores a key; `insert_api_source` stores only the caller's
  reference to where the keys are kept.
- An API source is read with `start_pull`, `pull_api_source` and `finish_pull`. A pull reads
  its whole window, newest page first. Its start (the newest trace of the last complete pull, or
  for the first pull the start of the window) is stored when it starts and kept until every page
  is stored, so a pull cut short by an error or a crash, even one run again days later, is read
  again from the same start. One
  process holds an audit folder (the tool, which may add a lock file); a source a stopped
  process left "pulling" is taken over by the next `start_pull`, and the engine it was taken
  from can no longer write the source's resume point or status (`PULL_TAKEN_OVER`). A source
  refused `PULL_TOO_LONG` after a complete pull stays so while its backlog stays over the cap;
  `reset_resume_point` clears its resume point, so the next pull reads its window; the source
  keeps the reset's time
  (`resume_reset_at`), since older traces may be missing.
- A source is read only while the company's consent to read it is recorded: `start_pull`,
  `pull_api_source` and every `import_trace_files` refuse `CONSENT_REQUIRED` without one, and an
  import must also confirm it each time. `set_consent` records or withdraws it
  (`audit.toml`'s per-source `consent`); the tool calls it before each read.
- `draft_card` and `estimate_card` scrub the sampled traces at the strict level before the
  prompt is built, whatever the store's level: a provider never receives an email address or a
  phone number.
- `new_card` stores an empty card for a person to write by hand, with no model and no cost
  (`drafted_with` = "template"), naming the sample a draft would read; it never replaces a card
  (`CARD_EXISTS`).
- A call read without a recorded cost gets one estimated from `config/models/prices.json` when
  its model and token counts are known (`cledion_llm::estimate_cached_cost_usd`), before it is
  stored: its uncached input, cache reads, cache writes and output, each at its list rate. Where
  the table holds no cache rate for the model, those cache tokens are not priced, and the
  estimate is a floor.
- Errors are `EngineError`: a short code (`code()`) and a message that never carries content.
  Store errors keep a fixed message.
- `Engine::set_privacy` sets the store's privacy level from `audit.toml`'s: `strict` redacts
  email addresses and phone numbers before a row is stored, `standard` keeps them encrypted in
  the store. `privacy()` reports it, and fails rather than fall back to the weaker level.
- `Engine::with_window(days)` sets the audit window (`audit.toml`'s window; `DEFAULT_WINDOW_DAYS`,
  30, when it names none). The inventory, the verdict views and the report all read it.
- `Clock::Fixed` anchors the inventory window, the report's date and the labels' date at one
  instant; the default is the system clock.

## The audit folder and the store's workspace

One audit folder holds one store (`store.db`), and that store holds exactly one workspace.
`Engine::ensure_workspace(name)` creates it on first open, named after the audit (`audit.toml`'s
`name`), makes it the active one, and renames it in place when the audit's name changes. Every
query in `cledion-db` is scoped to the active workspace, so the inventory, the cards, the test
sets, the labels, the verdicts and the report's header all belong to that audit. The one addition
to `cledion-db` for the engine is `Db::process_inventory_at`, the inventory with the end of its
window given instead of read from the clock.

## Tests

`tests/golden.rs` runs the whole path on a synthetic OpenTelemetry export (`tests/support`) and
the golden exchange folder 1.1, and compares every output with `tests/golden/`: the import summary
and the inventory rows, the drafted and confirmed card, the cut plan and the frozen set, the
exported `cases.jsonl` and `manifest.json`, the labelling views and the labels export, the
verdicts, the report as JSON, HTML and PDF, and the codes and messages of the refusals. Store-made
ids and timestamps are compared as placeholders, everything else byte for byte.
`UPDATE_GOLDEN=1 cargo test -p cledion-engine` rewrites them; a change to them is a change of
behaviour.
