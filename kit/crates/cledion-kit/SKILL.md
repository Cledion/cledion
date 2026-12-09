---
name: cledion-audit
description: Run an AI-process audit with the cledion-audit command-line tool, from reading a company's traces to closing the audit folder. Use when asked to audit, map or measure a company's AI processes with the audit kit.
---

# Running an audit with `cledion-audit`

Start with `kit/AGENTS.md`, the step-by-step guide for any AI agent: the questions to ask a
person, the results to read and every error code. `kit/README.md` explains the tool for a person.
This file is the full reference, which the kit's tests check line by line.

`cledion-audit` audits a company's AI processes from their traces, on the machine it runs on.
One audit is one folder. Everything read is redacted and kept encrypted in that folder's store;
the only thing meant to leave is a frozen test set, and `outbox` shows it first.

## Rules for the agent

- Every command takes `--dir <audit folder>`, `--json` and `--offline`, and never waits for
  input. Use `--json` and read the one object on stdout; progress and refusals' reasons are on
  stderr.
- Use `--offline` unless a step must reach a source, a model or a git host (`read` of an API
  source, `card draft` with a model, `scan --understand`, `scan --git`). With it the tool makes no
  network call at all.
- Never print, copy or write a key. Source keys live in environment variables that `audit.toml`
  names; the store key is the folder's `key` file or `CLEDION_AUDIT_KEY`, and no source or model
  key may name `CLEDION_AUDIT_KEY`.
- Keep the audit folder out of synced folders (OneDrive, Dropbox, iCloud): a sync client copies
  the store and the key off the machine.
- The tool never follows a link in the audit folder: a link where a file or folder of its own
  belongs is refused with `link_in_folder` before anything is read or deleted.
- A person decides: that the company allows reading its traces (`consent = true`), what a card
  says (task, error cost, who can label, data rights), and each settled answer. Ask; never fill
  these in yourself.
- Roles are job titles, never names. Nothing in the tool scores a person.
- One process holds a folder at a time: a second gets `audit_folder_busy`.

## The envelope and exit codes

`--json` prints `{"format": "cledion.cli.v1", "cledion", "command", "argv", "ok", "exit",
"result", "lines", "error"}`, the Python CLI's envelope. `error` is null when `ok`, else
`{"code", "exit", "message"}` (and `type` for exit 4). Exit codes: 0 done, 1 refused, 2 usage
(a wrong call, a setting out of range, a wrong place), 4 unexpected (a bug), 130 interrupted.
Codes are lower snake case. Act on `error.code`; a refusal's reason is in `lines` and on the last
stderr line, `cledion-audit <command>: <code>: <reason>`. `--help` and `--version` with `--json`
come in the envelope too. Opening the store may print one line from SQLCipher on stderr about
its HMAC check; it is not an error.

## The steps

1. **Make the folder.**
   `cledion-audit init <dir> --name "<audit name>" [--window-days 30] [--window-end <RFC 3339>]
   [--privacy strict|standard] [--content redacted|none] [--region eu-central-1]`. It writes
   `audit.toml`, a `key` file (none when `CLEDION_AUDIT_KEY` is set) and the encrypted
   `store.db`. The folder is made owner-only (mode 0700 on Unix, a protected DACL for the current
   user on Windows) and read back; when that fails no key file is written
   (`owner_only_unavailable`): set `CLEDION_AUDIT_KEY` and run `init` again. `result.protection`
   says `owner_only` or `not_set`. An `init` that stopped part way is finished by the next one,
   which keeps its key. `--window-end` audits a past period; without it the window ends at the
   clock. `--content` is the company's choice, written to `audit.toml` as `content`: `redacted`
   (the default) stores the calls' prompts and answers, redacted and encrypted; `none` stores
   none of them. Under `none` each call still keeps its external trace and span ids, its process
   key, its prompt's name and version, its span name, provider and model, its token counts,
   cost, times and status, the keyed hashes of the user and session groups, and a keyed
   fingerprint of its input to count repeats (all deleted at `close`). A `none` read clears
   content only when it writes rows (even rows the store already holds): its first write clears
   the prompts, tools and answers earlier reads stored from that source. A read that finds no
   row, or stops before its first write, clears nothing. It clears the calls only: frozen cases,
   imported predictions and labels stay until `close`. Under `none`
   every command that needs content refuses with `content_not_stored` (exit 1) and changes
   nothing.
2. **Name the sources** in `audit.toml`, one `[[source]]` each (its header has examples):
   - API: `kind = "langfuse"` with `host`, `public_key_env`, `secret_key_env`;
     `kind = "langsmith"` with `host`, `api_key_env` (and `tenant_id_env`);
     `kind = "datadog"` with `host`, `api_key_env`, `app_key_env`.
   - Files: `kind = "otel"`, `"bedrock"` or `"vertex"` with `path` (a folder or a file,
     relative to the audit folder or absolute).
   - `consent = true` once the person has confirmed the sentence in the header. Without it
     `read` refuses the source and `probe` does not look at it; setting it back to false
     withdraws it in the store too.
3. **Look before reading.** `cledion-audit probe --offline` says per file source how many calls
   carry their input, output, tokens, cost, latency, trace ids, sessions and users, and the
   switch at the source that fills a missing field.
4. **Read.** `cledion-audit read` (add `--offline` to read only the files). Files are read in
   place; an API source is checked once, then pulled from where its last complete pull ended.
   Reading again stores nothing twice. A source whose every pull is refused as too long
   (`pull_too_long`) gets `--reset-resume <n>` (its number in `audit.toml`, from 1): the next
   pull reads the window again, and each source's `resume_reset_at` and `resume_reset_from` say
   when that was done and where the missed traces, if any, begin. A file source's path, or a
   file given with `--file` or `--from`, is refused with `link_in_path` when a link is on it.
5. **Map.** `cledion-audit map --offline` writes `map/map.json` and `map/map.html` (one page,
   no script, nothing loaded from the network): each process with its requests a day, monthly
   cost, models, latency, errors, repeated inputs and card status; the flags each process
   raised (repeated requests, errors and retries, a long shared prefix, a top-tier model on a
   short output, a source that deletes its traces soon), each with its evidence and effect; and
   the ranking: each process measurable or mapped only with its reasons, the measurable ones by
   cost with their estimated outcome (`worth_measuring`, `unlikely_to_pay` or `measure_to_know`,
   "if quality holds", never a quality figure or a move) and up to 5 proposed to measure. It
   reads the bundled thresholds and estimates and the money defaults (`money-defaults.json` when
   the folder holds one), and `map.json` records the defaults' hash and the read of the store it
   was made from. It removes `map/money.json`, whose figures came from the map it replaces: run
   `money` again after it. A call whose process name or model name is not plain text, or whose
   tokens, cost or latency are out of range, is left out of the counts: `map.json`'s
   `calls_left_out` says per process how many and why, and a process with no usable call left is
   mapped only.
   Under `content = "none"` no reply is stored, so every process is mapped only. Give processes
   to later commands by key (`prompt:invoice-extract`) or label (`invoice-extract`).
6. **Card.** `cledion-audit card draft --process <p> --template --offline` writes
   `drafts/<process>.card.json` to fill by hand (a process that has a card gets its current
   content, said in `existing_card`); with `--provider anthropic|openai|ollama|
   openai-compatible --model <m>` (key from `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or
   `--key-env`) a model drafts it from redacted samples. The person fills it in; then
   `cledion-audit card confirm --process <p> --file <audit-folder>/drafts/<process>.card.json`
   confirms it and writes `cards/<process>.json` (`--file` is read from the folder the command
   runs in, not from `--dir`). `card_incomplete` names what is missing. `card show` prints it.
   `<process>` in file names is the label as a file name and the first 32 hex characters of the
   key's SHA-256 (`invoice-extract-1a2b3c4d5e6f708192a3b4c5d6e7f809`), so two processes whose
   labels read alike never share a file; take the names from `result.file`.
7. **Freeze.** `cledion-audit freeze --process <p> [--weeks N] --offline` cuts the newest weeks
   into a test set and writes `testsets/<process>/<process>-test-set-v<N>/`. Under 300 usable
   cases it refuses (`test_set_too_small`, with the counts); the same cases under the same card
   again are refused too (`test_set_unchanged`). A frozen set whose folder went missing is written
   again (`written_again`).
8. **Outbox.** `cledion-audit outbox --offline` lists every file that would leave, with its size,
   SHA-256 and case count, and three sample cases exactly as they would leave. It counts the
   secrets, email addresses and phone numbers a strict pass still finds, and lists links and
   folders an export left part way under `flagged`. Show it to the person before anything is
   sent; resolve every warning first.
9. **Answers.** After the measuring job, `cledion-audit answers import --process <p> --from
   <folder with predictions.json and predictions.jsonl> [--deletion-record <file>] --offline`.
   The set is found by its hash; the job's deletion record (the measuring job's
   `DeletionRecord` 1.x) is checked and kept as `measuring-job/deletion-record.json`. The same
   answers imported again are accepted.
10. **Settle.** `cledion-audit settle queue --process <p> [--pass first|second] --offline` writes
    `settle/<process>-<pass>.json` (`--out` may name another `.json` file in `settle/`, never
    one outside: the queue holds case inputs). Each person sets `role` and, per case, `choice` (the index of
    the right answer in `options`) or `own_answer`; then `cledion-audit settle import --file
    <audit-folder>/settle/<process>-first.json --file <audit-folder>/settle/<process>-second.json
    --offline`. Once both are done the labels are written under
    `labels/<process>/`.
11. **Verdict.** `cledion-audit verdict --process <p> --margin <m> --bar <b> --offline` puts the
    exchange folder together under `verdicts/<process>/` and runs `cledion verdict` on it. The
    tool finds `cledion` in the PATH's absolute folders (a relative entry is refused with
    `path_entry_relative`), prints the path it runs, and gives it only a short list of
    variables (PATH, HOME, the locale, the temporary folder and Windows' own): never the store
    key or a source's key. Without `cledion` it refuses with `cledion_not_on_path` and the two
    commands to run. `--file <verdict.json>` imports a verdict made elsewhere (2 MiB at most).
    The accepted verdict is kept as `verdicts/<process>/verdict-<id>.json`, written only once
    the store holds it.
12. **Close.** `cledion-audit close --yes --offline` overwrites and removes the store and the
    key, removes `audit.toml`, the map, the drafts and the queues, keeps `cards/`, `testsets/`,
    `answers/`, `labels/`, `verdicts/`, `report/` and `measuring-job/`, and writes
    `deletion-record.json` (what was deleted with its size, the hash of each kept file, when,
    and `key_source`). It hashes what it keeps and records what it will delete in
    `deletion-record.partial.json` before deleting anything; a `close` that stops part way is
    finished by running `close --yes` again, and every other command refuses with
    `close_unfinished` until then. Files the tool did not write stay where they are and are
    named in the record. When the key came from `CLEDION_AUDIT_KEY`, close cannot delete it.
    A `close` that stopped after publishing its record is finished by `close --yes` again too.
    When a file close deleted is still there afterwards, the record says so and close ends
    with `deletion_not_verified`.

`cledion-audit report --offline` writes the report: `report/report.json` (`cledion.audit_report`
1.1.0, its schema in `kit/shared/schemas/audit/`), `report/report.html` and `report/report.pdf`.
1.1.0 only adds optional members to the schema committed as 1.0.0: each source's `read_with`
(in `data_flows.sources`), and `data_handling`'s `predictions_imported` and `settled_answers`.
(Section 7's `candidate` came after the first 1.0.0 schema, and the schema committed as 1.0.0
already lists it.) Every 1.1.0 report carries `read_with` and both counts, so a program that
checks reports against 1.0.0's schema and refuses members it does not know refuses every 1.1.0
report: give it the 1.1.0 schema. A program that skips members it does not know reads every
1.0.0 member as before.
It reads the store's counts, `map/map.json`, `map/money.json` when `money` wrote one,
`money-defaults.json` when the folder holds one,
the outbox's file list and both deletion records, so run it before `close`. A link in place of
any of these files, or of a folder on the way to one, is refused with `link_in_folder`. Section
8 also names each predictions file in the folders where `answers import` keeps its checked
copies, `answers/<process>/<labelling id>/`, by its path and size, without reading it. It lists
only those folders: a staging folder an interrupted import left, which close removes, is never
opened, and no file anywhere else under `answers/` is named. A file placed by hand in such a
folder is named like the import's own, and the sentence says so: it does not show that
`answers import` wrote each file. A map made for another audit, window, read of the store or
money defaults, or naming a process the store does not hold, is refused with
`map_file_mismatch`; a map holding an estimate the map does not make (a measured basis, a
move, or a verdict its money does not give) with `map_file_invalid`: run `map`, then `money`,
then `report`. Money figures not made from this `map/map.json`, store and money defaults, or
whose outcome differs from the map's, are refused with `money_file_mismatch`: run `map`, then
`money`, then `report`. Each process's outcome comes from the map, never from `money.json`.
Once `report` holds the folder, a refusal names each report file this run did not
write, as left from an earlier run; it names no link and nothing outside the folder. A refusal
because another process holds the folder (`audit_folder_busy`) names none, since that process
may be writing them. So a handoff checks the command's result (exit 0, or `ok` in `--json`),
not only that the report's files exist. A deletion record that breaks a rule its writer keeps
is not printed: the report names it with `deletion_record_inconsistent`.

`cledion-audit money --offline` takes the money model's figures for each measurable process from
`map/map.json`, once that file is checked against the store and `money-defaults.json` when the
folder holds one (else the bundled file), and writes `map/money.json` (`cledion.audit_money`
1.1.0, its schema in `kit/shared/schemas/audit/`) with the map's hash: per process the candidate
the map shows, the low, expected and high saving a month with every cost line and assumption,
and its outcome. Nothing is measured yet, so each is priced in the estimated mode, if quality
holds. Run it after `map` and before `report`; after the defaults change, run `map`, then
`money`, then `report`. It refuses with `money_no_calls` when the window holds no call,
`money_map_missing` before `map` has run, and `money_nothing_to_price` when no process could be
priced (each one's reason named). `close` deletes `map/money.json` with the map.

## Reading the company's code

`cledion-audit scan <folder> --offline` reads a repository's Python, JavaScript and TypeScript
where it is, never running or writing anything in it, and writes `scan/<name>.json.sealed`: the
`cledion.audit_scan` file (schema in `kit/shared/schemas/audit/`), sealed under the audit's key.
It lists every AI call, the processes (a call's function, or each caller of a wrapper), the
places of hard-coded keys (never their value), the tracer's line, and for each process "can
move", "test first" or "keep" by the rules of `kit/config/audit/move-rules.json`, with reasons,
the candidate model and the problems. `--git <url>` clones with the system git (depth 1, no
tags, no hooks, no filter driver such as Git LFS: a file kept in LFS is read as its small pointer
text) into `repos/<name>`; `close` removes the clone and the scan files. The address carries no
user name, token or password (an `ssh` user name aside): git reaches a private repository
through the company's git credential helper. Links are never followed, in the walk and in the
code a model reads; `.env` files, keys and files over 2 MiB are never read; tests are left out
unless `--include-tests`. `--understand --provider <p> [--model <m>]` sends each process's
capped, masked slice to the company's own model (its key only from the provider's variable or
`--key-env`): the run prints the count, tokens and cost, and every file each process would
send with its size, and refuses with `yes_required` until `--yes` is given; `--max-processes`
(default 200) caps it. Without the model's key, `--understand` refuses with
`model_key_missing`: run `scan` without `--understand` for the code facts alone. Nothing waits
for input.

A call made through a helper, a wrapper or another file can hide from the scan, so the scan also
lists every import of an AI library as a lead (`leads`: path, line, library, `priced`, and a
`state` of `explained_by_scan`, `explained_by_agent` or `not_explained`), and the summary counts
them. When no call was found and a lead is not explained, the summary says the zero is not
trustworthy until those places are read: follow `kit/AGENTS.md`, "Checking a scan".

A lead has two kinds (`kind`): `import`, and `provider_url`, a string literal holding a
provider's address (`api.openai.com`, `api.anthropic.com` and the others of the catalog's
table), which a raw HTTP call may use; comments and docstrings make none. Only an `--add` entry
that names a `provider_url` lead explains it, and the summary marks it `(provider address)`;
such an entry may point at an SDK call of another family without `library_mismatch`.

`--add <file>` gives the scan the calls an agent read, as `{"calls": [{"path", "line", "text",
"call", "library", "method", "explains"}]}`, written outside the repository and the audit
folder; `text` is the line at `line` as written, trimmed at both ends. Each entry is checked on
its own: the file must be one the scan read, a call with that callee must start on that line,
the line must read as `text`, the library must be one the catalog knows and the method a method
name, and one of the leads it explains (`path:line`) must be of its library; on a call the
catalog knows, the library must be of that call's family. Entries on one call each count, and
the call is read as the first accepted one says. A checked call is read like
any other. An entry that fails explains nothing and is listed in
`additions_rejected` (its path cut to 200 characters, control characters dropped) with its code
(`not_walked`, `no_matching_call`, `line_changed`, `library_unknown`, `method_invalid`,
`lead_not_found`, and `library_mismatch`: no lead it explains has its library, or the catalog
knows the call as another family's), and the rest of the run goes on. Acceptance is read from
`additions_rejected`: `found_by` only says which source gave the call kept, and an accepted
entry on a call the catalog knows shows `found_by: scan`. While the code is unchanged, pass the
file again on every scan of it: without it, the calls only its entries found are gone and the
leads they explain are `not_explained` again. An entry is tied to lines, not to its call: its own
line and those of the leads it explains. After the code changes, an entry is refused with
`no_matching_call` (its call moved or went), `line_changed` (another call with that callee now
starts on its line, but the line reads differently), `not_walked` (its file was renamed or
removed) or `lead_not_found` (a lead it explains moved). One limit: a line that reads exactly the
same is still accepted. So after a change the agent checks the scan again without `--add` and
writes the entries afresh. The file is deleted when no entry is needed any more, and at the
latest when the audit is closed: `close` does not remove it.
A file that does not parse, or holds arrays where objects belong, refuses the whole run with
`additions_invalid`.

## The review page

`cledion-audit review --offline` serves the page people use for steps 5, 6 and 10 in a browser on
the same computer, and holds the folder like any command until it stops. It listens on
127.0.0.1 only, on a random port, and prints on stderr two addresses, one for person A and one
for person B, each under its own random path with a token that works once: the first visit
trades it for a session cookie kept to that path, and the token leaves the address. Pages: the
processes of the map; a process's card (start a blank one, edit, save, confirm: the same code as
`card draft --template` and `card confirm`, writing the same files, the draft under `drafts/`
included; a confirm from a page opened before the card last changed, in another tab say, is
refused with `card_changed`: open the card again, then confirm); settling the newest answers
blind, person A every case and person B the same first cases, each at their own address, which
reads and writes their own answers only, with "neither" and an own answer; and the labels 1.1
(what `settle import` writes), written again whenever an answer or a role changes once every
case is settled; the old labels are removed before the change, so a rewrite that fails leaves
none (write them again from the list's page). Under `content = "none"` the
settle pages refuse with `content_not_stored`, as `settle queue` and `settle import` do; the
processes and the card still work. While the page runs, every other command on the folder is
refused with `audit_folder_busy`: stop the page (Ctrl-C), run the command, then start it again.
It answers only to `127.0.0.1:<port>` or `localhost:<port>`, takes a change only with its CSRF
token from its own pages, sends no CORS header, and logs one line per request: method, page and
status. Ctrl-C stops it at once (exit 130). After 30 minutes without a request it stops too
(exit 0): it waits up to 30 seconds for the connections still open, then cuts those left. Those
30 seconds bound the connections' sending and receiving only: a page's work already running (a
save, a confirm, an answer) is not cut, and the folder is handed over when it returns. Either
way the folder is free when it exits. Never start it on a machine other than the company's, and
give each address only to its person. A person settles; an agent only starts the page and gives
them the addresses.

## Codes to expect

| Code | Exit | What to do |
|---|---|---|
| `not_an_audit_folder` | 2 | wrong `--dir`, or `init` first |
| `config_invalid` | 2 | fix the named field of `audit.toml` |
| `folder_not_empty`, `audit_exists`, `store_without_key` | 1 | `init` wants a new or empty folder |
| `owner_only_unavailable` | 1 | set `CLEDION_AUDIT_KEY` and run `init` again |
| `audit_folder_busy` | 1 | another `cledion-audit` holds the folder; wait for it |
| `key_env_invalid` | 2 | `CLEDION_AUDIT_KEY` is not 64 hex characters, or a key variable names it |
| `key_missing`, `key_permissions`, `key_invalid`, `key_exists` | 1 | restore the key file (owner-only) or set `CLEDION_AUDIT_KEY`, not both |
| `link_in_folder` | 1 | put the file or folder itself where the link is |
| `link_in_path` | 1 | a link is on the path given or on a source's path: give the path itself |
| `hard_link_in_folder` | 1 | the key or the store has another name: put a copy of its own in the folder, then `close` again |
| `consent_required` | 1 | ask the person; set `consent = true` |
| `source_key_missing`, `model_key_missing` | 1 | the named environment variable is not set; for `scan`, run it without `--understand` for the code facts alone |
| `offline` | 1 | the step needs the network: run it without `--offline` if allowed |
| `process_unknown`, `process_ambiguous` | 1 | see `map`; give the key |
| `card_incomplete`, `card_not_confirmed`, `card_file_invalid`, `data_restricted` | 1 | back to the person and the card |
| `card_changed` | 1 | the review page's card changed after its page was opened: open the card again, then confirm |
| `test_set_too_small`, `test_set_unchanged` | 1 | read more traces, or other `--weeks` |
| `source_unknown` | 2 | `--reset-resume` takes a source's number in `audit.toml`, from 1 |
| `source_not_read`, `file_source`, `pull_under_way` | 1 | only an API source that has been read has a resume point to reset |
| `predictions_*` (`predictions_no_test_set`, `predictions_invalid`, ...) | 1 | the answers are not this set's, or not whole |
| `answers_differ`, `deletion_record_invalid`, `deletion_record_differs` | 1 | the answers or the job's record are not the ones kept |
| `out_outside_folder` | 2 | `--out` names a `.json` file in `settle/` |
| `role_missing`, `answer_ambiguous`, `choice_out_of_range`, `queue_file_invalid` | 1 | fix the queue file |
| `label_options_differ` | 1 | a case's `options` were changed: write the queue again with `settle queue` and fill it without changing them |
| `labels_missing`, `cledion_not_on_path`, `path_entry_relative` | 1 | settle first; fix the PATH; the `cledion` package is not published yet, so tell the person the printed steps |
| `verdict_exchange_mismatch` | 1 | the verdict `cledion` wrote names other predictions, labels, margin or bar, or holds no bar: check which `cledion` ran, then run `verdict` again; nothing was stored |
| `outside_folder` | 1 | close's unfinished record plans a path outside the folder: nothing was deleted; ask the person, never edit the record to get past it |
| `money_no_calls` | 1 | the window holds no call: read the traces first |
| `money_map_missing` | 1 | `money` prices what the map estimated: run `map` first, then `money` |
| `money_nothing_to_price` | 1 | no process could be priced (each one's reason is named): see `map` for why |
| `money_defaults_unreadable` | 1 | `money-defaults.json` in the folder cannot be read: fix its permissions, or remove it for the bundled file |
| `money_defaults_too_large` | 1 | `money-defaults.json` in the folder is larger than a defaults file can be: put the money defaults' own file back |
| `money_defaults_invalid` | 1 | fix the named field of `money-defaults.json` in the folder, or remove it for the bundled file |
| `map_money_defaults_invalid` | 1 | `map` found the money defaults invalid (the message names the field): fix `money-defaults.json` in the folder, or remove it for the bundled file |
| `map_input_invalid` | 1 | the window holds more than 1,000 processes, or counts the map cannot hold: shorten `window_days` in `audit.toml`, then `map` again |
| `money_file_invalid` | 1 | `map/money.json` is not the money model's file: run `map`, then `money`, then `report` |
| `money_file_mismatch` | 1 | `map/money.json` was not made from this `map/map.json`, store and money defaults: run `map`, then `money`, then `report` |
| `content_not_stored` | 1 | `audit.toml` sets `content = "none"`, so `freeze`, `outbox`, `answers import`, `settle queue`, `settle import` and `verdict` (except `verdict --file`) refuse and change nothing; only the company may set `content = "redacted"` |
| `port_unavailable` | 1 | `review` found no free port on 127.0.0.1: free one, then start it again |
| `map_file_invalid` | 1 | `map/map.json` is not the map's file, or holds an estimate the map does not make: run `map`, then `money`, then `report` |
| `map_file_mismatch` | 1 | `map/map.json` was made for another audit, window, read of the store or money defaults: run `map`, then `money`, then `report` |
| `flag_date_invalid` | 1 | a flag in `map/map.json` names a date the report cannot read: run `map` again |
| `outbox_file_invalid` | 1 | a cases file under `testsets/` holds a line that is not JSON: freeze the set again |
| `yes_required` | 2 | `close` needs `--yes`; `scan --understand` printed the calls, tokens, cost and the files each process would send: show the person, ask, then add `--yes` |
| `scan_folder_missing`, `scan_folder_unreadable` | 1 | give `scan` the repository's folder itself (a link is not followed) |
| `git_url_invalid`, `git_missing`, `git_clone_failed`, `repos_not_ours` | 1 or 2 | give `--git` an address without a user name, token or password; git must be installed and reach it with the company's own access (a credential helper) |
| `additions_invalid` | 1 | the `--add` file is not valid JSON of its shape (`lines[0]` says where): fix it and run `scan` again |
| `move_rules_invalid`, `move_rules_unreadable`, `estimates_invalid` | 1 | the bundled rules or estimates are broken: a build problem, report it |
| `closed_already`, `close_unfinished` | 1 | `close` runs once; finish one that stopped with `close --yes` |
| `deletion_not_verified` | 1 | the record is written: its entries with `verified` false name what is still there; ask the person |
| `record_invalid` | 1 | the folder holds a deletion record that does not match it: ask the person, never remove it to get past |
| `file_too_large` | 1 | the file given is larger than that kind of file can be |
