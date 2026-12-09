# Running an audit with `cledion-audit`: a guide for AI agents

This file is for any AI agent (Claude, ChatGPT or Codex, Cursor and others) asked to run an
audit with the `cledion-audit` command-line tool. Read [README.md](README.md) first: it explains
the tool, the settings and the files. This file says what you run, what you read back, and where
you stop and ask a person.

## Your job

Run the audit's commands in order on the company's computer, check each result, and hand the
person the report. Every decision that belongs to the company is made by a person at the company,
never by you.

## Always and never

- **Always add `--json`.** The command then prints exactly one JSON object on stdout. Read it;
  do not parse the plain-text lines. Progress and the reason for a refusal also go to stderr.
- **Always add `--offline`,** except for the steps that need the network: `read` of a trace
  service, `card draft` with a model, `scan --understand` (the company's own model) and `scan
  --git` (a clone from the company's git host). Run those without `--offline` only after the
  person has said yes to that step.
- **Always pass `--dir <audit-folder>`** (except for `init`, which takes the folder as its
  argument).
- **Never print, copy, log or write a key**: not the store's `key` file, not
  `CLEDION_AUDIT_KEY`, not a source's or a model's key. `audit.toml` names environment variables;
  it never holds a key. Never name `CLEDION_AUDIT_KEY` as a source's or a model's variable.
- **Never make a person's decision yourself.** Consent, the card's fields, the settled answers,
  what may leave the computer, the margin and the bar, and closing are the person's. Ask with the
  questions below and wait for the answer.
- **Roles, not names.** Where the tool asks who (the card's `labelers`, a settle file's `role`),
  write a job title, never a person's name.
- **Do not change the tool's files by hand,** except these: in `audit.toml`, the `[[source]]`
  blocks and their `consent` (step 2), and nothing else in it unless the person asks; the card
  draft (step 8); the settle queue files (step 12). Never edit or remove `deletion-record.json`
  or `deletion-record.partial.json`.
- **Keep the audit folder out of synced folders** (Dropbox, iCloud Drive and the like). The audit
  folder, and the folder it sits in, must be writable only by the person running the audit.

## Reading a result

Every command prints this envelope with `--json`:

```json
{"argv": [...], "cledion": "0.1.2", "command": "map", "error": null, "exit": 0,
 "format": "cledion.cli.v1", "lines": [], "ok": true, "result": {...}}
```

- `ok` is `true` and `exit` is `0` when the command did its work. Then read `result`.
- When `ok` is `false`, `result` is `null`. Read `error.code` and act on it (see
  [Every error code](#every-error-code)). `lines[0]` is the reason, in words. `error.message` is
  the same reason; `error.exit` repeats `exit`.
- `exit` is 1 when the tool refused (a check failed, a setting or a person's answer is missing),
  2 when the call itself is wrong (an unknown option, a wrong setting in `audit.toml`, a folder
  that is not an audit folder, a missing `--yes`), 4 for an unexpected error (a bug; `error.type`
  names its kind), 130 when interrupted. The code table below gives each code's exit.

## Setup check

Run this first:

```sh
cledion-audit --version --json
```

Expected (the platform and machine are those of the computer):

```json
{"argv":["--version"],"cledion":"0.1.2","command":"","error":null,"exit":0,"format":"cledion.cli.v1","lines":[],"ok":true,"result":{"machine":"x86_64","platform":"linux","version":"0.1.2"}}
```

If the command is not found, the tool is not installed or not on the `PATH`: follow
[README.md, Requirements and install](README.md#requirements-and-install), or ask the person
where it is. On Windows the program is `cledion-audit.exe`.

## The sequence

`<audit-folder>` is the audit's folder. `<process>` is a process key from the map, such as
`name:doc-type-classify` or `prompt:ticket-fields` (the part before `:` depends on the source).
Put a key or label with spaces in quotes. Run the steps in order. Where a step says **Stop and
ask**, ask the question as written (fill in the parts in `<>`), and wait. The steps have the same
numbers as in [README.md, A real audit](README.md#a-real-audit-step-by-step).

Which steps to run:

- the company only wants estimates: steps 1 to 6, then 14 and 15. If it may measure later, run
  steps 7 to 10 for the test sets it will need, and never step 15 until it has measured: `close`
  removes `audit.toml`, the key and the store, so `answers import`, `settle` and `verdict` cannot
  run in the folder after it;
- the company measures: every step;
- the person chose `--content none` at step 1: steps 1 to 6, then 14 and 15. Never run steps 7
  to 13: `freeze`, `outbox` and the measured steps refuse with `content_not_stored`.

### 1. init: make the folder

**Stop and ask:** "What should the audit be called, and which period should it read: the last 30
days, or a period ending on a date you name? Should the tool remove email addresses and phone
numbers before storing (strict, the default) or keep them encrypted (standard)? Should it store
the redacted prompts and answers (redacted, the default), or none of them (none; then no test set
can be made, and calls read under none never get their content back)?"

```sh
cledion-audit init <audit-folder> --name "<audit name>" --json --offline
```

Add `--window-days <days>`, `--window-end <time, e.g. 2026-11-30T00:00:00Z>`,
`--privacy standard` or `--content none` as the person chose. The folder must be new or empty.

Read: `result.files` (`["audit.toml", "key", "store.db"]`), `result.key` (`file`: the key is the
folder's `key` file; `environment`: it comes from `CLEDION_AUDIT_KEY`), `result.protection`
(should be `owner_only`), `result.consent_text` and `result.file_consent_text` (the consent
sentences).

Check: `ok` is true. If `protection` is `not_set`, tell the person the folder could not be made
owner-only. Tell the person once: the audit folder, and the folder it sits in, must be writable
only by them; the tool's checks against links protect the audit only then.

### 2. Sources: name them and get consent

Ask the person where the traces are: folders of exported files (OpenTelemetry, Amazon Bedrock,
Vertex AI) or a trace service (Langfuse, LangSmith, Datadog). If they have none yet, tell them
about the capture recipe ([README.md, Traces](README.md#traces-and-what-to-do-if-you-have-none-yet))
and stop until they have traces.

**Stop and ask, once per source:** "Do you confirm this for <source, e.g. the OpenTelemetry
export in /data/traces>: '<result.file_consent_text for files, or result.consent_text for a
trace service>'? I will add this source with consent = true only if you say yes."

Add one `[[source]]` block, with `consent = true`, to the end of `<audit-folder>/audit.toml` for
each source the person confirmed, as in [README.md, Connecting traces](README.md#connecting-traces).
Leave out every source the person declined: a block with `consent = false` makes `read` refuse
with `consent_required` after reading the others. On Windows, write paths with forward slashes
or in single quotes (a backslash in a double-quoted TOML string breaks the file). For a trace
service, the person sets the environment variables that hold the keys; never ask them to tell you
a key.

### 3. probe: look before reading

```sh
cledion-audit probe --dir <audit-folder> --json --offline
```

Read: `result.sources[]`. Each has `source` (its number), `kind` and `status`: `probed`,
`refused` (with `code`, such as `consent_required`), `not_probed` (a trace service; `code` is
`offline` under `--offline`) or `unreadable` (with `code`; a `path` that does not exist, say). For a probed
source, `probe.calls`, `probe.files` and `probe.fields[]` (each `field`, `present`, `missing`,
and `fix`: what to switch on at the source).

Check:

- every file source is `probed`. Tell the person which fields are missing and the `fix` for
  each. Missing input or output limits the test set;
- a trace service is always `not_probed`: that is expected. Its check is step 4's result;
- **no traces yet:** a file source that is `probed` with `probe.calls` 0 has no traces (`read`
  would then refuse with `no_files` when the folder holds no trace file, or `no_calls` when its
  files hold no call). **Stop and ask:** "The source <source> holds no traces yet.
  Does your app record its AI calls somewhere else? If not, the capture recipe in `capture/`
  sets up recording; run your app with it for a while, then we read again. Shall I stop here?"

### 4. read

```sh
cledion-audit read --dir <audit-folder> --json --offline
```

With `--offline`, a trace service is skipped (`status` `skipped`, `code` `offline`). To read the
trace services, run `read` without `--offline`; it then contacts **every** trace service in
`audit.toml` with consent. **Stop and ask first:** "Reading now contacts <every trace service
with consent, each by kind and host>. May I contact each of them now?" Run it only if the person
says yes to all of them; if they decline one, remove that source's block and ask again.

Read: `result.traces_in_window`, `result.processes`, `result.calls_with_content`, and per source
`result.sources[]` with `status`, `calls`, `inserted` (new calls stored) and `bad_lines`.

Check: `traces_in_window` is above 0. If it is 0, either the window does not cover the traces
(tell the person, and check `--window-end`), or there are no traces yet (step 3's question). On
`pull_too_long`, see the code table.

### 5. map

```sh
cledion-audit map --dir <audit-folder> --json --offline
```

Read: `result.processes[]`, each with `key`, `label`, `requests_per_day`, `monthly_cost_usd` and
`card_status`; `result.traces`; `result.files` (`map/map.json`, `map/map.html`);
`result.flags` (each with `process_key`, `kind`, evidence and effect); and `result.ranking`:
`measurable[]`, each with `process_key` and `estimate` (`verdict`: `worth_measuring`,
`unlikely_to_pay` or `measure_to_know`, and `premise`, "if quality holds"), `mapped_only[]`, each
with `process_key` and `reasons` (such as `too_few_cases`, `output_not_recorded`), and
`proposal`, the ranking's sentence. Each plain-text line ends with the process's estimated outcome.
Also `result.calls_left_out[]` (per process, the calls no count may hold, left out of the counts,
and why) and `result.removed`: `["map/money.json"]` when `map` removed the money file made from
the map it replaces (run step 6 again after it).

Check: show the person the processes, their estimated outcomes and the proposal. An estimated
outcome is never a recommendation to move: say "if quality holds". **Stop and ask:** "Which of
these processes should the audit look at closely (a card and a test set)?" A test set needs at
least 300 usable calls in the window. Under `content = "none"` every process is mapped only:
skip the question.

### 6. money

```sh
cledion-audit money --dir <audit-folder> --json --offline
```

Read: `result.files` (`["map/money.json"]`), `result.processes[]` (each process priced, with its
candidates, its low, expected and high saving a month and its outcome), `result.not_priced[]`
(each process not priced, with `process_key` and `reason`: the map's code, such as
`map_cost_unknown`, or `out_of_scope` and the reasons of a process mapped only),
`result.defaults_file` (`bundled`, or the folder's `money-defaults.json`), `result.defaults_sha256`
and `result.map_sha256` (the map the figures were taken from).

Check: on `money_nothing_to_price` (no process could be priced), go on: it is not an error to fix.
On `money_map_missing`, run step 5 first. On `map_file_mismatch` (the money defaults changed, or a
`read` came, after `map`), run step 5, then this step again. A negative saving means the small
model would cost more than today. The figure covers only calls read from traces, so a tracer goes
in each process the scan lists: say so when you show it, with the processes not priced.

### 7. card draft

```sh
cledion-audit card draft --dir <audit-folder> --process <process> --template --json --offline
```

(To draft with a model instead, ask the person first; then run without `--offline` and without
`--template`, with `--provider <anthropic|openai|ollama|openai-compatible> --model <model-name>`.
It sends a few redacted sample calls to that provider.)

Read: `result.file` (the draft's path, relative to the audit folder), `result.process_key`,
`result.existing_card` (true: the process already had a card, and the file holds it).

### 8. card confirm: fill and confirm

**Stop and ask:** "For the process <process>, please tell me:
(1) what it does, in one sentence;
(2) what its answer is: plain text, JSON, one label from a fixed set, or something else;
(3) which parts of its answer should be checked: for each, its name, its kind (text, name,
number, date, boolean, choice, quote, list or object), whether it is required, and a one-sentence
description; for a choice, every allowed choice; for a part inside a list of objects, the list
and the member;
(4) what its input holds, if you want to name its parts (the same four things each);
(5) any rule its answer always follows, in one sentence each;
(6) what a wrong answer costs: low, medium or high;
(7) who at your company can tell a right answer (a job title, not a name);
(8) whether the company may use these calls for a test set: allowed or restricted;
(9) whether the people in these calls are the people the data is about, such as customers in a
chat (then the test set keeps each person's calls together)."

Write the answers into the draft file, as [README.md, The process card](README.md#the-process-card)
shows:

- (1) `task`; (2) `output_kind` (`text`, `json`, `label` or `other`); (6) `error_cost`;
  (7) `labelers`; (8) `data_rights`; (9) `users_are_subjects` (`true` or `false`);
- (3) `output_fields`: each `{"name", "kind", "required", "description"}`; a choice field's
  allowed choices go in its `description` (the card has no other place for them); a member of a
  list of objects gets `"path": "/<list>"` and `"item": "/<member>"`, never a name like
  `list[].member`;
- (4) `input_fields`, the same shape; (5) `rules`: each `{"text": "<rule>", "evidence": []}`;
- the notes (`error_cost_note`, `data_rights_note`) and `open_questions` if the person says more.

Keep every other member as it is, and add none. Show the person the filled card. **Stop and ask:**
"Is this card right? May I confirm it?"

```sh
cledion-audit card confirm --dir <audit-folder> --process <process> --file <audit-folder>/<result.file from step 7> --json --offline
```

Read: `result.file` (`cards/<name>.json`), `result.confirmed_at`, `result.data_rights`.

Check: if `error.code` is `card_incomplete`, `lines[0]` lists the missing fields: ask the person
for them. `card confirm` checks only that `task`, `error_cost`, `labelers` and `data_rights`
are filled (`data_rights` not `unknown`), that `output_fields` is not empty when `output_kind`
is `json`, and that the file keeps the draft's shape (each field has its four members). It does
not check that the fields match the answers: `freeze` does.

### 9. freeze: a test set

```sh
cledion-audit freeze --dir <audit-folder> --process <process> --json --offline
```

Read: `result.cases`, `result.window_weeks`, `result.folder` (where the test set is),
`result.cases_sha256`, `result.version`, and `result.counts` (`traces`, `unusable`,
`near_duplicates`, `cases`).

Check: on `test_set_too_small`, tell the person the counts in `lines[0]`; the fix is more traces
or other `--weeks <n>`. On `test_set_unchanged`, this test set exists already: go on. On
`test_set_no_output_fields`, no output field of the card is in the answers: go back to step 8
with the person.

### 10. outbox: check what would leave

```sh
cledion-audit outbox --dir <audit-folder> --json --offline
```

Read: `result.files[]` (each `path`, `bytes`, `sha256`, and for a cases file `cases` and `found`:
the `secrets`, `emails` and `phones` a strict pass still finds), `result.samples[]` (previews of
the first, middle and last case of each cases file: `case_id`, `input` and `reference`, each cut
at 240 characters and marked ` [...]` when cut), `result.total_bytes`, `result.warnings`,
`result.flagged`.

**Stop and ask:** show the person the file list, the `found` counts, every warning and flagged
item, and the samples, and say that the samples are previews: each case's full input and its
reference answer (the live system's answer) are in the `cases.jsonl` files listed, and both leave
with the set. Then: "These <n> files (<total_bytes> bytes) would leave this computer for the
measuring job. Please open the files listed to read the cases in full. Do you approve sending
them?" Nothing leaves without a yes, and the tool never sends anything: a person moves the files.

If the company does not measure, go to step 14.

### 11. answers import (measured path only)

After the company has run the measuring job (its runbook is not in this
repository yet), ask the person for the folder
holding `predictions.json` and `predictions.jsonl`, and the job's deletion record if there is one.

```sh
cledion-audit answers import --dir <audit-folder> --process <process> --from <predictions-folder> --deletion-record <record-file> --json --offline
```

(Leave out `--deletion-record` if there is none.) Check: `ok` is true. A `predictions_*` code
means the answers are not for this test set, or not whole.

### 12. settle (measured path only)

Two people answer the cases where the answers disagree. You never answer a case.

```sh
cledion-audit settle queue --dir <audit-folder> --process <process> --pass first --json --offline
cledion-audit settle queue --dir <audit-folder> --process <process> --pass second --json --offline
```

Each writes a file under `settle/`. Give the first file to the first person and the second to the
second. **Stop and ask each:** "Please open <file>. Write your job title in role. For each case,
set choice to the number of the right answer in options (counting from 0), or write your own
answer in own_answer, never both. Do not change anything else. Tell me when you are done."

```sh
cledion-audit settle import --dir <audit-folder> --file <first-file> --file <second-file> --json --offline
```

Read: `result.complete`, `result.settled`, `result.cases`, `result.labels`. When `complete` is
`false`, some cases are not settled yet: ask the two people to finish their own files (what they
filled in stays there; do not run `settle queue` again), then run `settle import` again.

Or start the review page instead: `cledion-audit review --dir <audit-folder> --offline`. It prints
one address per person on stderr. Give each person only their own address, on this computer. It
holds the folder until it stops (Ctrl-C, or 30 minutes without a request).

### 13. verdict (measured path only)

**Stop and ask:** "What margin and what bar should the verdict for <process> use?"

```sh
cledion-audit verdict --dir <audit-folder> --process <process> --margin <margin> --bar <bar> --json --offline
```

It needs `cledion` on the `PATH`. On `cledion_not_on_path`, `lines[0]` gives the two commands to
run instead: tell the person.

### 14. report

```sh
cledion-audit report --dir <audit-folder> --json --offline
```

Read: `result.files` (`report/report.json`, `report/report.html`, `report/report.pdf`),
`result.processes[]` (each `key`, `outcome` and `basis`), `result.quality_measured`,
`result.items_redacted`. `outcome` is `worth_measuring`, `unlikely_to_pay` or `measure_to_know`
with `basis` `estimated` (the map's estimate); a measured outcome with `basis` `measured`;
`out_of_scope` with `basis` null (mapped only); or null when the process was not judged
(`report.json`'s summary gives each process's reason).

Check: `ok` is true. Check the command's result, not only that the files exist: a refused run
may leave an earlier run's files. On `map_file_mismatch` (the money defaults changed, or a `read`
came, after `map`) or `money_file_mismatch` (`map/money.json` was not made from this map), run
`map`, then `money`, then `report` again. Tell the person that an estimated outcome holds only if
quality holds, and that no provider's bill was checked.

### 15. close

**Stop and ask:** "Closing deletes the encrypted store and its key for good. It keeps the
report, the cards, the test sets and any answers, labels and verdicts. Have you kept everything
you need? May I close the audit now?"

```sh
cledion-audit close --dir <audit-folder> --yes --json --offline
```

Read: `result.all_verified` (should be `true`), `result.deleted`, `result.kept`,
`result.record` (`deletion-record.json`), `result.record_sha256`, `result.key_source`.

Check: on `deletion_not_verified`, the record's entries with `verified: false` name what is still
there: tell the person. If `key_source` is `environment`, tell the person to remove
`CLEDION_AUDIT_KEY` from wherever it is kept.

## Checking a scan

`scan` finds the calls its catalog knows. A call made through a helper, a wrapper, a function
another function returns, or another file can hide from it, and the scan then says zero where
there are calls. Every import of an AI library is a **lead**: a place to look. Check the leads
after every scan of the company's code:

1. Run:

   ```sh
   cledion-audit scan <folder> --dir <audit-folder> --offline --json
   ```

   Read `result.leads`. Each lead has `path`, `line`, `library`, `priced` and `state`:
   `explained_by_scan` (a call the scan found in that file has its library),
   `explained_by_agent` (an entry you added explains it) or `not_explained`.
2. For each `not_explained` lead with `priced: true`: open the file at that line. Follow the
   library through helpers, wrappers, returned functions and other files to each call that
   reaches a model, and write one entry per call:

   ```json
   {"calls": [{"path": "app/assist.py", "line": 41,
               "text": "reply = await self._call(model=self.model, messages=messages)",
               "call": "self._call",
               "library": "<the lead's library>", "method": "<the method it reaches>",
               "explains": ["app/assist.py:3"]}]}
   ```

   `path` is relative to the repository, with `/`. `line` is the line where the call starts.
   `text` is the line at `line` as written, trimmed at both ends. `call` is the callee as
   written. `library` is the lead's library. `method` is the library's method the call reaches
   (letters, digits, `_` and `.`). `explains` lists the leads the call explains, each
   `path:line`. Add only lines you have opened and read.

   **Provider addresses.** A lead's `kind` is `import`, or `provider_url`: an address in a string,
   not an import, which a raw HTTP call (`requests`, `httpx`, `fetch`) may use. Follow it to the
   HTTP call that uses it, which may be in another file, and add an entry for that call with the
   lead's library and the SDK method closest to the endpoint: `/v1/chat/completions` is
   `chat.completions.create`, `/v1/messages` is `messages.create`, `:generateContent` is
   `models.generate_content`. A call the scan found never explains a `provider_url` lead; only an
   entry that names it does. If the address only configures an SDK client the scan already
   found, point at that SDK call: it is then matched as found by the scan, and the lead is
   explained. Such an entry, naming an address of its library, may point at another family's
   client: it is not refused `library_mismatch` for that.
3. Write the entries to a file outside the repository and outside the audit folder, and run:

   ```sh
   cledion-audit scan <folder> --dir <audit-folder> --offline --json --add <file>
   ```

   The scan checks each entry on its own: the file must be one it read, a call with that callee
   must start on that line, the line must read as `text`, the library and method must be valid,
   one of the leads it explains must be of its library, and on a call the catalog already knows
   the library must be of that call's family (`anthropic` and `@anthropic-ai/sdk` are one
   family). Several entries may point at one call: each is checked, and the call is read as the
   first accepted one says. An entry that fails is listed in `result.additions_rejected` with
   its `index`, `path` (cut to 200 characters, control characters dropped), `line` and `code`
   (`not_walked`, `no_matching_call`, `line_changed`, `library_unknown`, `method_invalid`,
   `lead_not_found`, `library_mismatch`); it explains no lead, and the others are kept. An entry
   is accepted when it is not in `result.additions_rejected`; `found_by` only says which source
   gave the call kept (an accepted entry on a call the catalog knows shows `found_by: scan`).
   Fix or drop each rejected entry and run it again. While the code does not change, pass the
   file with `--add` on every later scan of it (such as `scan --understand`): a scan run without
   it has none of the calls only its entries found, and leaves the leads they explain
   `not_explained`. An entry is tied to lines, not to its call: its own line and the lines of
   the leads it explains. Once the code changes, an entry is refused with `no_matching_call`
   when its call moved or went, `line_changed` when another call with that callee now starts on
   its line but the line reads differently, `not_walked` when its file was renamed or removed,
   and `lead_not_found` when a lead it explains moved. One limit: a line that reads exactly the
   same is still accepted. So after each change to the code, check the scan again from step 1,
   without `--add`, and write the entries afresh. Delete the file when no entry is needed any
   more, and at the latest when the audit is closed: `close` does not remove it. A file that is
   not valid JSON of this shape (an object of objects) refuses the whole run with
   `additions_invalid`; `lines[0]` says where.
4. For the leads still `not_explained`, and every lead with `priced: false`, tell the person
   where they are and why: imported for types only, imported and not used, or a library this
   audit does not price.
5. **Key places.** Open each line of `result.key_places`. Tell the person which are not keys and
   which are test values, by these signs: a name with no value; a function call or a variable
   reference; a template, a placeholder or a dictionary word; a value of letters only, or of
   low entropy; a test or example file. When unsure, call it real. Never print or repeat a value.
6. **Tracer.** No line goes in the app's code: each process is started under OpenTelemetry's
   launcher, as `result.tracer`'s `line` says. Python runs behind `opentelemetry-instrument`
   (`capture/guides/python-openai.md`, `capture/guides/anthropic.md`), Node with
   `--require @opentelemetry/auto-instrumentations-node/register` (`capture/guides/node.md`).
   The scan's file is a guess. Find how each process starts: a Dockerfile `CMD`, a Procfile, a
   `uvicorn` or `gunicorn` command, the `start` script of `package.json`, a compose file. Name
   each start command to change, the one that runs built output (such as `dist/`) included.
7. In your summary to the person, say which calls the scan found and which were found by reading
   (`found_by` on each of `result.call_sites`: `scan` or `agent`).

## Every error code

Act on `error.code`. For any code not listed here, stop and show the person `lines[0]`. Exit 2
comes only with the codes marked 2 below; every other refusal is exit 1.

| Code | Exit | What it means | What you do next |
|---|---|---|---|
| `usage` | 2 | The command line is wrong (a missing or unknown option). | Check the command against this file. |
| `not_an_audit_folder` | 2 | The folder has no `audit.toml` (or it was closed). | Check `--dir`; run `init` for a new audit. |
| `config_invalid` | 2 | A field of `audit.toml` is wrong; `lines[0]` names it. | Fix that field (on Windows, check backslashes in paths). If it is a setting, ask the person. |
| `two_folders`, `folder_missing` | 2 | `init` got two folders, or none. | Give the folder once, as the argument. |
| `key_env_invalid` | 2 | `CLEDION_AUDIT_KEY` is not 64 hex characters, or `--key-env` names it. | Tell the person. |
| `provider_missing` | 2 | `card draft` got neither `--template` nor `--provider` and `--model`. | Use `--template`, or ask the person about a model. |
| `source_unknown` | 2 | `--reset-resume` named no source. | Give the source's number in `audit.toml`, from 1. |
| `out_outside_folder` | 2 | `--out` must name a `.json` file in `settle/`. | Leave out `--out`. |
| `queues_differ` | 2 | The settle files given belong to different answers. | Import them one by one, or ask the people for the files of the same queue. |
| `yes_required` | 2 | `close` needs `--yes`. | Ask the close question of step 15. |
| `folder_not_empty`, `audit_exists` | 1 | `init` needs a new or empty folder. | Ask the person for another folder. |
| `store_without_key`, `key_exists` | 1 | An earlier `init` left a store without its key, or a key file and `CLEDION_AUDIT_KEY` are both there. | Tell the person; do not delete anything yourself. |
| `owner_only_unavailable` | 1 | The folder cannot be made owner-only, so no key file was written. | Tell the person; they may set `CLEDION_AUDIT_KEY` and run `init` again. |
| `key_missing`, `key_permissions`, `key_invalid` | 1 | The store key is missing, readable by others, or not 64 hex characters. | Tell the person. Never print the key. |
| `audit_folder_busy` | 1 | Another `cledion-audit` holds the folder (often the review page). | Wait for it to end, or stop the review page. |
| `close_unfinished` | 1 | A `close` stopped part way. | Ask the person, then run `close --yes` again. |
| `no_sources` | 1 | `audit.toml` names no source. | Go back to step 2. |
| `consent_required` | 1 | A source has `consent = false` (the others were read). | Ask the consent question of step 2; remove a declined source's block. |
| `source_key_missing`, `model_key_missing` | 1 | An environment variable holding a key is not set. | Ask the person to set it. Never ask for the key. |
| `offline` | 1 | The step needs the network and `--offline` was given. | Ask the person; run without `--offline` only with their yes. |
| `link_in_path`, `link_in_folder`, `hard_link_in_folder` | 1 | A link is where the tool expects a real file or folder. | Tell the person which path; they replace the link with the file or folder itself. |
| `no_files` | 1 | A file source's path holds no `.json`, `.jsonl` or `.gz` file. | No traces yet, or a wrong `path`: step 3's question. |
| `no_calls` | 1 | A file source's files hold no model call. | No traces yet, or the wrong files: step 3's question. |
| `pull_too_long` | 1 | The trace service has more pages than one pull reads (5,000). | Ask the person. If the source has never been read completely: a shorter `window_days` in `audit.toml` (older traces are then left out), or exported files instead. If it has: `read --reset-resume <source-number>`. |
| `pull_running`, `pull_taken_over` | 1 | Another `read` is pulling this source, or took the pull over. | Wait, then run `read` again. |
| `source_not_read`, `file_source`, `pull_under_way` | 1 | `--reset-resume` named a source not yet read, a file source, or a pull still running. | Give the number of a trace service that has been read. |
| `process_unknown` | 1 | No process with that key or label. | Run `map`; copy the key. |
| `process_ambiguous` | 1 | Two processes share that label. | Give the key. |
| `no_card` | 1 | The process has no card. | Run `card draft` first. |
| `card_incomplete` | 1 | The card lacks the fields `lines[0]` lists. | Ask the person for them (step 8). |
| `card_file_invalid`, `card_other_process`, `file_kind` | 1 | The card file was changed in a way the tool cannot read (a member added or removed, a field without `description`), or is for another process. | Fix the file to the draft's shape, or run `card draft --template` again and fill it in. |
| `card_not_confirmed` | 1 | `freeze` needs a confirmed card. | Do steps 7 and 8. |
| `card_changed` | 1 | On the review page, the card changed after the page was opened. | Open the card again, then confirm. |
| `data_restricted` | 1 | The card's `data_rights` is `restricted`. | No test set for this process. Tell the person. |
| `test_set_too_small` | 1 | Fewer than 300 usable cases. | Tell the person the counts; more traces or other `--weeks`. |
| `test_set_no_cases` | 1 | The process has no usable case. | Tell the person. |
| `test_set_no_output_fields` | 1 | No output field of the card is held by the answers. | Back to step 8: check the fields' names, `path` and `item`. |
| `test_set_unchanged` | 1 | This test set exists already. | Go on with it. |
| `content_not_stored` | 1 | `audit.toml` says `content = "none"`. | Go to step 14. Only the company may change the setting; tell the person what changing it does ([README.md, Settings](README.md#settings-in-plain-words)). |
| `no_answers` | 1 | No measured answers are imported for this process. | Run `answers import` first (step 11). |
| `read_failed`, `file_too_large` | 1 | A file given could not be read, or is too large. | Check the path with the person. |
| `additions_invalid` | 1 | The `--add` file is not valid JSON of its shape; `lines[0]` says where. | Fix the file ([Checking a scan](#checking-a-scan), step 2), then run `scan` again. |
| `predictions_invalid`, `predictions_incomplete`, `predictions_hash_mismatch`, `predictions_other_process`, `predictions_case_unknown`, `predictions_undeclared_run`, `predictions_conflict` | 1 | The answers are not for this test set, or not whole. | Tell the person; ask for the right folder. |
| `answers_differ`, `deletion_record_invalid`, `deletion_record_differs` | 1 | The answers or a deletion record are not valid, or differ from the ones kept. | Tell the person. Never edit a record. |
| `role_missing`, `roles_same`, `answer_ambiguous`, `choice_out_of_range`, `queue_file_invalid`, `label_options_differ`, `label_shape` | 1 | A settle file is not filled in as asked. | Show the person `lines[0]`; they fix their file. |
| `labels_missing` | 1 | The verdict needs the settled labels. | Do step 12 first. |
| `cledion_not_on_path`, `path_entry_relative` | 1 | `cledion` is not found on the `PATH`, or the `PATH` has a relative folder. | Tell the person the commands in `lines[0]`. |
| `verdict_invalid`, `verdict_exchange_mismatch`, `cledion_failed`, `cledion_verdict_refused` | 1 | The verdict could not be made, or does not match what was asked. | Tell the person `lines[0]`. |
| `map_file_invalid`, `map_file_mismatch`, `flag_date_invalid` | 1 | `map/map.json` is not this audit's current map: made for another audit, window, read of the store or money defaults, or holding an estimate the map does not make. | Run `map`, then `money`, then `report` again. |
| `map_input_invalid` | 1 | The window holds more than 1,000 processes, or counts the map cannot hold. | Tell the person; with their yes, shorten `window_days` in `audit.toml`, then run `map` again. |
| `map_money_defaults_invalid` | 1 | `map` found the money defaults invalid; `lines[0]` names the field. | Tell the person; they fix `money-defaults.json` in the folder or remove it (the bundled defaults are then used). |
| `money_no_calls` | 1 | The window holds no call. | Read the traces first (step 4). |
| `money_map_missing` | 1 | `money` prices what the map estimated, and there is no map yet. | Run step 5, then step 6. |
| `money_nothing_to_price` | 1 | No process could be priced; `lines[0]` names each measurable process's reason. | Nothing to fix: go on to step 14 (or step 7). |
| `money_defaults_invalid` | 1 | The folder's `money-defaults.json` is not valid. | Tell the person; they fix or remove it (the bundled defaults are then used). |
| `money_defaults_unreadable`, `money_defaults_too_large` | 1 | The folder's `money-defaults.json` cannot be read, or is larger than a defaults file can be. | Tell the person; they fix its permissions, put the defaults' own file back, or remove it (the bundled defaults are then used). |
| `money_file_invalid` | 1 | `map/money.json` is not the money model's file. | Run `map`, then `money`, then `report`. |
| `money_file_mismatch` | 1 | `map/money.json` was not made from this audit's `map/map.json`, store and money defaults. | Run `map`, then `money`, then `report`. |
| `outbox_file_invalid` | 1 | A test set file holds a line that is not JSON. | Tell the person; freeze the set again. |
| `port_unavailable` | 1 | The review page found no free port. | Tell the person. |
| `closed_already`, `record_invalid`, `outside_folder` | 1 | The folder holds a deletion record already, or one that does not match it. | Tell the person. Never edit or remove the record. |
| `deletion_not_verified` | 1 | A file `close` deleted is still there. | Tell the person which ones (`verified: false` in the record). |
| `write_failed`, `lock_failed` | 1 | The tool could not write a file or lock the folder. | Check the disk and the folder's permissions with the person. |
| `unexpected` | 4 | A bug in the tool. | Stop. Tell the person the command and `error.type`. |
| `interrupted` | 130 | The command was stopped (Ctrl-C). | Run it again if the person wants. |

## Done

Hand the person:

- the report: `<audit-folder>/report/report.html` and `report.pdf` (and `report.json` for
  programs);
- the confirmed cards under `cards/` and the test sets under `testsets/`, with the outbox's file
  list and hashes;
- `deletion-record.json`, with `all_verified` and the `record_sha256` that `close` printed;
- every point where you stopped, what the person decided, and any refusal you could not resolve.
