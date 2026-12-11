---
name: cledion-audit
description: Run an AI-process audit with the cledion-audit command-line tool, from scanning a company's code, then reading its traces if it has any, to closing the audit folder. Use when asked to audit, map or measure a company's AI processes with the audit kit.
---

# Running an audit with `cledion-audit`

Start with `kit/AGENTS.md`, the step-by-step guide for any AI agent: the questions to ask a
person, the results to read and every error code. `kit/README.md` explains the tool for a person,
and how to build it ("Requirements and install"; "If the build fails" when a build stops).
This file is the full reference, which the kit's tests check line by line.

`cledion-audit` audits a company's AI processes on the machine it runs on. It scans the company's
code first, and needs no traces to start; then it reads the company's traces, if it has any
(step 2). One audit is one folder. Everything read is redacted and kept encrypted in that
folder's store, but for the clone `scan --git` makes: a plain copy of the repository, neither
redacted nor encrypted, under `repos/` in the folder until `close` removes it, so the person's yes
to the clone covers that copy too. The only thing meant to leave is a frozen test set, and
`outbox` shows it first.
Secrets are removed at every privacy level, by one set of rules that runs again before a set is
frozen, on every request `card draft` and `scan --understand` send, on the card and the reading a
model sends back (at the audit's level), and on the job's answers as `answers import` stores them
(the copy in `answers/` and `verdict`'s copy stay as the job wrote them until `close` removes
both); a random value with no known shape and no key-like word on its line is not found. A value
after a password or token word and a joining word in a sentence ("the admin password is …", "das
Passwort lautet …") is removed whatever it looks like, unless it is one of a short list of words
that say how a password is ("required", "falsch", "incorrect"; `STATE_WORDS` in
`cledion-redact`'s `named.rs`); a value given to a name with a password, token or secret word in
it (`db_pass = "…"`, `pw: …`, `api_token = "…"`) is removed whatever it looks like, and a number
written bare, a boolean, `None`, a call or a `token` beside a model's `logprob` there is none. So
a password stays when its label is on another line, or when it is one of the listed words. The
rules cost time: `read` takes about a third longer, and about twice as long when every call holds
a key-like word.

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
`{"code", "exit", "message"}` (and `type` for exit 4, `details` for `write_failed`: the system's
error as codes, `os_error` and `kind`); `message` is the reason, which `lines[0]`
holds too (a panic, a `runtime` failure when the tool cannot start, or an interrupt has none: its
`message` says what the exit means). At a
preview the reason is the preview, whose first line says to show it to the person, then to run
the same command again with `--yes --plan <hash>`. Exit codes:
0 done, 1 refused, 2 usage (a wrong call, a setting out of range, a wrong place), 4 unexpected (a
bug), 130 interrupted (Ctrl-C: `read` and `probe` stop at their next file, batch or page with the
store closed, at once on a second Ctrl-C; any other command at once). Codes are lower snake case. Act on `error.code`; a refusal's reason is in
`error.message` and on the last stderr line, `cledion-audit <command>: <code>: <reason>`, except
when the tool cannot parse the command line (code `usage`): stderr then ends with the command
line's own error and usage text, and `error.message` holds that error on one line, without its
tips and usage text (a missing option is named in it). `--help` and `--version` with `--json`
come in the envelope too. Opening the store may print one line from SQLCipher on stderr about its
HMAC check; it is not an error.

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
2. **Scan the code, then name the sources.** First, always, with the person's yes for each
   repository: `cledion-audit scan <repository> --offline` (see "Reading the company's code"
   below). It needs no traces. Traces are optional: with none yet, the audit goes on with
   `map` (step 5) and `report`, which name each process the scan found as found by the scan, not
   measured yet, and then the tracer advice (`kit/AGENTS.md`, "Checking a scan"); the steps
   between are skipped, and the folder is kept to read traces into later (a `--window-end` set at
   step 1 leaves out the traces recorded after it: check `window_end` in `audit.toml` first, as
   `kit/AGENTS.md` step 4 says, and change it only with the person's yes). When the company has
   traces, name them in `audit.toml`, one `[[source]]` each (its header has examples):
   - API: `kind = "langfuse"` with `host`, `public_key_env`, `secret_key_env`;
     `kind = "langsmith"` with `host`, `api_key_env` (and `tenant_id_env`);
     `kind = "datadog"` with `host`, `api_key_env`, `app_key_env`.
   - Files: `kind = "otel"`, `"bedrock"` or `"vertex"` with `path` (a folder or a file,
     relative to the audit folder or absolute). Langfuse's blob storage exports and LangSmith's
     bulk exports are not read yet (no `kind` names them): read those services through their API.
     Vertex AI's log keeps no status, so a Vertex call with no logged response is neither a
     failure nor priced: do not read a Vertex error rate into the map.
   - `consent = true` once the person has confirmed the sentence in the header. Without it
     `read` refuses the source and `probe` does not look at it; setting it back to false
     withdraws it in the store too and deletes the calls read from it.
3. **Look before reading.** `cledion-audit probe --offline` says per file source how many calls
   carry their input, output, tokens, cost, latency, trace ids, sessions and users, and the
   switch at the source that fills a missing field. It reads the files as `read` does (an
   OpenTelemetry folder's spans joined to the log records of all its files), so its counts are
   those of what `read` would store, a call two tracers wrote in two export batches included. For
   calls from OpenLLMetry's instrumentations (scopes `opentelemetry.instrumentation.litellm`,
   `.openai` and `.openai.*`, `.anthropic`, `.ollama`, `.cohere` and `.mistralai`) the content
   switch it names is `TRACELOOP_TRACE_CONTENT` (`capture/guides/litellm.md`). A file source whose
   path cannot be read is named with its path (`unreadable`, `no_files`), and a path as Git Bash
   writes it (`/c/Users/...`) with the Windows form to write instead (`c:/Users/...`). A missing cost
   with the model and tokens recorded names the models the price list lacks. `recorded_twice`
   (`calls`, `scopes`) says two instrumentations record the same calls in a way `read` cannot
   join (neither span inside the other, no shared response id), each counted twice: keep one
   tracer before reading. A call one tracer's span holds inside the other's is one call already.
   A file past 512 MB is named with its size and not read: with no other call, probe gives no
   switch, so tell the person to split the file, not to turn content capture on.
4. **Read.** `cledion-audit read` (add `--offline` to read only the files). Files are read in
   place; an API source is checked once, then pulled from an hour before the newest call its last
   complete pull read, so a call that reached the service late is still read. Reading again
   stores nothing twice; from an `otel` source it fills in what a stored call lacked and the same
   call now carries (an outer span written after its inner one), redacted as any new call is,
   changes no stored value, and does not count the call as new. The other way round is not
   caught (a read that sees only the outer span of two nested tracers' call counts it twice once
   the inner one is read): read once the app has stopped. A read again also passes over each
   file unchanged since the source's last complete read (same path, size, modified time and
   content; read's line counts them). A source whose every pull is refused as too long
   (`pull_too_long`) gets `--reset-resume <n>` (its number in `audit.toml`, from 1): the next
   pull reads the window again, and each source's `resume_reset_at` and `resume_reset_from` say
   when that was done and where the missed traces, if any, begin. A file source's path, or a
   file given with `--file` or `--from`, is refused with `link_in_path` when a link is on it.
5. **Map.** `cledion-audit map --offline` writes `map/map.json` and `map/map.html` (one page,
   no script, nothing loaded from the network): each process with its calls a day, monthly
   cost (of the calls with a known price only: a call that records no token counts, a local
   model's call, a failed call with no tokens or a model the price list lacks (Cohere's current
   models, a model several hosts price differently, such as gpt-oss, GLM and DeepSeek, and a
   dated id of another generation than the one the list prices, such as `mistral-large-2512`,
   Mistral Large 3: a dated id takes a price only when it belongs to that price's generation)
   adds nothing, never
   the average of the others, and `unpriced_calls` counts them), models,
   latency, errors, repeated inputs and card status; the flags each process
   raised (repeated requests, errors and retries, a long shared prefix, a top-tier model on a
   short output, a source that deletes its traces soon), each with its evidence and effect; and
   the ranking: each process measurable or mapped only with its reasons, the measurable ones by
   cost with their estimated outcome (`worth_measuring`, `unlikely_to_pay` or `measure_to_know`,
   "if quality holds", never a quality figure or a move) and up to 5 proposed to measure. Every
   cost a month it shows (its lines, its page, `result.processes[].monthly_cost_usd`) is a month
   of the money defaults' `hours_a_month` hours (730 unless the folder's file changes it), given
   as `result.month_hours` and named beside each figure, as in `money` and the report, and
   `map.json` (its inventory, flags and ranking) gives the same month, named in its own
   `month_hours` (`cledion.audit_map` 1.2.0 adds that one optional member; an older map, without
   it, counted its inventory per 30 days). Every rate a day, and so every
   cost a month, is over the observed days: from the window's first call to its last, at least
   one day (`inventory.covered_days`). Its second line, its page and `result.observed`
   (`first_call_at`, `last_call_at`, `days`) say which days; the report says them too.
   `result.processes[].calls_per_day` is each process's rate (`requests_per_day`, the same
   number, stays for older readers). Calls fall in the window by their time, whatever offset or
   fraction digits the source wrote. `result.stored_calls` counts every call the store holds:
   when it is above 0 and `result.traces` is 0, none falls in the window, and `map` says so and
   points at `window_end` in `audit.toml`, rather than saying no trace was read. It
   reads the bundled thresholds and estimates and the money defaults (`money-defaults.json` when
   the folder holds one), and `map.json` records the defaults' hash and the read of the store it
   was made from. It removes `map/money.json`, whose figures came from the map it replaces: run
   `money` again after it. A call whose process name or model name is not plain text, or whose
   tokens, cost or latency are out of range, is left out of the counts: `map.json`'s
   `calls_left_out` says per process how many and why, a process with no usable call left is
   mapped only, and no cost (the map's, `money`'s or the report's) adds what such a call records:
   it is counted as a call without a known price. A process left out whole because its counts do
   not hold together (`counts_out_of_range`) keeps its cost, and `calls_left_out` names it.
   Under `content = "none"` no reply is stored, so every process is mapped only. Give processes
   to later commands by key (`prompt:invoice-extract`) or label (`invoice-extract`).
6. **Card.** `cledion-audit card draft --process <p> --template --offline` writes
   `drafts/<process>.card.json` to fill by hand (a process that has a card gets its current
   content, said in `existing_card`); with `--provider anthropic|openai|ollama|
   openai-compatible --model <m>` (key from `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or
   `--key-env`) a model drafts it from redacted samples, and only the plan the person approved:
   like `scan --understand`, the first run sends no samples and no key (for ollama it only asks
   the server, with no key, which models it has and how long a context the model has) and
   refuses with `yes_required`, its preview naming the provider, the address, the key's
   variable, how many samples, the tokens, the cost, for ollama the context it will ask for, the
   plan file and the plan's hash. The plan file, `drafts/<name>.plan.txt` (the card draft's
   name), holds the request exactly as it would be sent, its samples masked, for the person to
   read, with ollama its context and the one resend, and the one more request sent if the answer
   cannot be read (the same request at the same context, a fixed sentence it writes out added to
   the user text); the hash is its SHA-256, and `close` removes it. The run with
   `--yes --plan <hash>` sends it (a sample changed since is `plan_changed`, nothing sent), and
   `result` says the
   `tokens_in`, `tokens_out` and `cost_usd` used, the `plan` and the `address`.
   When the model's answer cannot be read or does not fit the card, the draft sends the request
   once more with a fixed text added that says so: the plan states that text and that this
   second request may be sent, so the person approves both (read it in the plan).
   A model that does not answer within
   `--model-timeout` seconds (120 for anthropic and openai, 600 for ollama and openai-compatible)
   is asked once more, then the draft refuses with `llm_timeout`. With ollama the plan states the
   context it asks for (`num_ctx`), long enough for the samples and the answer, and the one
   resend at twice that context if ollama's answer shows it cut them; exactly that is sent. A
   model too short for them refuses with `llm_context_too_small` at the preview, before anything
   is sent, and an answer to samples ollama cut is not kept (`llm_prompt_cut`), the repair's
   too; neither calls for a larger model. When ollama did not give the model's context length or a count of the
   prompt, the draft is kept and `result.warnings` says so (`context_unchecked`,
   `prompt_uncounted`): tell the person. The person fills it in; then
   `cledion-audit card confirm --process <p> --file <audit-folder>/drafts/<process>.card.json`
   confirms it and writes `cards/<process>.json` (`--file` is read from the folder the command
   runs in, not from `--dir`). `card_incomplete` names what is missing. `card show` prints it.
   `card draft` never replaces the draft file that is there already (it may hold the person's
   edits) or a confirmed card: it refuses with `card_exists`, naming which is there, before
   asking any model and before any preview. `--replace` writes the draft again; with a model, it
   also turns a confirmed card back into a draft, and it is part of the plan's hash: a yes to a
   plan without it gives `plan_changed` with it. Its `existing_card` is true when either was
   there.
   Every JSON file the tool reads from a person (the card, `--add`, a settle queue,
   `money-defaults.json`, a verdict, the measuring job's files) may be UTF-8 with or without a
   byte-order mark, or UTF-16 with its mark, as Windows PowerShell 5.1 saves them.
   `<process>` in file names is the label as a file name and the first 32 hex characters of the
   key's SHA-256 (`invoice-extract-1a2b3c4d5e6f708192a3b4c5d6e7f809`), so two processes whose
   labels read alike never share a file; take the names from `result.file`.
7. **Freeze.** `cledion-audit freeze --process <p> [--weeks N] --offline` cuts the newest weeks
   into a test set and writes `testsets/<process>/<process>-test-set-v<N>/`. Under 300 usable
   cases it refuses (`test_set_too_small`, with the counts); the same cases under the same card
   again are refused too (`test_set_unchanged`). A frozen set whose folder went missing is written
   again (`written_again`).
8. **Outbox.** `cledion-audit outbox --offline` lists every file that would leave, with its size,
   SHA-256 and case count, and previews the first, middle and last case of each cases file as
   they would leave (a secret in them masked): the case's input and reference, each cut at 240
   characters and marked ` [...]` when cut. A preview is not the whole case; the files listed hold
   every case in full. It counts the secrets (by kind), email addresses and phone numbers a strict
   pass still finds in the cases' content (never the tool's own case, trace and span ids), and
   lists links and folders an export left part way under `flagged`. Show it
   to the person before anything is sent, with the files for reading the cases in full; resolve
   every warning first.
9. **Answers.** After the measuring job, `cledion-audit answers import --process <p> --from
   <folder with predictions.json and predictions.jsonl> [--deletion-record <file>] --offline`.
   The set is found by its hash; the job's deletion record (the measuring job's
   `DeletionRecord` 1.x) is checked and kept as `measuring-job/deletion-record.json`. The same
   answers imported again are accepted. A refused import leaves nothing under `answers/`.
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
12. **Close.** `cledion-audit close --yes --offline` overwrites and removes the store, the key
    and the measuring job's answers in clear (`predictions.json` and `predictions.jsonl` in
    `answers/<process>/<id>/` and `verdicts/<process>/exchange-<id>/`; the verdict keeps their
    hash), removes `audit.toml`, the map, the drafts and the queues, keeps the rest of `cards/`,
    `testsets/`, `answers/`, `labels/`, `verdicts/`, `report/` and `measuring-job/`, and writes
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
1.2.0, its schema in `kit/shared/schemas/audit/`), `report/report.html` and `report/report.pdf`.
1.2.0 adds optional members: `scan` (what the code scan found), written only when
the audit folder holds a scan, and `window.first_call_at` and `window.last_call_at`, the window's
first and last call, written when it holds a call: every rate a day and cost a month is over the
days between them (`window.covered_days`, at least one), and section 7, when each figure was
measured, names those days.
1.1.0 only adds optional members to the schema committed as 1.0.0: each source's `read_with`
(in `data_flows.sources`), and `data_handling`'s `predictions_imported` and `settled_answers`.
(Section 7's `candidate` came after the first 1.0.0 schema, and the schema committed as 1.0.0
already lists it.) Every 1.1.0 report carries `read_with` and both counts, so a program that
checks reports against 1.0.0's schema and refuses members it does not know refuses every 1.1.0
report: give it the 1.1.0 schema. In the same way a program that checks against 1.1.0's schema
refuses a 1.2.0 report that holds any of them: give it the 1.2.0 schema. A program that skips members
it does not know reads every 1.0.0 member as before.
Every cost and saving a month in the report is a month of `money.defaults.hours_a_month` hours
at the rate over the observed days, the month the map and `money` give: the summary's
`monthly_cost_usd` and each map row's costs too, which before 0.1.3 counted 30 days. The
summary's first line states both, the month and the days ("$24 a month (730 hours) at the rate of
the calls observed from 9 Nov 2026 to 29 Nov 2026 (20.5 days)"). A cost counts the calls with a
known price alone: the summary says how many calls have none ("9 of 505 calls have no known price
and add nothing") and each partial map row "(partial: 9 of 435 calls unpriced)". Since 0.1.3 no
figure prices them at the average of the others: `summary.monthly_cost_extrapolated_usd` and each
map row's `extrapolated_cost_usd` stay in the schema so older reports still read, and are always
null. Why: an average guesses a price no source gave for calls that may cost nothing (a failed
call, a local model), so the report counts them and says how many there are instead.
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
priced (each one's reason named). `close` deletes `map/money.json` with the map. Its output
states the bar (`result.worth_measuring_bar`: worth measuring when the expected saving a month is
at least the larger of $250 and 10% of today's cost, from the defaults' `outcome`) and what a
process needs to be measured at all (`result.least_usable_cases`: 300 usable cases in the
window, calls with input and answer recorded; fewer is `too_few_cases`). The cost of today it
compares with is the priced calls' alone: each priced process's line ends with how many of its
calls have no known price ("9 of 435 calls unpriced, not in today's cost"), and
`result.unpriced_calls` gives the count by process key. A folder's
`money-defaults.json` is a copy of the kit's `kit/config/audit/money-defaults.json` with values
changed (every member kept, none added; its `notes` explain them, and kit/README.md, "Estimates
only", lists those a company changes: `gpus[].usd_per_gpu_hour`, `default_gpu`, `region`,
`commitment_discount`, `hours_a_month`, `operations`, `upkeep`, `outcome`).

## Reading the company's code

`cledion-audit scan <folder> --offline` reads a repository's Python, JavaScript and TypeScript
where it is, never running or writing anything in it, and writes `scan/<name>.json.sealed`: the
`cledion.audit_scan` file (schema in `kit/shared/schemas/audit/`), sealed under the audit's key.
`<name>` is the folder's name, or the `--git` address's last part, or `--name <name>` (letters,
digits, `.`, `-` and `_`; any other character becomes `-`); it is the `repository` the map and
the report name each process in. `scanned_from` keeps where the code came from (the folder's
real path, links resolved, or the address as written; on Windows a folder's path in any case is
the same). A scan of the same repository again replaces its own file. A scan of another source
under a name an earlier scan holds (`one/app`, then `two/app`) is refused with `scan_name_taken`
before anything is cloned, read or sent, naming both and the old file's path: for another
repository, run it again with `--name`, such as the name `lines[0]` suggests (`two-app`); for
the same repository moved or cloned again (a folder and a `--git` address are two sources),
remove the old scan file, or move it out of the audit folder, then scan again, so its processes
are never counted twice. A scan of a source another scan file holds under another name is
refused with `scan_source_taken`, naming that file: scan it under that name, or remove that file
first. A scan file an earlier version wrote names no source: it is replaced as before, unchecked.
It lists every AI call, the processes (a call's function, or each caller of a wrapper; a handler
written in place in an Express or Fastify route is named by its route, `POST /summarize`), the
places of hard-coded keys (never their value), the tracer step, and for each process "can
move", "test first" or "keep" by the rules of `kit/config/audit/move-rules.json`, with reasons,
the candidate model and the problems. `--git <url>` clones with the system git (depth 1, no
tags, no hooks, no filter driver such as Git LFS: a file kept in LFS is read as its small pointer
text) into `repos/<name>` (`<name>` the scan's `--name`, or else the address's last part,
without `.git`), a plain copy, not
redacted or encrypted; `close` removes the clone and the scan files. The agent reads the leads'
files in that clone, and scans it again (with `--add`, say) as it was scanned first, with
`--git <url>`, the same `--name`, and without `--offline`: `--git` with `--offline` is refused
with `offline`, a second name for the same address with `scan_source_taken`, and
each run clones again. The address carries no
user name, token or password (an `ssh` user name aside): git reaches a private repository
through the company's git credential helper. Links are never followed, in the walk and in the
code a model reads; `.env` files, keys and files over 2 MiB are never read; `node_modules`,
virtual environments, `vendor` and `third_party` are never walked, and `build/` and `dist/` only
when a `.gitignore` lists them (an app may name its own package `build`); tests are left out
unless `--include-tests` (`test/`, `tests/`, `__tests__/` and `e2e/` folders; `test_*.py`,
`*_test.py`, Django's `tests.py` and `*_tests.py`, `conftest.py`, `*.test.*` and `*.spec.*`
files). Every folder left out is counted by name in `counts.left_out_folders`. A call's model
written as a name the scan cannot read a value for (`model = settings.SUMMARY_MODEL`) is
`{"variable": "model"}` and printed "from the variable model (value not known)".
`retries_unbounded` is listed only where an error is caught and the call made again without a
limit (an agent's loop that re-raises or returns is none), and searching or replacing in an
answer's text (`find`, `in`, `replace`) is no parsing for `string_parsed_no_schema`.
`--understand --provider <p> [--model <m>]` sends each process's
capped, masked slice to the company's own model (its key only from the variable `--key-env`
names, else the provider's own: `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, which must be set;
`openai-compatible` reads `OPENAI_API_KEY` when it is set and sends no key when it is not; ollama
sends none): the run prints the count, tokens and cost, the provider and the address the
requests go to (the provider's own host when `--base-url` is not given, such as
`https://api.openai.com`; `--base-url` for ollama and `openai-compatible` is `https` on any host,
or `http` on 127.0.0.1 or localhost at any port, and `openai-compatible` needs it; ollama's is
the server's root, without `/v1`, and `openai-compatible` takes the root or the root with `/v1`),
the variable the key is read from (`with the key in <VAR>`, or `with
no key`), every file each process would send with its size, and the plan's
hash, and refuses with `yes_required`; that run sends no code and no key (for ollama it only
asks the server, with no key, which models it has and how long a context the model has). It writes every request exactly as it would
be sent, masked, to `scan/<name>.plan.txt`, with the provider, the model, its address and the
key's variable, and names that file in the preview; the hash is the file's SHA-256, and `close`
removes it. A provider, address, key or model that cannot work is
refused before that preview (`host_not_allowed`, `not_configured`, `model_key_missing`), and
`lines[0]` says what is allowed. Without `--model` the model is `claude-sonnet-5-5`,
`gpt-6.2-sol` or `qwen3.5:4b` (ollama); ollama is asked for its models and the model's context length first, with no key, and one it does
not have refuses with `model_not_found` and the `ollama pull` command. Show the person that
preview and the file; with their yes, run the
same command again with `--yes --plan <hash>`. The hash covers every request exactly as it would
be sent, the provider, the model, its address and the key's variable (never the key): a run whose plan differs (the code, the
`--add` file, the privacy setting or an option changed) sends no code and no key and refuses with
`plan_changed`, its `lines[0]` the new preview to show again. `--yes` without `--plan` refuses
with `yes_required`. The run that sends prints the same lines, and the scan file's
`understanding` keeps the `address` and the `plan` hash, and counts the reads:
`processes_read` of `processes_sent`, `answers_invalid` (failed the schema twice) and
`calls_failed` (by the code each process keeps in `read_error`). When some were not read,
`warnings` holds `model_reads_failed` and the text says `not read:` with the reasons; when none
was read, the run refuses with `model_reads_failed`, the count and the reasons, and writes
nothing. When the server refuses the key (HTTP 401 or 403), nothing more is sent: the run
refuses with `llm_auth`, `lines[0]` names the variable, and no scan file is written. A process the
model does not answer within `--model-timeout` seconds (120 for anthropic and openai, 600 for
ollama and openai-compatible; not part of the hash) is asked once more, then counted under
`timeout`. With ollama, the run asks for one context (`num_ctx`) long enough for its largest
request and the answer, decided before the preview from how long a context the model has; the
plan file states it for each request, with the one resend at twice it if ollama's answer shows it
cut the request, and exactly that is sent. A process too long for the model is not sent
(`context_too_small`, said in the plan file), and an answer to a request ollama cut is not kept
(`prompt_cut`): ollama's count of the prompt reached half the context asked for, or fell under
70% of the tool's estimate (85% when ollama did not give the model's context length, which may
take a text in another alphabet that the model counts in far fewer tokens for a cut); neither
calls for a larger model, but for one with a longer context or
for nothing between the tool and ollama dropping `num_ctx`. When ollama did not give the model's
context length or a count of the prompt, the readings are kept and `warnings` says so
(`context_unchecked`, `prompt_uncounted`). `openai-compatible` cannot ask for a
context: give an Ollama server as `--provider ollama`, not its OpenAI API (`/v1`), which keeps
Ollama's own. `understanding.provider` names the
provider as `--provider` does (an earlier file's
`open_ai_compatible` reads as `openai-compatible`). The preview shows paths with their control
and format characters, the Hangul fillers, the variation selectors and the combining grapheme
joiner escaped (a right-to-left override shows as `\u{202e}`, so a name reads as sent). `--max-processes` (default 200) caps it. Without the model's key,
`--understand` refuses with `model_key_missing`: run `scan` without `--understand` for the code
facts alone. Nothing waits for input. For a model on this computer: `--provider ollama` (its
default model `qwen3.5:4b`, at `http://127.0.0.1:11434` unless `--base-url` says), or
`--provider openai-compatible --base-url http://127.0.0.1:<port> --model <name>` for a llama.cpp
server or another that speaks the OpenAI API. Every code and status of these steps is in
"Codes to expect", under "The model steps".

A call site's `provider` is where its prompts go. A client that speaks OpenAI's API (the OpenAI
SDK, LangChain's `ChatOpenAI`, LlamaIndex's `OpenAI`) made with a base URL (`base_url`,
`baseURL`) names the provider of that address (`groq`, `deepseek`, `together`, `openrouter`,
`mistral`, `xai`, `azure_openai`...), `ollama` for Ollama's port, `self-hosted` for a local or
private address, `openai-compatible (base URL <host>)` for another host, or `openai-compatible
(base URL from <name>)` when the address comes from a setting or a variable: the agent finds
where that setting is given and tells the person which server it points at. A base URL inside a
splat, or set only by `OPENAI_BASE_URL`, is not read: the call says `openai`. `priced` follows
that label, not the client's class: `OpenAI` or `ChatOpenAI` pointed at Groq is `priced: false`,
as `ChatGroq` is, and so is a call to `ollama` or `self-hosted` (a local model has no price in
the list) or to `openai-compatible (...)`, an address the kit does not know (it cannot tell who
serves it, so it claims no price). The rule applies to what the label names: a class the catalog
cannot map to a provider (LlamaIndex's `Groq` or `OpenAILike`, the AI SDK's
`createOpenAICompatible`) says `unknown`, which counts as priced. The scan does not price a
`priced: false` call; once its traces are read, its cost counts when they record a cost or a
model the price list holds, and `unpriced_calls` counts the rest. The class still picks the
tracer's guide.

A callee or client bound in the branches of an `if`, `else`, `switch` or `match`, or by a
conditional expression, keeps every binding: bound to two libraries (`completion =
litellm.completion` or `client.chat.completions.create`), the call makes one call site per
library on its line, each explaining its own lead and counted as one call of its function;
bound to one library's clients of several providers, its one call site names them all
(`anthropic or vertex or bedrock`), priced only when each one is.

A caller of a wrapper is linked when the scan can tell the object is of the wrapper's class: made
in the same file (`assistant = Assistant()`), or a parameter whose type names the class the file
defines or imports (`assistant: Assistant`, `Optional[Assistant]`, `Assistant | undefined`). A
method called on what a function of the repository returns (`provider = get_provider(name)`,
`self.llm = LlmFactory.create(config)`) is linked to that method of every class that has one,
and a function called from one place only is passed through on the way up (up to three in a
row): each caller of the helper reached is a process, named by that caller. A known limit: a
caller that receives the object as a parameter with no type is not linked and is no process; `kit/AGENTS.md`, "Checking a scan", says how the agent looks for such callers.

The problem `no_timeout` is listed only when no timeout is given anywhere the scan can read: on
the call, in a JavaScript call's request options (the argument after its body: the second, or
later for an Assistants method that takes ids first), through `with_options(timeout=...)`, or on
a client the scan sees made, in its file or in the module that makes it and exports it. A
client's timeout counts when set by name (`timeout`, `request_timeout`, LangChain's
`default_request_timeout`), through an HTTP client that holds one
(`http_client=httpx.Client(timeout=20)`), google-genai's `http_options` (`httpOptions`, on the
client or in the call's config), the AWS SDK's `requestHandler: { requestTimeout }` on the client
that sends a Bedrock command, a botocore `Config` with `read_timeout` or `connect_timeout`, or
`litellm.request_timeout` set in the module. `timeout=None` turns the timeout off, and a
`Config` holding only retries sets none: both are listed. An abort `signal` in the request
options is a cancellation, not a timeout. It is not listed when one may be given where the scan
cannot read it: a splat that can pass a named argument (`**kwargs`, `f(...args)`, `...options`
in the request options or the client's constructor), or a client made where the scan cannot see
(a parameter, an attribute set from one, the client a Bedrock command is sent by), or a botocore
`config` the scan cannot read (a `Config` imported from another module or made by a function). A
splat that cannot carry one is no reason: a positional `*args`, or a spread in an openai or
Anthropic JavaScript request body, which those SDKs never read a timeout from. Such a call's
`facts.timeout_may_be_set` is `true`: open it to check.

The catalog holds each SDK's methods that run a model, compared on 9 Dec 2026 with the
installed packages at the versions its header names (older majors' names kept for old code):
openai and `@anthropic-ai/sdk`/anthropic (chat, responses with their compaction and sockets,
streams, the Assistants runs, tool runners, batches, embeddings, audio, images, video, realtime
and live sessions, moderation, decisions, OpenAI's agent sessions and `BedrockOpenAI`, its 0.x
module calls such as `openai.Completion.acreate`, Node's realtime and live socket classes,
Anthropic's message thread's `send`, Managed Agents' sessions, dreams and deployments, and the
legacy `completions.create` on a client the scan follows), Anthropic's cloud clients
(`AnthropicBedrock`, `AnthropicVertex`, `AnthropicFoundry`, `AnthropicAWS`,
`AnthropicBedrockMantle`, `AnthropicGoogleCloud`, the `Client` alias, and Node's
`@anthropic-ai/bedrock-sdk`, `vertex-sdk` and `foundry-sdk`, named `@anthropic-ai/sdk` with their
own provider), the Claude Agent SDK (`query()`, and `ClaudeSDKClient`'s `query` and `connect`,
Python `claude_agent_sdk` and `claude_code_sdk`, Node `@anthropic-ai/claude-agent-sdk` and its
browser build), google-genai (content, chats, embeddings, images, video, live sessions, batches,
interactions, decisions, triggers), google-generativeai's cached-content models and chat
sessions, Vertex AI (chat sessions, cached content, the language and vision models, an
`aiplatform.Endpoint` and the prediction service, Python and Node), mistralai (with its
`MistralAzure` and `MistralGCP` clients) and groq (all their calls), litellm's functions,
namespaced calls (`litellm.anthropic.messages.create`) and a `Router`'s own methods (a Router
lacks ten of the module's names, such as `transcription`), LangChain's and LangChain.js's chat,
text, embedding and rerank models of every partner package (`langchain_nvidia_ai_endpoints`,
`langchain_huggingface`, `langchain_ibm`, `langchain_cerebras`, `langchain_perplexity`,
`langchain_openrouter`, `langchain_azure_ai` and the others) and agents (`initChatModel`,
`init_embeddings`, `create_agent`, `createAgent`, and LangGraph's `create_react_agent` and
`createReactAgent`, read with the model they are given), through `.bind()`, `.with_fallbacks()`,
`.bind_tools()`,
`.with_structured_output()` and the like, which keep the model's class, LlamaIndex's models,
embeddings and multi-modal models, the AI SDK's functions (video, audio streams, agent-UI
streams) and agents and `@ai-sdk/rsc`'s `streamUI`, ollama (its browser build too), and AWS:
Bedrock's runtime and agents, SageMaker's runtime and Bedrock AgentCore (boto3, Node's commands
and Node's aggregated clients such as `new BedrockRuntime().converse(...)`). A client made in a
`with ... as` or given as a parameter typed with its class (`client: ClaudeSDKClient`) is
followed. A call site's `priced` is `false` where the scan does not price it: audio,
images, video, moderation, OCR, reranking, translation streams, image captions and questions,
batches (the prices are standard rates), realtime and live sessions, a SageMaker endpoint's
call, hosted agent turns (Managed Agents, OpenAI's agent sessions, Bedrock's agents, flows and
AgentCore), the Claude Agent SDK's turns (its own process calls the model), whatever the case of
the method's name (`generateSpeech` as much as `audio.speech.create`), the libraries it does
not price, and any call to a provider it does not price, by the call's `provider` and whatever
the client's class: any but OpenAI, Azure OpenAI (an Azure AI Foundry address, `azure`, too),
Anthropic (its Foundry and AWS clients too), Bedrock, Vertex AI and Gemini (LangChain's
`ChatNVIDIA` or `ChatMistralAI`, litellm's `groq/...` model, the AI SDK's `@ai-sdk/groq`, the
OpenAI SDK or `ChatOpenAI` pointed at Groq), a local server (`ollama`, `self-hosted`, ollama's
own client included) and `openai-compatible (...)`; `unknown` counts as priced. Once its traces
are read, its cost counts when they record a cost or a model the price list holds, and
`unpriced_calls` counts the rest.

Each of `key_places` has a `path`, a `line` and the detector's `kind`: `password` for a password,
`connection` for a connection string or an address that holds one, `api_key`, `token`,
`private_key` and the others. A value that only names a status (`WRONG_PASSWORD =
"wrong_password"`, two words or more), a message (`"Wrong password: try again"`) or a format
placeholder (`"password: %s"`) is not listed, nor a password word in prose, a route, a label or
a placeholder (`"__E2E_PASSWORD__"`, `"${API_KEY}"`); a one-word default named after its service
(`POSTGRES_PASSWORD = "postgres"`) is a password. A card number is listed only with a card's
prefix, length and Luhn check, standing alone (not part of a longer number, a decimal, an
address, an SVG path or a list of numbers); an IBAN only with its country's length and check. In
a locale or translation file (a `locales/`, `i18n/`, `l10n/`, `translations/` or `lang/`
folder), a password, card, IBAN or connection string is the translation's text and not listed;
a key or token there is. A key-shaped value is listed `api_key` under a provider-named key
variable the detectors miss (`GROQ_KEY`, `AZURE_OPENAI_KEY` as 32 hex characters), and as the
first argument of a client constructor that takes the key there (`cohere.ClientV2("...")`); a
key's placeholder (`REPLACE_ME`, `your-key`, a run of `0000` or `xxxx`) and a hash under a hash's
name (`hashed_api_key`, `*_hash`) are not. The value itself is never written or printed.

A client made at the top of one module (`export const openai = new OpenAI()`, a default export,
`module.exports`, or `client = OpenAI()` in Python) is followed into the modules that import it
by name, through a relative import, a `@/` or `~/` path, an alias a `tsconfig.json` or
`jsconfig.json` declares (`compilerOptions.paths`), modules that re-export it (`export { x } from`,
`export * from`, up to three deep) or a Python import: its calls are found there,
and the lead of the module that makes it counts as explained by the scan. So is an AI library a
Python module imports and others import from it (`from app.llm import completion`), and a client
a function or method returns (`self._get_client().models.generate_content(...)`, or a helper
module's `get_bedrock_client()` returning `boto3.client("bedrock-runtime")`): the calls are found
where they are made. An SDK method passed by reference
(`self.retryer(self.client.chat.completions.create, **kwargs)`,
`functools.partial(client.converse, ...)`, `asyncio.to_thread(...)`) is a call at the call it is
passed to, read with that call's arguments; an `--add` entry for one names that callee
(`self.retryer`). `import boto3` is a lead only in a file that names a Bedrock, AgentCore or
SageMaker runtime client (`"bedrock-runtime"`, `"bedrock-agent-runtime"`, `"bedrock-agentcore"`,
`"sagemaker-runtime"`) or calls a helper that returns one. A `tsconfig.json`'s `extends` is not
followed. Only the nearest `tsconfig.json` or `jsconfig.json` that declares
`compilerOptions.paths` is read, so the aliases a `tsconfig.base.json` declares are not. A
namespace re-export (`export * as ns from "./client"`) is not followed. In such code, the agent
also searches for the AI libraries' names.

The same client with other options (`client.with_options(timeout=...)`, `client.copy(...)`,
`withOptions(...)`, kept in a name or chained), a LangChain pipe (`chain = prompt | llm`, then
`chain.invoke(...)`: a call through its model, with that model's timeout), a Bedrock client whose
service a constant names (`boto3.client(SERVICE)`), `self.llm` set to a different client in
each of two classes (each class's call is its own client's), and an SDK loaded when it is needed
(`await import("openai")`, `importlib.import_module("openai")`) are followed.

A call is an SDK's only when the scan can tell its object is that SDK's client: made in the file
or returned to it, or a parameter whose type names the SDK's class (`client: AsyncOpenAI`,
`Optional[Anthropic]`, `client: Anthropic`). So is a client a class keeps: a field whose type
names the class (a pydantic model's or a dataclass's `client: AsyncOpenAI`, a TypeScript field), a
TypeScript constructor's parameter property (`constructor(private readonly openai: OpenAI)`, its
default client read first), what a `@property`, `@cached_property` or `get` accessor returns,
and a class attribute (`_shared = OpenAI()` read as `cls._shared`, `self._shared` or
`Pool._shared`), the class's own or a base's it names in the same file, never a class's beside
it (a Twilio class's `self.client` is never the Anthropic client a class beside it declares). A
call that only ends in an SDK's method name
(`sms.messages.create` in a file that imports anthropic) is none. A known limit: a client passed
in as a parameter with no type gives no call, and its file's import stays `not_explained` only
when no other call of that library was found in the file: a lead is explained by one call found
in its file, not by all of them. So the agent reads every file that imports an AI library once,
whatever its lead's state, follows such a function's callers to the client they pass, and adds
the call.

A minified or bundled file by its name (`.min.`, `.bundle.`), a file over 2 MiB, a file whose
parse runs past its time, and a file whose reading passes the fixed count of steps one file may
take (a count, not a time: the same on every machine and load) are left out, counted in
`counts.left_out_files` (whose `excluded` counts every file `--exclude` took out, of any
language) and named in `files_left_out` (at most 1,000 named) with the reason
(`minified`, `too_large`, `parse_timeout`, `analysis_limit`, `excluded`): no file hangs the
scan. A file with long lines (a long prompt in one string) is read. A name given a value in many
functions is followed in each, to the value nearest its use in its function or a function
around it. `--exclude <glob>` (repeatable) leaves out more: a pattern with no `/` matches a name
(`*.min.js`, `fixtures`), one with a `/` the path from the root (`web/public/**`); `*` is any
run but `/`, `?` one character, `**/` whole folders only (`**/generated.ts` never matches
`notgenerated.ts`), and a `**` at the end anything below; a folder it leaves out is named too.
An excluded file is gone before anything reads it: not counted as another language, not read as
a `package.json` for the tracer, and never sent by `--understand` as a prompt file. A file whose
search for the callers of a wrapper passes its steps keeps the callers found before them. The
agent also reads the manifests'
dependencies (`package.json`, `pyproject.toml`, `requirements*.txt`) for AI wrapper packages the
scan does not follow, and follows their imports as leads.

A call made through a helper, a wrapper or another file can hide from the scan, so the scan also
lists every import of an AI library as a lead. Every file that imports an AI library keeps a
lead of it, even for types only (TypeScript's `import type` or `{ type X }` for every name, a
Python import under `if TYPE_CHECKING:` or from a module of types such as `openai.types...` or
`from google.genai import types`, an import whose names are used only in type annotations): a
client so typed may be called there in a shape the scan does not follow. Such an import makes no
lead of its own only beside another import of its library in the file; when the file's only
imports of the library are of types, the first is the lead. A name used anywhere as a value
makes its lead (`leads`:
`path`, `line`, `library`, `kind`, `priced`, and a `state` of `explained_by_scan`,
`explained_by_agent` or `not_explained`). A lead's `priced` is its library's and, when calls
explain it, only when each of them is priced: an `openai` import whose call points at Groq is
`priced: false`, and so is every `ollama` lead; the report's scan section names the libraries of
such leads. The plain-text summary counts them and lists the
unexplained ones; when no call was found and a lead is not explained, it says the zero is not
trustworthy until those places are read. With `--json` that summary is not printed (`lines` is
empty), and the file says the same and more: `counts.leads` counts the leads by state (its
`explained_by_agent` includes the leads read as no model call, which the summary counts apart),
and `warnings` holds each warning with its `code` and its `message`: `leads_not_explained` while
a lead is `not_explained`; `languages_not_read` whenever files are in languages the scan does not
read (Go, C#, Java and the others counted by extension in `counts.not_scanned`), naming each
language with its files, even beside calls found, as a call in them is neither found nor
counted; `zero_not_trustworthy` when no call was found but unexplained leads were, or such
files were; `readings_replaced` when a scan without `--understand` replaced a scan file
that held the model's readings, which were dropped (the text says so too; a scan with
`--understand` and a new yes brings them back); and, with ollama, `context_unchecked` or
`prompt_uncounted` when ollama did not give the model's context length or a count of the
prompt, so a cut could not be fully checked (the readings are kept). Tell the person each warning, and follow
`kit/AGENTS.md`, "Checking a scan". The file is `cledion.audit_scan` 1.2.0: 1.2.0 only adds
members, `scanned_from`, `counts.leads`, `warnings`, `understanding`'s `address`, `plan`, `processes_sent`,
`answers_invalid` and `calls_failed`, `additions_warned`, `files_left_out`, each lead's
`no_call` and its `kind`s `key_variable` and `model_type`, each call site's `priced`, `reason`,
`without_lead` and `facts.timeout_may_be_set`, a model's `variable`, each refused entry's `list`, `counted`
and `left_out`, the tracer's `starts`, and each tracer entry's `libraries`, `others`, `checks`,
`not_covered` and `built`, so a reader that refuses members it does not know needs the 1.2.0
schema. A 1.1.0 file has none of them: a reader of one counts its `leads` by `state` itself (its
`counts.leads` reads as zeros). One limit: in JavaScript and TypeScript, a `require` makes a lead
only in a declaration (`const c = require("openai")`, not `this.c = require("openai")`), and
`export ... from "openai"` makes none.

While the store holds no call at all, `map` and `report` say no traces have been read yet,
make no estimate and no proposal, and name the processes the folder's scans found as "found by
the scan, not measured yet" (`result.found_by_scan` of both, each process by its `repository` and
`key`). A process is named by its repository and key together: two repositories may each hold
`code:src/main.py::classify`, and both are listed. Calls read but none in the window
are not that: `map` says how many the store holds and to check the window, and names no scan
process. With or without traces, the report of a folder that holds a scan has a ninth section,
"What the code scan found" (`scan` in `report.json`), beside the measured part and not joined to
it: each process the scans found with its `process_key`, its `repository`, its `decision` by the
code alone (`can_move`, `test_first` or `keep`), its `reasons` (the rules), `candidate` and
`problems` (their kinds), and the scans' `call_sites`, `leads_not_explained`,
`unpriced_libraries` and `warnings` (their codes). The summary says how many processes the scan
found. `unpriced_libraries` holds the libraries of the leads with `priced: false` only: a library
that only a call added without a lead reaches is not named there, so the agent names such calls
itself.

A lead has four kinds (`kind`). `import`. `provider_url`, a string literal holding a provider's
address (`api.openai.com`, `api.anthropic.com` and the others of the catalog's table), which a
raw HTTP call may use; comments and docstrings make none. Only an `--add` entry that names a
`provider_url` lead explains it, and the summary marks it `(provider address)`. An entry whose
leads of its library are all addresses may point at an SDK call of another family without
`library_mismatch`; one that names an import of its library too is refused. `key_variable`, a read of
a provider's key variable (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY`,
`GEMINI_API_KEY`, `MISTRAL_API_KEY`, `GROQ_API_KEY` and the other catalogued providers') through
`os.environ[...]`, `os.getenv(...)`, `os.environ.get(...)`, `process.env.X` or
`process.env["X"]`, in a file with no other lead of that library: a call the scan found there to
that library or provider explains it, and the summary marks it `(provider key read)`.
`model_type`, an import of a framework's model base type (`@langchain/core/language_models/*`,
`@langchain/core/embeddings`, `langchain_core.language_models`, `langchain_core.embeddings`,
LlamaIndex's `LLM`), even for types only: a model object handed in from elsewhere is called near
it; the summary marks it `(model base type)`. `zeroentropy`, `@google-cloud/aiplatform` (and
`google.cloud.aiplatform`) and `sarvamai` (and its address) are leads of libraries the audit does
not price. Every LangChain provider package is a lead (`langchain_<provider>`,
`@langchain/<provider>`), priced only when the audit prices its provider (`langchain_mistralai`
and `langchain_ollama` are not); the framework's own packages (`langchain_text_splitters`, `@langchain/textsplitters`)
and its vector stores are none. Python's `langgraph` and Node's `@langchain/langgraph/prebuilt`
are leads of LangChain; Anthropic's cloud SDKs for Node (`@anthropic-ai/bedrock-sdk`,
`vertex-sdk`, `foundry-sdk`) are leads of `@anthropic-ai/sdk`; boto3 is a lead in a file that
names a Bedrock, AgentCore or SageMaker runtime client; `@aws-sdk/client-sagemaker-runtime`,
`@aws-sdk/client-bedrock-agentcore` and `google.cloud.aiplatform_v1` (and `v1beta1`) are leads
the audit does not price.

`--add <file>` gives the scan the calls an agent read, as `{"calls": [{"path", "line", "text",
"call", "library", "method", "explains"}]}`, written outside the repository and the audit
folder; `text` is the line at `line` as written, trimmed at both ends, and an optional `reason`
(one line, at most 200 characters) says why it is a model call; the summary prints it beside the
call. Each entry is checked on its own: the file must be one the scan read, a call with that
callee must start on that line, the line must read as `text`, the library must be one the catalog
or its leads name, and the method a method name. For a library the audit prices, a method the
catalog does not know reaches a model is never refused: the entry is kept and listed in
`additions_warned` with the code `method_unknown` and `methods`, the ones the catalog knows; the
agent opens the call again, drops the entry if it is a client's files, queues or uploads (no
model call), and else writes the known method it matches. An entry written for an earlier
version is never refused for its method. An entry whose leads are all provider addresses may
name the endpoint's method (`chat.completions.create` for an `ollama` address's
`/v1/chat/completions`) with no warning. Each lead it explains (`path:line`) must be in the
call's file or a file that file imports, a module imported from its package (`from app import
conf`) included (else `lead_out_of_reach`), and one of them a lead of its library or, for a
framework
(`langchain`, `@langchain`, `llama-index`, `litellm`, `ai`), of a provider it wraps; on a call the
catalog knows, the library must be of that call's family. A call through a library the leads name
but the audit does not price (`groq-sdk`, `mistralai`) is kept with any method, named by its
library and marked `priced: false`. A call with no lead (a raw call to a provider outside the
catalog, a call inside a dependency or through an SDK the catalog does not know, an app's call
into a framework's registry such as semantic-kernel's) is an entry with `explains: []`, the real
package name as `library` (`other` for a raw call outside the catalog) and a `reason`, required
here: it is kept, never priced, marked `without_lead`, its provider `unknown` for an unknown
package, and the summary lists it as "added without a lead", with its reason; the agent never
leaves it out of what it tells the person. Without a reason such an entry is refused
`library_unknown` or `lead_not_found`. Entries on one call each count, and
the call is read as the first accepted entry that names an import of its library says (an
entry naming only addresses never decides it): one call is one library, so on a call the
catalog does not know, a later entry of another family that names an import is refused like
one on a call the catalog knows. A checked call is read like
any other. An entry that fails explains nothing and is listed in
`additions_rejected` (its path cut to 200 characters, control characters dropped) with its code
(`not_walked`, with `left_out` saying why when the scan found the file but left it out
(`minified`, `excluded`, `analysis_limit`, `test`, `tests`, `build` or `dist` for such a folder
a `.gitignore` lists...), `no_matching_call`,
`line_changed`, `library_unknown`, `method_invalid`, `lead_not_found`, `lead_out_of_reach`,
`reason_invalid`, `already_counted` (its call is a call of a helper whose model call the scan
found, or of a function that leads, through any number of calls, to such a helper, the found
call named in `counted`: the call is counted there, and its callers are the processes; a model
call whose argument calls such a helper is its own call, and kept), and `library_mismatch`: no
lead it explains is one its library may explain, or its call is another family's, as the
catalog knows it or as the first accepted entry naming an import on it says), and the rest of
the run goes on. When an entry adds a call, the scan also looks for every function that leads to
a call it found, for `already_counted`: one more pass over every file it read for each level of
the deepest chain of calls. That took 0.09 s for 30 levels over 430 files, but may take minutes
on a very large repository. An added call
explains every lead of its library in its own file, as a found call does. Leads with `priced:
false` are followed like the others: their calls are found or added, named and unpriced. A call
an entry adds takes what the scan knows of its client when it follows the client to where it is
made: its class, and so its provider, and its timeout. Acceptance is read from
`additions_rejected`: `found_by` only says which source gave the call kept, `scan` when the scan
found that call by itself and `agent` when only an entry found it, whatever its method. While the code is unchanged, pass the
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
`additions_invalid`. The file is read before the folder is looked at or cloned, so a missing
folder is named only once the file is fixed.

A lead whose library is used for no model call (imported for its errors or constants only, or
never used) is explained by a `no_calls` entry in the same file: `{"no_calls": [{"path", "line",
"text", "library", "reason"}]}`, beside `calls` or alone. `path`, `line` and `library` are the
lead's own, `text` is its line as written, trimmed at both ends, and `reason` says in one line (1
to 200 characters) why no model call is made there. The agent writes one only for a line it has
opened and read, and only when the library reaches no model from there. Its lead becomes
`explained_by_agent` with `no_call` set to the reason (every other lead has `no_call: null`), and
the summary shows `read: no model call here: <reason> (<path>:<line> <library>)`. It is checked
like a call entry: `not_walked`, `lead_not_found` (no lead on its line), `line_changed` (the line
no longer reads as `text`), `library_mismatch` (the lead there is of another library) and
`reason_invalid` (an empty reason, one over 200 characters, or one with a line break). A lead the
scan or a call entry explains keeps that state, with no `no_call`. Each refused entry of
`additions_rejected` has a `list`, `calls` or `no_calls`, and its `index` in that list. A call
entry written in `no_calls`, or a `no_calls` entry in `calls`, refuses the run with
`additions_invalid`.

The tracer step (`tracer`) says how to record the calls, with no code change. It has an entry for
`python` only when a Python file holds an AI call (or imports a library whose calls the scan
does not read, such as `cohere`, or holds a provider's address; a key variable's read or a model
base type alone makes none), and one for `node` when that language holds an AI call or an
import of an AI library. When its
`line` starts with "This app may already send traces to <X>" (the code imports Langfuse,
LangSmith, `@vercel/otel` or `@opentelemetry/sdk-node`, or sets LangSmith's tracing), the agent
asks the person first which processes send their traces there, names that service as a source for
those, and adds the tracer to the others. Its `libraries` name each AI library the language uses
with `guide`, the guide in the kit's repository that records its calls:
`capture/guides/python-openai.md` for Python's `openai`, `capture/guides/anthropic.md` for
Python's `anthropic`, `capture/guides/litellm.md` for Python's `litellm`,
`capture/guides/google-genai.md` for Python's `google-genai` (one instrumentation below 3, another
from 3), `capture/guides/openllmetry.md` for Python's `ollama` and `cohere` (OpenLLMetry's
instrumentations, whose spans this kit reads as calls; they record prompts and replies by default,
`TRACELOOP_TRACE_CONTENT` their switch, which the agent tells the person),
`capture/guides/node.md` for Node's `openai`, `@anthropic-ai/sdk` (from 0.134.0, the
first release that traces itself; an older one records nothing), the AI SDK (`ai` 7, with
`@ai-sdk/otel`) and LangChain.js over OpenAI or Anthropic, through the kit's preload
(`capture/node/`), and `capture/guides/clouds.md` (the cloud provider's own logging, no
launcher) for `boto3`, `vertexai`, `@aws-sdk/client-bedrock-runtime` and LangChain over Bedrock
or Vertex AI; for `boto3`, `capture/guides/bedrock.md` is a second route, under the launcher,
never beside the first. LangChain (`langchain`, `@langchain`) is listed once for each guide its
calls follow, by the provider under each class: `langchain-openai` the OpenAI guide,
`langchain-anthropic` the Anthropic one (a streamed `ChatAnthropic` call has no output content).
Only those guides apply. Beside litellm,
Python's `openai` follows `litellm.md` too: OpenLLMetry's `opentelemetry-instrumentation-openai`
goes in instead of the Python guide's `opentelemetry-instrumentation-genai-openai`, or each call
through litellm's `openai/` and `azure/` routes is recorded twice (the kit counts the two
records once only when they share a response id, a model and both token counts and start within
5 seconds of each other; a server that sends no response id leaves the call counted twice); and
that instrumentation records content by default (`TRACELOOP_TRACE_CONTENT`), which the agent
tells the person. The AI SDK's spans, through `@ai-sdk/otel`, carry prompts and replies whatever
the Node guide's content switches say: a company that keeps no content leaves out
`@ai-sdk/otel`, and its AI SDK calls are then not recorded, which the agent tells the person too.
A library with `guide: null`, such as LlamaIndex, `mistralai` or the Claude Agent SDK (its own
process calls the model, so Anthropic's guide does not record it), has no guide yet, and the
guides cannot be counted on to record its calls: the agent tells the person so, naming each one.
`line` says it all in sentences: a Python process starts under
`opentelemetry-instrument` put in front of the command that starts it, which runs the program
that loads the code, not the file itself (for a web app, its server, such as uvicorn or
gunicorn); a Node process under the kit's preload, `<kit>` being a copy of the kit's repository:
`node --require <kit>/capture/node/preload.cjs` in front of the file it runs, `node --import
<kit>/capture/node/preload.mjs` for an ES-module app, the `--require` form in `NODE_OPTIONS` for
a tsx start, and for a Next.js app, which has no start file, `instrumentation.ts` loading the
preload from `CLEDION_PRELOAD` with `serverExternalPackages: ['openai']` in `next.config.js`.
The preload sends each call within half a second: a process that calls `process.exit()` sooner
after a call loses it, and a call in a worker thread is not recorded; the agent tells the person
where the app does either. `not_covered` lists the places no guide covers yet, each `what` with its `path`:
`edge_runtime`, `browser` (a `"use client"` file, one in a `client/` folder or an Electron `renderer/` folder, or the
`src/` of a page a bundler builds; its package is no start file for its calls), `raw_http`
(an added call whose callee is `fetch`, `axios`, `requests`, `httpx` or the like) and
`tsx_commonjs` (`openai` in an app tsx runs as CommonJS, which the preload does not see; in ES
modules it does). Their calls
are not in `libraries` (but a Bedrock or Vertex AI client's), and no guide's command fits them:
the agent tells the person so, naming each place. `file` is a guessed start file, never the
whole app, and set only when it is the one candidate with no other start beside it (for Python:
a FastAPI or Flask app, a Django project's `wsgi.py` or `asgi.py`, never its `manage.py`, the
module a `[project.scripts]` entry names, a main guard, then a package's `__main__.py`);
`candidates` are files the scan could not choose between, or one beside another start; both are files the
repository holds, for Node only of packages that use an AI library, themselves or through a
package of the repository their `dependencies` name (not `devDependencies`; in a workspace, a
library another package runs, the workspace's root included, is run by those packages: theirs
are the start files, and the library's `main` is never one, only a `start` script of its own; a
workspace's member whose start is its `main`, with no `start` script, is at most a candidate),
and under `examples/`,
`demos/`, `scripts/`, `docs/` or a test folder only when nothing else starts; `built` lists start files
that are build output, under a `dist/` or `build/` folder a `.gitignore` lists or not there yet
(one under such a folder the repository holds is a start file); `others` are other starts that
use an AI library; `starts` lists each process a Procfile starts, by name, with the file its
command runs when the scan can tell (never the command). `checks` holds `no_start_file`, `several_processes`
(a Next.js app that uses an AI library counts as one of them),
`build_output` (a start file under `dist/` or `build/`, in `built`) and `provider_address` (no
guide records a raw HTTP call to a provider's address). The scan file is `cledion.audit_scan`
1.2.0; a 1.1.0 file still reads. Follow `kit/AGENTS.md`, "Checking a scan", step 6.

## The review page

`cledion-audit review --offline` serves the page people use for steps 5, 6 and 10 in a browser on
the same computer, and holds the folder like any command until it stops. It listens on
127.0.0.1 only, on a random port, and prints on stderr two addresses, one for person A and one
for person B (the result, printed when the page stops after 30 minutes without a request, repeats
them as `desks`, each `person` and `address`; stopped by Ctrl-C, it exits 130 with `result` null
and no `desks`, so read the addresses from stderr), each under its own random path with a token that works once: the first visit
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
| `not_an_audit_folder` | 2 | wrong `--dir`, or `init` first; when the message says the audit was closed, nothing runs on the folder any more: its report, verdicts and `deletion-record.json` stay readable as files |
| `config_invalid` | 2 | fix the field of `audit.toml` the reason names (with its line when the file does not parse, and what it expects; the value is never repeated; a Windows path goes in single quotes or with `/`) |
| `folder_not_empty`, `audit_exists`, `store_without_key` | 1 | `init` wants a new or empty folder |
| `owner_only_unavailable` | 1 | set `CLEDION_AUDIT_KEY` and run `init` again |
| `audit_folder_busy` | 1 | another `cledion-audit` holds the folder; wait for it |
| `write_failed` | 1 | a file could not be written or deleted; the reason ends with the system's error code (`(OS error 13)`: a permission), and `error.details` gives `os_error` and `kind` (`permission_denied`; on Windows `access_denied` or `sharing_violation`). On Windows a write or delete a file an antivirus holds for a moment refuses (codes 5 and 32) is made again for about five seconds in all first (a write whole, the retries within it sharing those five seconds). A `close` that stopped this way says that running `close --yes` again is safe: it finishes it |
| `unreadable`, `no_files` | 1 | a file source's path cannot be read or holds no trace file: the reason names the path, and for Git Bash's `/c/...` the `c:/...` to write in `audit.toml` |
| `key_env_invalid` | 2 | `CLEDION_AUDIT_KEY` is not 64 hex characters, or a key variable names it |
| `key_missing`, `key_permissions`, `key_invalid`, `key_exists` | 1 | restore the key file (owner-only) or set `CLEDION_AUDIT_KEY`, not both |
| `link_in_folder` | 1 | put the file or folder itself where the link is |
| `link_in_path` | 1 | a link is on the path given or on a source's path: give the path itself |
| `hard_link_in_folder` | 1 | the key or the store has another name: put a copy of its own in the folder, then `close` again |
| `no_sources` | 1 | `probe` and `read` found no `[[source]]` in `audit.toml`: name one (step 2) |
| `consent_required` | 1 | ask the person; set `consent = true` |
| `source_key_missing`, `model_key_missing` | 1 | the named environment variable is not set; for `scan`, run it without `--understand` for the code facts alone |
| `offline` | 1 | the step needs the network: run it without `--offline` if allowed |
| `host_not_allowed` | 1 | `read`: a trace service's `host` is not https (http only on 127.0.0.1 or localhost) at its root, with no user, path, query or fragment; the reason names the source; `--offline` skips the service unchecked |
| `process_unknown`, `process_ambiguous` | 1 | see `map`; give the key |
| `card_incomplete`, `card_not_confirmed`, `card_file_invalid`, `data_restricted` | 1 | back to the person and the card |
| `card_changed` | 1 | the review page's card changed after its page was opened: open the card again, then confirm |
| `card_exists` | 1 | `card draft` left the draft file that is there already (it may hold a person's edits), the process's confirmed card, or both, as the reason names: confirm the draft, or add `--replace` only if the person says to replace what is named |
| `test_set_too_small`, `test_set_unchanged` | 1 | read more traces, or other `--weeks` |
| `source_unknown` | 2 | `--reset-resume` takes a source's number in `audit.toml`, from 1 |
| `source_not_read`, `file_source`, `pull_under_way` | 1 | only an API source that has been read has a resume point to reset |
| `file_too_large` | 1 | a source's file is past 512 MB uncompressed (named, with its size); nothing of it was stored: split the file or rotate the collector's file, then read again |
| `not_enough_memory` | 1 | a file source's files need more memory than is free (up to about 20 KB a call, 20 times the bytes; both named); nothing of it was read: read the files in parts, moved into subfolders by time with each period's trace and log files together, each subfolder a source of its own in `audit.toml` (a call split across two parts is read in each apart); `probe` says the same |
| `datadog_web_address` | 1 | a Datadog `host` is the site's web address: set it to the API address the message names |
| `too_many_projects` | 1 | a LangSmith workspace lists more than 100,000 projects: use a key scoped to a smaller workspace |
| `source_partial` | 1 | the service answered part of a page (Datadog's `timeout`) again after it was asked again; nothing was skipped: `read` again later |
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
| `process_key_secret` | 1 | `freeze` refused: the process key holds a secret an earlier version stored unredacted, and the key would name the set and stand in its manifest; make a new audit folder and read the source again |
| `port_unavailable` | 1 | `review` found no free port on 127.0.0.1: free one, then start it again |
| `map_file_invalid` | 1 | `map/map.json` is not the map's file, or holds an estimate the map does not make: run `map`, then `money`, then `report` |
| `map_file_mismatch` | 1 | `map/map.json` was made for another audit, window, read of the store or money defaults: run `map`, then `money`, then `report` |
| `flag_date_invalid` | 1 | a flag in `map/map.json` names a date the report cannot read: run `map` again |
| `outbox_file_invalid` | 1 | a cases file under `testsets/` holds a line that is not JSON: freeze the set again |
| `yes_required` | 2 | `close` needs `--yes`; `scan --understand` and `card draft` with a model printed the calls, tokens, cost, the provider and address they go to, what each call would send and the plan's hash, and wrote every request, masked, to the plan file they name (`scan/<name>.plan.txt`, `drafts/<name>.plan.txt`): show the person both, ask, then run it again with `--yes --plan <hash>` |
| `plan_changed` | 1 | the plan `scan --understand` or `card draft` built is not the one approved with `--plan`: no code and no key was sent; show the person the new preview in `lines[0]`, ask again, then run it with the new hash |
| `scan_folder_missing`, `scan_folder_unreadable` | 1 | give `scan` the repository's folder itself (a link is not followed) |
| `git_url_invalid`, `git_missing`, `git_clone_failed`, `repos_not_ours` | 1 or 2 | give `--git` an address without a user name, token or password; git must be installed and reach it with the company's own access (a credential helper) |
| `additions_invalid` | 1 | the `--add` file is not valid JSON of its shape (`lines[0]` says where): fix it and run `scan` again |
| `scan_name_taken` | 1 | the scan file of this name holds another source's scan (`lines[0]` names both and the old file's path); nothing was cloned, read, sent or written: another repository, run the scan again with `--name <another name>`, such as the one `lines[0]` suggests; the same repository moved or cloned again, remove the old scan file (or move it out of the audit folder), then scan again |
| `scan_source_taken` | 1 | another scan file holds this repository's scan under another name (`lines[0]` names it); nothing was cloned, read, sent or written: scan it under that name (`--name <that name>`), or remove that file first |
| `move_rules_invalid`, `move_rules_unreadable`, `estimates_invalid` | 1 | the bundled rules or estimates are broken: a build problem, report it |
| `closed_already`, `close_unfinished` | 1 | `close` runs once; finish one that stopped with `close --yes` |
| `deletion_not_verified` | 1 | the record is written: its entries with `verified` false name what is still there; ask the person |
| `record_invalid` | 1 | the folder holds a deletion record that does not match it: ask the person, never remove it to get past |
| `file_too_large` | 1 | the file given is larger than that kind of file can be |

### The model steps

Every code and status of `scan --understand` and `card draft` with a model. A code is
`error.code`; a `read_status` and a `read_error` are on each process of the scan file
(`understanding.calls_failed` counts the `read_error`s); a warning is in `warnings`.

| Code or status | Where | What it means, and what to do |
|---|---|---|
| `provider_missing` | exit 2 | no `--provider` (or, for `card draft`, no `--template` either): ask the person which model |
| `key_env_invalid` | exit 2 | `--key-env` names `CLEDION_AUDIT_KEY`: name the model's own variable |
| `max_processes_zero` | exit 2 | `--max-processes 0`: give 1 or more (200 unless given) |
| `yes_required` | exit 2 | the preview, no code and no key sent: show `lines[0]`, ask, then run the same command again with `--yes --plan <hash>` |
| `offline` | exit 1 | a model step with `--offline`: run it without, only with the person's yes |
| `scan_name_taken` | exit 1 | `scan`: the scan file of this name holds another source's scan (`lines[0]` names both and the old file's path); nothing sent: another repository, run it again with `--name <another name>`; the same repository moved or cloned again, remove the old scan file, then run it again |
| `scan_source_taken` | exit 1 | `scan`: another scan file holds this repository's scan under another name (`lines[0]` names it); nothing sent: run it under that name, or remove that file first |
| `model_key_missing` | exit 1 | the key's variable is not set: ask the person to set it, never for the key |
| `host_not_allowed` | exit 1 | `--base-url` is not allowed for the provider; `lines[0]` says what is (ollama and `openai-compatible`: `https` on any host, or `http` on 127.0.0.1 or localhost); nothing sent |
| `not_configured` | exit 1 | `openai-compatible` without `--base-url`, or an `anthropic` model it does not have; `lines[0]` names the fix; nothing sent |
| `model_not_found` | exit 1 | the ollama server does not have the model (`lines[0]` names those it has): `ollama pull <model>` there, or another `--model`; nothing sent |
| `plan_changed` | exit 1 | the plan is not the one approved: no code and no key sent; show the new preview in `lines[0]` and ask again |
| `model_reads_failed` | exit 1 | `scan`: the model read none of the processes sent; `lines[0]` counts the failures and says why; no scan file written. Fix the cause, then run it again with the same `--plan`, or scan without `--understand` |
| `no_traces` | exit 1 | `card draft`: the process has no traces: read them first, or `--template` |
| `llm_auth` | exit 1 | the server refused the key (HTTP 401 or 403), or asked for one when none was sent; `lines[0]` names the variable; nothing more sent, no scan file or card written: the person checks the key there, or names the right variable with `--key-env` |
| `llm_rate_limited` | exit 1 | `card draft`: the server asked to slow down, three times; or, with ollama (`scan --understand` too), ollama did when asked for its models before the preview: wait, then again |
| `llm_http` | exit 1 | `card draft`: another HTTP error; or, with ollama (`scan --understand` too), an HTTP error when ollama was asked for its models before the preview: check `--base-url` and `--model` |
| `llm_transport` | exit 1 | the server could not be reached (for ollama, already when asked for its models): start it, or check `--base-url` |
| `llm_timeout` | exit 1 | `card draft`: no answer within `--model-timeout` seconds, twice; or, with ollama (`scan --understand` too), no list of its models within it before the preview: with the person's yes, a larger `--model-timeout` |
| `llm_decode` | exit 1 | `card draft`: the answer could not be read, twice: a larger model, or `--template`; or, with ollama (`scan --understand` too), its list of models could not be read before the preview: check `--base-url` |
| `llm_schema_invalid` | exit 1 | `card draft`: the answer did not match the card's shape, twice: a larger model, or `--template` |
| `llm_refused` | exit 1 | `card draft`: the model declined: another model, or `--template` |
| `llm_context_too_small` | exit 1 | `card draft` with ollama: the samples and the answer need a longer context than the model has; nothing sent: a model with a longer context (`ollama show <model>` prints it), or `--template` |
| `llm_prompt_cut` | exit 1 | `card draft` with ollama: ollama cut the request to fit its context; the answer not kept: check that nothing drops `num_ctx`, or a model with a longer context |
| `read` | `read_status` | the model read the process; `reading` holds what it said |
| `not_read_by_a_model` | `read_status` | no `--understand`: the code facts alone |
| `answer_invalid` | `read_status` | the answer failed the schema twice (`answers_invalid`): a larger model may do better |
| `call_failed` | `read_status` | the call failed: `read_error` gives its code |
| `over_the_cap` | `read_status` | past `--max-processes`: not sent |
| `auth` | `read_error` | the key was refused: the run stops and refuses with `llm_auth` |
| `rate_limited` | `read_error` | the server asked to slow down, three times: wait, then again |
| `http` | `read_error` | another HTTP error: check `--base-url` and `--model` |
| `transport` | `read_error` | the server could not be reached: check that it runs, and `--base-url` |
| `timeout` | `read_error` | no answer within `--model-timeout` seconds, twice: a larger `--model-timeout` |
| `refused` | `read_error` | the model declined: another model |
| `context_too_small` | `read_error` | ollama: the request and its answer need a longer context than the model has; not sent: a model with a longer context, not a larger one |
| `prompt_cut` | `read_error` | ollama cut the request to fit its context; the answer not kept: check that nothing drops `num_ctx`, or a model with a longer context |
| `model_reads_failed` | warning | some processes sent were not read; the message counts them by reason |
| `readings_replaced` | warning | a scan without `--understand` dropped the readings the file it replaced held: a scan with `--understand` and a new yes brings them back |
| `context_unchecked` | warning | ollama did not give the model's context length (asked without the key): that the model holds the context was not checked, and a cut is seen only under 85% of the estimate; the readings, or the card draft (`result.warnings`), kept |
| `prompt_uncounted` | warning | ollama gave no count of the prompt: whether it cut it could not be checked; the readings, or the card draft (`result.warnings`), kept |
