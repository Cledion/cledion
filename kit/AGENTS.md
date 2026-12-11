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
- **Keep the audit folder out of synced folders** (OneDrive, Dropbox, iCloud Drive). The audit
  folder, and the folder it sits in, must be writable only by the person running the audit.

## Reading a result

Every command prints this envelope with `--json`:

```json
{"argv": [...], "cledion": "0.1.3", "command": "map", "error": null, "exit": 0,
 "format": "cledion.cli.v1", "lines": [], "ok": true, "result": {...}}
```

- `ok` is `true` and `exit` is `0` when the command did its work. Then read `result`.
- When `ok` is `false`, `result` is `null`. Read `error.code` and act on it (see
  [Every error code](#every-error-code)). `error.message` is the reason, in words: give the
  person that. `lines[0]` holds the same reason. At a preview (`yes_required` or `plan_changed`
  with a plan) the reason is the preview: its first line says to show it to the person, then to
  run the same command again with `--yes --plan <hash>`, the hash given. `error.exit` repeats
  `exit`. Only a crash (exit 4, `error.type` `panic`, or `runtime` when the tool cannot start) or
  an interrupt (exit 130) has no reason of its own: its `error.message` says what the exit
  means, and `lines` is empty. Any other exit 4 gives its reason, `unexpected error
  (<error.type>)`. A `write_failed` adds `error.details`: the system's error as codes,
  `os_error` (its number, or null) and `kind`.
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
{"argv":["--version"],"cledion":"0.1.3","command":"","error":null,"exit":0,"format":"cledion.cli.v1","lines":[],"ok":true,"result":{"machine":"x86_64","platform":"linux","version":"0.1.3"}}
```

If the command is not found, the tool is not installed or not on the `PATH`: follow
[README.md, Requirements and install](README.md#requirements-and-install), or ask the person
where it is. On Windows the program is `cledion-audit.exe`. If a build stops, read
[README.md, If the build fails](README.md#if-the-build-fails) before trying anything else.

## The sequence

`<audit-folder>` is the audit's folder. `<process>` is a process key from the map, such as
`name:doc-type-classify` or `prompt:ticket-fields` (the part before `:` depends on the source).
Put a key or label with spaces in quotes. Run the steps in order. Where a step says **Stop and
ask**, ask the question as written (fill in the parts in `<>`), and wait. The steps have the same
numbers as in [README.md, A real audit](README.md#a-real-audit-step-by-step).

Which steps to run:

- every audit starts with step 1 and step 2. Step 2 scans the company's code first, always, and
  then names its traces, if it has any. Traces are not needed to start;
- **no traces yet:** steps 1 and 2 (the scan), then 5 and 14: the map and the report name each
  process the scan found, as found by the scan and not measured yet. Then tell the person where
  each tracer goes ([Checking a scan](#checking-a-scan), step 6). Skip steps 3, 4 and 6 to 13. Ask
  before step 15: once traces are recorded, the audit goes on from step 3 in the same folder
  (check the window first, as step 4 says), and `close` ends it;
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
If the person asked only for their code to be read, still ask: the scan keeps its file in this
folder, sealed under the audit's key. For the name, offer the repository's (such as
"<repository> code scan"), and use it only if the person agrees. The period and the content
setting do not change the scan; strict or standard sets what `--understand` masks.

Read: `result.files` (`["audit.toml", "key", "store.db"]`), `result.key` (`file`: the key is the
folder's `key` file; `environment`: it comes from `CLEDION_AUDIT_KEY`), `result.protection`
(should be `owner_only`), `result.consent_text` and `result.file_consent_text` (the consent
sentences).

Check: `ok` is true. If `protection` is `not_set`, tell the person the folder could not be made
owner-only. Tell the person once: the audit folder, and the folder it sits in, must be writable
only by them; the tool's checks against links protect the audit only then.

### 2. The company's code, then its traces

**First the code, always.** `scan` reads a repository's Python, JavaScript and TypeScript where
it is, and lists the AI calls, the processes they belong to, the keys written in the code and
where a tracer goes. It changes nothing in the repository and needs no traces. Ask the person
where the company's code is. **Stop and ask:** "May I read the code in <folder>? The scan reads
it where it is and changes nothing in it."

```sh
cledion-audit scan <folder> --dir <audit-folder> --offline --json
```

For a repository on the company's git host, ask instead: "May I clone <address> into the audit
folder to read it? The clone is a plain copy of the code, not redacted or encrypted, and stays
there until `close` removes it." Then run the scan with `--git <address>` in place
of the folder, and without `--offline`. The scan's file is `scan/<name>.json.sealed`, `<name>`
the folder's name (or the address's last part), and a scan of the same repository again replaces
it (the same folder by another path, through a link or, on Windows, in another case, is the same
repository; a folder and a `--git` address are two). A scan whose name another repository's scan
file holds (`one/app`, then `two/app`) is refused with `scan_name_taken` (exit 1), which names
both and keeps the earlier file. Ask the person which it is:
- another repository: run its scan again with `--name <another name>` (`lines[0]` suggests one,
  such as `two-app`), and the map and the report name its processes in that repository;
- the same repository, moved or cloned again: remove the old scan file, at the path `lines[0]`
  names, or move it out of the audit folder, then scan again. A second name would count its
  processes twice.

For the same reason, a scan of a repository that another scan file holds already, under another
name, is refused with `scan_source_taken` (exit 1), naming that file: scan it under that name
(`--name <that name>`), or remove that file first. A scan file an earlier version wrote names no
source: it is replaced as before, with no check. Check the scan now
as [Checking a scan](#checking-a-scan) says, its steps 1 to 5; its steps 6 (the tracer) and 7
(your summary) come after the report
(step 14), and the model's reading (`--understand`) is its step 8. `close` (step 15) removes the
scan's file and the clone. If the person has no code to give, go on with the traces.

**Then the traces, if the company has any.** Ask the person where they are: folders of exported
files (OpenTelemetry, Amazon Bedrock, Vertex AI) or a trace service
(Langfuse, LangSmith, Datadog). If they have none yet, the audit goes on without them: tell the
person what the scan found, and that the money figures need traces; run step 5 and step 14, which
name the processes the scan found; then give the tracer advice
([Checking a scan](#checking-a-scan), step 6), with the capture recipe
([README.md, Traces](README.md#traces-and-what-to-do-if-you-have-none-yet)) for recording the calls.
Vertex AI's log keeps no status: a Vertex call with no logged response is neither a failure nor
priced, so do not tell the person a Vertex error rate.

**Stop and ask, once per source:** "Do you confirm this for <source, e.g. the OpenTelemetry
export in /data/traces>: '<result.file_consent_text for files, or result.consent_text for a
trace service>'? I will add this source with consent = true only if you say yes."

Add one `[[source]]` block, with `consent = true`, to the end of `<audit-folder>/audit.toml` for
each source the person confirmed, as in [README.md, Connecting traces](README.md#connecting-traces).
Leave out every source the person declined: a block with `consent = false` makes `read` refuse
with `consent_required` after reading the others, and deletes the calls read from it before.
On Windows, write paths with forward slashes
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
and `fix`: what to switch on at the source). `probe` reads the files as `read` does (an
OpenTelemetry folder's spans joined to the log records of all its files), so a field it counts as
missing is missing from what `read` would store.

Check:

- every file source is `probed`. Tell the person which fields are missing and the `fix` for
  each. Missing input or output limits the test set;
- **two tracers:** when `probe.recorded_twice` is there, two instrumentations (its `scopes`)
  record the same calls, and every one of them would be counted twice. **Stop and ask:** "Your
  app records each AI call twice, by <scopes>. Could you keep one of the two tracers (the
  capture guides say which), record again, and tell me when it is done?";
- a trace service is always `not_probed`: that is expected. Its check is step 4's result;
- **no traces yet:** a file source that is `probed` with `probe.calls` 0 has no traces (`read`
  would then refuse with `no_files` when the folder holds no trace file, or `no_calls` when its
  files hold no call). **Stop and ask:** "The source <source> holds no traces yet.
  Does your app record its AI calls somewhere else? If not, the capture recipe in `capture/`
  sets up recording; run your app with it for a while, then we read again. Until then, shall I
  go on with what the scan found: the map, the report and where each tracer goes?" If they say
  yes, take the "no traces yet" route of [Which steps to run](#the-sequence).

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
`result.sources[]` with `status`, `calls`, `inserted` (new calls stored) and `bad_lines`. Reading
again stores no call twice. From an `otel` source, it fills in what a stored call lacked and the
same call now carries (an outer span written after its inner one brings its counts and content),
redacted as any new call is, and changes no stored value; such a call is not in `inserted`. The
other way round is not caught: a call whose two nested tracers write apart, read when only its
outer span is written, is counted twice once its inner span is read. Read once the app has
stopped, and tell the person so when they record while you read. A file source read again passes
over each file unchanged since its last complete read (same path, size, modified time and
content) and counts it in `unchanged_files`: its calls are stored already, so `calls` counts only
the files read this time, and a fill needs the outer span's file to be new or changed.

Check: `traces_in_window` is above 0. If it is 0, either the window does not cover the traces
(tell the person, and check `--window-end`), or there are no traces yet (step 3's question). On
`pull_too_long`, see the code table.

**Going on later in the same folder.** A `--window-end` chosen at step 1 ends the window there:
traces recorded after it fall outside it, and `map` leaves them out. Before you read traces
recorded since, check `window_end` in `audit.toml` against them. When the window does not cover them, ask the person. With their
yes, set `window_end` to a time after the newest of them, or remove the line so the window ends at
the clock (`window_days` keeps its length, so the oldest traces may fall out), then run this step
and step 5 again. Or make a new audit folder for the new period (step 1).

### 5. map

```sh
cledion-audit map --dir <audit-folder> --json --offline
```

Read: `result.processes[]`, each with `key`, `label`, `calls_per_day` (`requests_per_day` is the
same number, kept for older readers), `monthly_cost_usd` (of
the calls with a known price only), `unpriced_calls` (calls with no known price, such as a call
that records no token counts, a local model's or a failed call's, or one whose dated model id is
of another generation than the price list's, such as `mistral-large-2512`, which add nothing to
the cost and are never priced at the average of the others) and `card_status`; `result.month_hours` (the month `monthly_cost_usd` is given in: 730 hours unless
the folder's `money-defaults.json` changes it, the same month as every other cost the tool shows);
`result.observed` (`first_call_at`, `last_call_at` and `days`: every rate a day and cost a month
is over the days from the window's first call to its last, at least one; null with no call);
`result.traces` (calls in the window) and `result.stored_calls` (every call the store holds, in
the window or not); `result.files` (`map/map.json`, `map/map.html`, whose costs a month are in
the same month, which `map.json` names in `month_hours`);
`result.flags` (each with `process_key`, `kind`, evidence and effect); and `result.ranking`:
`measurable[]`, each with `process_key` and `estimate` (`verdict`: `worth_measuring`,
`unlikely_to_pay` or `measure_to_know`, and `premise`, "if quality holds"), `mapped_only[]`, each
with `process_key` and `reasons` (such as `too_few_cases`, `output_not_recorded`), and
`proposal`, the ranking's sentence. Each plain-text line ends with the process's estimated outcome.
Also `result.calls_left_out[]` (per process, the calls no count may hold, left out of the counts,
and why: a call left out for its name, tokens, cost or latency adds nothing to any cost, while a
process left out whole because its counts do not hold together, `counts_out_of_range`, keeps its
cost) and `result.removed`: `["map/money.json"]` when `map` removed the money file made from
the map it replaces (run step 6 again after it).

Check: if `result.stored_calls` is 0, no trace has been read yet. The map then makes no estimate
and no proposal, and `result.found_by_scan` lists the processes the scan found, not measured yet,
each by its `repository` and `key`: two repositories may each hold a process of the same key.
Show the person those processes, say they are not measured yet, skip steps 6 to 13, and go to
step 14. If `result.stored_calls` is above 0 but `result.traces` is 0, the traces were read but
none falls in the window: do step 4's window check with the person (`window_end` in
`audit.toml`), and never tell them they need a tracer. Otherwise show the person the processes,
their estimated outcomes and the proposal, each cost with its month ("$23.67 a month (730
hours)"). An estimated outcome is never a recommendation to move: say "if quality holds".
**Stop and ask:** "Which of these processes should the audit look at closely (a card and a test
set)?" A test set needs at least 300 usable calls in the window. Under `content = "none"` every
process is mapped only: skip the question.

### 6. money

```sh
cledion-audit money --dir <audit-folder> --json --offline
```

Read: `result.files` (`["map/money.json"]`), `result.processes[]` (each process priced, with its
candidates, its low, expected and high saving a month and its outcome), `result.not_priced[]`
(each process not priced, with `process_key` and `reason`: the map's code, such as
`map_cost_unknown`, or `out_of_scope` and the reasons of a process mapped only),
`result.defaults_file` (`bundled`, or the folder's `money-defaults.json`), `result.defaults_sha256`
and `result.map_sha256` (the map the figures were taken from), and `result.unpriced_calls` (by
process key, the calls of each priced process with no known price: the cost of today `money`
compares with leaves them out, and each process's line says "9 of 435 calls unpriced, not in
today's cost"). Say so when you show that process's figures.

`result.worth_measuring_bar` is the bar an expected saving a month must meet to be worth
measuring: at least the larger of `usd_month` ($250 by default) and `share_of_today` (10%) of
today's cost. `result.least_usable_cases` is what a process needs before it is measured at all:
that many usable cases (300 by default) in the window, calls whose input and answer are both
recorded. Say both when you show the figures; for a process `too_few_cases`, the person traces it
for longer.

Check: on `money_nothing_to_price` (no process could be priced), go on: it is not an error to fix.
On `money_map_missing`, run step 5 first. On `map_file_mismatch` (the money defaults changed, or a
`read` came, after `map`), run step 5, then this step again. A negative saving means the small
model would cost more than today. The figure covers only the calls read from traces, so a process
that records no trace is not in it: say so when you show it, with the processes not priced. If
you ran `scan` ([Checking a scan](#checking-a-scan)), add that a tracer goes in each process the
scan lists.

To price with other values (a GPU price, a Savings Plan discount, the region), only when the
person gives them: copy `kit/config/audit/money-defaults.json` from the kit's repository into the
audit folder as `money-defaults.json`, change only those values (keep every member and add none;
[README.md, Estimates only](README.md#estimates-only-or-measured-on-the-companys-own-gpu) lists
the members), then run step 5 and this step again. On `money_defaults_invalid`, `lines[0]` names
the member.

### 7. card draft

```sh
cledion-audit card draft --dir <audit-folder> --process <process> --template --json --offline
```

(To draft with a model instead, ask the person first; then run without `--offline` and without
`--template`, with `--provider <anthropic|openai|ollama|openai-compatible> --model <model-name>`.
It sends a few redacted sample calls to that provider, and only the plan the person approved, as
step 8 of [Checking a scan](#checking-a-scan) does: the first run sends no samples and no key (for
ollama it only asks the server, with no key, which models it has and the model's context length)
and refuses with `yes_required`, `lines[0]` the preview (the provider, the address, the key's
variable, how many samples, the tokens and the cost, for ollama the context it is asked for, the
plan file and the plan's hash). The plan file, `drafts/<name>.plan.txt` (the card draft's
`<name>`: the process's label and a short hash of its key), holds the request exactly as it would
be sent, its samples masked, with ollama its context (`num_ctx`) and the one resend at twice it,
and states the one more request sent if the answer cannot be read (the same request at the same
context, a fixed sentence it writes out added to the user text):
show the person the preview and tell them the plan file is theirs to read; the plan's hash is the
file's SHA-256. With the person's yes, run the same command again with `--yes --plan <hash>`; if a
sample, a setting or an option changed since, it refuses with `plan_changed`, sends nothing, and
writes the new plan to the same file.
When the model's answer cannot be read or does not fit the card, the draft sends the request once
more with a fixed text added that says so: the plan states that text and that this second
request may be sent, so the person approves both; read it in the plan.
`result.tokens_in`, `tokens_out` and `cost_usd` say
what the call used, `result.plan` and `address` where it went. A model that does not answer within
`--model-timeout` seconds, 120 for anthropic and openai and 600 for ollama and
openai-compatible unless you give it, is asked once more; then the draft refuses with
`llm_timeout`. With ollama, the plan states the context the request asks for (`num_ctx`), long
enough for the samples and the answer, and the one resend at twice it should ollama cut the
request: a model too short for them refuses with `llm_context_too_small` at the preview, before
anything is sent, and an answer ollama gave after cutting the samples is not kept
(`llm_prompt_cut`), nor one to the repair request, which goes at the same context with the same
resend.
Neither means a larger model would do better: the person gives `--model` one with a longer
context, or checks that nothing between the tool and ollama drops `num_ctx`. When ollama did not
give the model's context length or a count of the prompt, the draft is kept and
`result.warnings` says so (`context_unchecked`, `prompt_uncounted`): tell the person.)

Read: `result.file` (the draft's path, relative to the audit folder), `result.process_key`,
`result.existing_card` (true: a draft file or a card was there already; with `--template` the
file holds the stored card's content).

Check: on `card_exists`, `lines[0]` names what is there: the draft file, which may hold the
person's edits, the process's confirmed card, or both. Nothing was changed and no model was asked.
It comes before any preview, so the person never approves a draft that is then refused.
With a draft file, go on to step 8 with that file. With a confirmed card alone, the card is done:
`card show` prints it. Add `--replace` only when the person says to throw those edits away or to
draft the confirmed card again; with a model, `--replace` turns the confirmed card back into a
draft, to confirm again, and is part of the plan the person approves: a yes to a plan without it
gives `plan_changed` with it.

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

Keep every other member as it is, and add none. On Windows, saving the file from PowerShell is
fine: UTF-8 with or without a byte-order mark, or UTF-16, is read, here and in every JSON file the
tool reads. Show the person the filled card. **Stop and ask:**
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
the `secrets`, `emails` and `phones` a strict pass still finds in the cases' content, and
`secret_kinds`, the secrets by kind: `api_key`, `card`, `password` and the like; a phone number
counts as a phone number only; each case's own id, group, time and source trace and span ids are
the tool's, and are not counted), `result.samples[]` (previews of the first, middle and last
case of each cases file: `case_id`, `input` and `reference`, each cut at 240 characters and
marked ` [...]` when cut, a secret in them masked), `result.total_bytes`, `result.warnings`,
`result.flagged`.

**Stop and ask:** show the person the file list, the `found` counts, every warning and flagged
item, and the samples, and say that the samples are previews: each case's full input and its
reference answer (the live system's answer) are in the `cases.jsonl` files listed, and both leave
with the set. Then: "These <n> files (<total_bytes> bytes) would leave this computer for the
measuring job. Please open the files listed to read the cases in full. Do you approve sending
them?" Nothing leaves without a yes, and the tool never sends anything: a person moves the files.

If the company does not measure, go to step 14.

### 11. answers import (measured path only)

After the company has run the measuring job (its runbook ships with the `cledion` package once
that package is published), ask the person for the folder
holding `predictions.json` and `predictions.jsonl`, and the job's deletion record if there is one.

```sh
cledion-audit answers import --dir <audit-folder> --process <process> --from <predictions-folder> --deletion-record <record-file> --json --offline
```

(Leave out `--deletion-record` if there is none.) Check: `ok` is true. A `predictions_*` code
means the answers are not for this test set, or not whole. A refused import leaves nothing under
`answers/`.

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
one address per person on stderr while it runs (`the review page for Person A: <address>`); the
JSON result, printed only when the page stops after 30 minutes without a request, repeats them as
`result.desks` (each `person` and `address`). Stopped by Ctrl-C, it exits 130 with `result` null
and no `desks`. So read the addresses from stderr. Give each person only their own address, on this
computer. It holds the folder until it stops (Ctrl-C, or 30 minutes without a request).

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
`result.items_redacted`, and `result.found_by_scan` (while no trace has been read, the processes
a code scan found, each by its `repository` and `key`; the report names them as found by the
scan, not measured yet). When the folder holds a scan, `report.json`'s `scan` is section 9, what
the scan found: each process with its `process_key` and `repository` (two repositories may each
hold a process of the same key, and both are listed), its `decision` by the code alone
(`can_move`, `test_first` or `keep`), its `reasons`, `candidate` and `problems`, and the scan's
calls, leads not explained, unpriced libraries and warnings. The unpriced libraries are those of
the leads with `priced: false`: a library that only a call added without a lead reaches is not
among them, so name such calls yourself ([Checking a scan](#checking-a-scan), step 2). Tell
the person both parts: what the traces measured and what the scan found. `outcome` is `worth_measuring`, `unlikely_to_pay` or `measure_to_know`
with `basis` `estimated` (the map's estimate); a measured outcome with `basis` `measured`;
`out_of_scope` with `basis` null (mapped only); or null when the process was not judged
(`report.json`'s summary gives each process's reason). When the folder holds a scan, the report
also says what the code scan found. While no trace has been read, its summary says that no AI
process was measured or priced yet, and `result.found_by_scan` lists the processes the scan
found, not measured yet.

Check: `ok` is true. Check the command's result, not only that the files exist: a refused run
may leave an earlier run's files. On `map_file_mismatch` (the money defaults changed, or a `read`
came, after `map`) or `money_file_mismatch` (`map/money.json` was not made from this map), run
`map`, then `money`, then `report` again. Tell the person that an estimated outcome holds only if
quality holds, and that no provider's bill was checked.

Then, when the company's code was scanned, give the tracer advice and your summary of the scan
([Checking a scan](#checking-a-scan), steps 6 and 7): for each process with no traces, the start
command to change and the launcher it needs. With no traces yet, this is where the audit stands
until they are recorded: then go on from step 3 in the same folder.

### 15. close

**Stop and ask:** "Closing deletes the encrypted store and its key for good, and the measuring
job's answers in clear (an answer may echo a secret; the verdict keeps their hash). It keeps the
report, the cards, the test sets, the labels and the verdicts. Have you kept everything you need?
May I close the audit now?"

```sh
cledion-audit close --dir <audit-folder> --yes --json --offline
```

Read: `result.all_verified` (should be `true`), `result.deleted`, `result.kept`,
`result.record` (`deletion-record.json`), `result.record_sha256`, `result.key_source`.

Check: on `deletion_not_verified`, the record's entries with `verified: false` name what is still
there: tell the person. If `key_source` is `environment`, tell the person to remove
`CLEDION_AUDIT_KEY` from wherever it is kept. After `close`, every command on the folder but
`init` refuses with `not_an_audit_folder`, its message saying the audit was closed (`init`
refuses with `folder_not_empty`, as the folder is not empty): read the report and the verdicts as
files.

## Checking a scan

`scan` finds the calls its catalog knows. It follows a client made at the top of one module
(`export const openai = new OpenAI()`, `export default`, `module.exports`, or `client = OpenAI()`
in Python) into the modules that import it by name (a relative import, a `@/` or `~/` path or an
alias a `tsconfig.json` or `jsconfig.json` declares in `compilerOptions.paths`, through modules
that re-export it with `export { x } from` or `export * from`, `from app.llm import client`), and
a Python module's re-export of an AI library (`from app.llm import completion` where
`app/llm.py` imports it from litellm): those calls are found, and the lead of
the module that makes the client is explained. It also follows a client that a function or a
method returns (`self._get_client().models.generate_content(...)`, or `client =
get_bedrock_client()` where a helper module's function returns `boto3.client("bedrock-runtime")`),
in the same file or from a module that defines the function at its top level. An SDK method
passed by reference (`self.retryer(self.client.chat.completions.create, **kwargs)`,
`functools.partial(client.converse, ...)`, `asyncio.to_thread(client.messages.create, ...)`) is
a call at the call it is passed to: that call's line, read with that call's arguments; an
entry for such a call names that callee (`self.retryer`) as its `call`. It also follows the
same client with other options (`with_options(...)`, `copy(...)`, `withOptions(...)`), a
LangChain pipe (`prompt | llm`, then `.invoke(...)`), a Bedrock client whose service a constant
names, `self.llm` set to a different client in each of two classes, and an SDK loaded when it is
needed (`await import("openai")`, kept, taken apart or used in place, and Python's
`importlib.import_module("openai")`). A call is an SDK's
only when the scan can tell its object is that SDK's client: made in the file or returned to
it, or a parameter whose type names the SDK's class (`client: AsyncOpenAI`,
`Optional[Anthropic]`, `client: Anthropic` in TypeScript). So is a client a class keeps: a
field whose type names the class (a pydantic model's or a dataclass's `client: AsyncOpenAI`, a
TypeScript field `private client!: OpenAI`), a TypeScript constructor's parameter property
(`constructor(private readonly openai: OpenAI)`, with or without a default client), what a
property or cached property returns (`@property`, `@cached_property`, a `get` accessor), and a
class attribute (`_shared = OpenAI()`, read as `cls._shared`, `self._shared` or
`Pool._shared`). A class reads only its own such client, or that of a class it names as a base
in the same file: a class beside it gives it none (a Twilio class's `self.client`, which its base
in another module sets, is never the Anthropic client a class beside it declares). A call that
only ends in an SDK's method name (`sms.messages.create`, `store.embeddings.create`) is none. A
known limit: a client
passed in as a parameter with no type (`def ask(client, text)`) gives no call, and its file's
import stays `not_explained` only when the scan found no other call of that library in the file:
follow the function's callers to the client they pass, and add the call. A call made through a wrapper, a helper that returns a function, or a client passed
from file to file in another way can still hide from it, and the scan then says zero where
there are calls. Every import of an AI library is a **lead**: a place to look (`import boto3`
only in a file that names a Bedrock, AgentCore or SageMaker runtime client, `"bedrock-runtime"`,
`"bedrock-agent-runtime"`, `"bedrock-agentcore"` or `"sagemaker-runtime"`, or calls a helper that
returns one). So is a provider's address in a string, a read of a provider's key variable, and
an import of a framework's model base type. Every file that imports an AI library keeps a lead
of it, even when the import brings in types only: TypeScript's `import type` (or `{ type X }`
for every name), a Python import under `if TYPE_CHECKING:`, an import from a module of types
(`openai.types...`, `from google.genai import types`), or an import whose names are used only in
type annotations (`client: AsyncOpenAI`). A client so typed may be called there in a shape the
scan does not follow (an object of another module's class, `agent.client.responses.create`).
Such an import makes no lead of its own only beside another import of the same library in the
file, whose lead stands for both; when the file's only imports of the library are of types, the
first is the lead. When the scan finds the file's calls, the lead is `explained_by_scan`; when it
is `not_explained`, read it as any other lead, and write a `no_calls` entry for it when the
library reaches no model there (types for a function's signature, say). A name used as a value
anywhere in the file (`new OpenAI()`, `except openai.APIError`) makes its lead. One limit:
in JavaScript and TypeScript, `require("openai")` makes a lead only in a declaration (`const c =
require("openai")`, not `this.c = require("openai")`), and a re-export (`export { OpenAI } from
"openai"`, `export * from "openai"`) makes none. A `tsconfig.json`'s `extends` is not followed.
Only the nearest `tsconfig.json` or `jsconfig.json` that declares `compilerOptions.paths` is
read, so the aliases a `tsconfig.base.json` declares are not. A namespace re-export (`export *
as ns from "./client"`) is not followed. In such code, also search for the AI libraries' names,
and read what you find as you read a lead. Check the leads after every scan of the company's
code:

1. Run:

   ```sh
   cledion-audit scan <folder> --dir <audit-folder> --offline --json
   ```

   Read `result.leads`. Each lead has `path`, `line`, `library`, `kind`, `priced` and `state`:
   `explained_by_scan` (a call the scan found in that file has its library: at least one call
   of the file, not every one, so the file may still hold calls the scan missed),
   `explained_by_agent` (an entry you added explains it) or `not_explained`. A lead's `priced`
   is its library's, and, when calls explain it, only when each of them is priced: an `openai`
   import whose call points at Groq is `priced: false`, and so is every `ollama` lead (a local
   model has no price in the list). A lead a `no_calls`
   entry explains (step 2) also has `no_call`, the entry's reason; for every other lead
   `no_call` is null. `kind` says what made the lead: `import` (an import of the library),
   `provider_url` (a provider's address in a string: see step 2), `key_variable` (a read of a
   provider's key variable, such as `os.environ["OPENAI_API_KEY"]` or
   `process.env.ANTHROPIC_API_KEY`, in a file with no other lead of that library) or
   `model_type` (an import of a framework's model base type: LangChain's `BaseChatModel`,
   `BaseLanguageModel` or `Embeddings`, LlamaIndex's `LLM`). With `--json` the scan's plain-text summary
   is not printed (`lines` is empty); the result says the same and more (its warnings, such as
   the zero's, also name the languages the scan does not read). `result.counts.leads` counts the
   leads by state; its `explained_by_agent` includes the leads read as no model call (`no_call`
   set), which the summary counts apart. `result.warnings` lists each warning with its `code`
   and `message`: `leads_not_explained` while a lead is `not_explained`; `languages_not_read`
   when files are in languages the scan does not read (Go, C#, Java and the others, by
   extension in `result.counts.not_scanned`), even beside calls found; and
   `zero_not_trustworthy` when the scan found no call but found unexplained leads or such
   files: then its zero is not trustworthy until those are read. A scan without `--understand`
   that replaced a scan file holding the model's readings adds `readings_replaced`: the
   readings were dropped, and only a scan with `--understand` (a new plan, a new yes) brings
   them back. With ollama, `context_unchecked` says ollama did not give the model's context
   length, and `prompt_uncounted` that it gave no count of the prompt for some processes read:
   their readings are kept, but a cut could not be fully checked. Tell the person each warning. For `languages_not_read`, name the languages and
   their files from its message: a call in them is neither found nor counted, and this kit does
   not read them.

   Read `result.files_left_out` too: the files of a scanned language the scan left out by its
   own rules, each with its `reason`: `minified` (a `.min.` or `.bundle.` file, by its name; a
   file with long lines, such as a long prompt in one string, is read), `too_large` (over
   2 MiB), `parse_timeout`, `analysis_limit` (its reading passed the fixed count of steps one
   file may take: a count, not a time, so the same file is left out on every machine) or
   `excluded`; a folder `--exclude` leaves out is named too, as `excluded`. At most 1,000 are
   named; `result.counts.left_out_files` and `result.counts.left_out_folders` count them all,
   and `excluded` there counts every file `--exclude` took out, of any language.
   A file left out is not read: tell the person which, and if one is the company's own source,
   say so. `--exclude <glob>` (repeatable) leaves out more: a pattern with no `/` matches a
   file's or folder's name (`--exclude "*.generated.ts"`), one with a `/` its path from the
   repository's root (`--exclude "web/public/**"`). `*` is any run of characters but `/`, `?`
   one of them, `**/` any number of whole folders (`**/generated.ts` is `generated.ts` in any
   folder, never `notgenerated.ts`), and a `**` at the end anything below. A file it leaves out
   is gone before anything reads it: not counted as another language, not read as a
   `package.json` for the tracer, and never put in what `--understand` sends, as a prompt file.

   The scan follows the libraries its catalog knows. An app may reach a model through a wrapper
   package it does not know (an agent framework, a company's own SDK). Read the manifests'
   dependencies (`package.json`, `pyproject.toml`, `requirements*.txt`) for such packages, and
   follow each one's imports in the code as you would a lead.
2. Read every file that imports an AI library once, whatever its lead's state: a lead
   `explained_by_scan` says one call there was found, not all (a client passed in untyped, beside
   one the scan follows, gives no call), and add each call the scan missed as below. For each
   `not_explained` lead, priced or not: open the file at that line. Follow the
   library through helpers, wrappers, returned functions and other files to each call that
   reaches a model, and write one entry per call, on the line that starts the call (not on a
   call of a helper whose call the scan found, nor on a call of a function that leads, through
   any number of calls, to such a helper: that entry is refused `already_counted`, naming the
   found call, which is counted already and whose callers are the processes; a model call whose
   argument calls such a helper, as in `llm.invoke(rewrite(q))`, is a call of its own and is
   kept):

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
   (letters, digits, `_` and `.`), such as `chat.completions.create`, `responses.create`,
   `messages.create`, `models.generate_content`, `invoke`, `completion`, `generateText`. For a
   library the audit prices, a method the catalog does not know reaches a model is never
   refused: the entry is kept, and listed in `result.additions_warned` with the code
   `method_unknown` and `methods`, the ones the catalog knows for the library. Open the call
   again: a client's other methods (files, queues, uploads) are no model call, so drop such an
   entry; for a real model call, write the known method it matches, if one does. An entry
   written for an earlier version is read the same way: it may get this warning, and is never
   refused for its method. An entry for a provider's address may name the endpoint's method
   with no warning (below). An added call explains, as a found one does, every lead of its
   library in its own file. `explains` lists the other leads the call explains, each
   `path:line`, each in the call's file or in a file that file imports (a module imported from
   its package, as in `from app import conf`, counts), inside the repository (else
   `lead_out_of_reach`). An entry of a framework (`langchain`, `@langchain`, `llama-index`,
   `litellm`, `ai`) may explain the leads of the provider it wraps, such as the address or the
   SDK import of the model a helper builds. An optional `reason` says in one line (at most 200
   characters) why the call reaches a model; the summary shows it beside the call. Add only
   lines you have opened and read.

   **A library the audit does not price.** A lead with `priced: false` (`groq-sdk`,
   `mistralai`, `cohere`, `ollama`...) may still be a real model call. Write its entry with the lead's
   library and the method as written, and a `reason`: any method is taken, the call is kept
   with `priced: false` and named by its library, and the person sees it as not priced.

   **A call with no lead.** Some model calls leave no lead: a raw HTTP call to a provider
   outside the catalog, a call made inside a dependency (a vector store's embedding function)
   or through an SDK the catalog does not know (`azure-ai-inference`, `voyageai`), and an app's
   call into a framework that holds the model call behind a registry (semantic-kernel's
   `kernel.get_service(...)`, then `service.get_chat_message_content(...)`). Record each on the
   app's own line that starts the call: `library` is the real package name (`other` for a raw
   call to a provider outside the catalog), `method` the method as written, `explains` empty,
   and a `reason`, required here. Each is kept, never priced, its provider `unknown` for a
   package the catalog does not know, and marked `without_lead`; for a framework the app's call
   is the process, not the framework's handler. The summary lists each as "added without a
   lead", with its reason. Never leave these calls out of your summary to the person: name each
   one, and say that the money figure does not cover it.

   **Key reads.** A `key_variable` lead is where the code reads a provider's key: a client is
   made near it, often through a wrapper package the catalog does not know. Follow the key to
   the client it is given to and on to each call that client makes, and add those calls with
   the lead's library (or, for a framework the key is given to, the framework's library). A
   call the scan found in the same file to that library or provider explains the lead. Where
   the key is only read to be passed on (a settings module), write a `no_calls` entry that says
   where it goes.

   **Model base types.** A `model_type` lead is an import of a framework's model base type,
   kept even when it is imported for types only: a model object made elsewhere (by a flow
   node, a factory or a registry) is handed in, and its calls (`model.invoke(...)`,
   `llm.chat(...)`) are near it. The scan cannot tell which model it is. Search the file for
   calls on objects of that type, and add each one with the framework's library (`@langchain`,
   `langchain`, `llama-index`) and its method; the provider is read from the model where the
   code names one.

   **Provider addresses.** A `provider_url` lead is an address in a string, not an import,
   which a raw HTTP call (`requests`, `httpx`, `fetch`) may use. Follow it to the
   HTTP call that uses it, which may be in another file, and add an entry for that call with the
   lead's library and the SDK method closest to the endpoint: `/v1/chat/completions` is
   `chat.completions.create`, `/v1/messages` is `messages.create`, `:generateContent` is
   `models.generate_content`. Such an entry is taken with no `method_unknown` warning when every
   lead it explains is an address, whatever methods the library's own client takes (an `ollama`
   entry with `chat.completions.create` for `/v1/chat/completions`). A call the scan found never
   explains a `provider_url` lead; only an entry that names it does. If the address only
   configures an SDK client the scan already
   found, point at that SDK call: it is then matched as found by the scan, and the lead is
   explained. Such an entry may point at another family's client only while every lead of its
   library it names is an address: naming an import of its library too, it is refused
   `library_mismatch`, as the import is not explained by another family's call.

   **A lead with no model call.** When you have opened the lead's line and read the code that
   uses the library, and it makes no model call (imported for its errors or its constants only,
   or imported and never used), write a `no_calls` entry for the lead instead, in the same file:

   ```json
   {"calls": [],
    "no_calls": [{"path": "app/errors.py", "line": 3,
                  "text": "from openai import OpenAIError",
                  "library": "openai",
                  "reason": "imported for its errors only; nothing here calls a model"}]}
   ```

   `path`, `line` and `library` are the lead's own. `text` is the lead's line as written,
   trimmed at both ends. `reason` says in one line, at most 200 characters, why no model call is
   made there. Write it only for a line you have opened and read, and only when the library
   reaches no model from there: if it does, write call entries instead. The lead becomes
   `explained_by_agent` with `no_call` set to your reason, and the summary shows `read: no model
   call here: <reason>`. Either list may be left out of the file.
3. Write the entries to a file outside the repository and outside the audit folder, and run:

   ```sh
   cledion-audit scan <folder> --dir <audit-folder> --offline --json --add <file>
   ```

   **After `scan --git`.** The code is in the clone, `<audit-folder>/repos/<name>`, `<name>` being
   the scan's `--name`, or else the address's last part without `.git`: open the leads' files
   there, and write each entry's `path` relative to the repository, as for any scan. Run every
   later scan of it as the first one ran, with `--git <address>` in place of `<folder>`, with the
   same `--name`, and without `--offline`, after the
   person's yes to reach the git host again: `--git` with `--offline` is refused with `offline`,
   and a second name for the same address with `scan_source_taken`.
   Each such run clones the repository again, so check the leads again if its code changed.

   The scan checks each entry on its own: the file must be one it read, a call with that callee
   must start on that line, the line must read as `text`, the library and method must be valid,
   the leads it explains must be in reach, one of them a lead its library may explain (its own,
   or a wrapped provider's for a framework), and on a call the catalog already knows
   the library must be of that call's family (`anthropic` and `@anthropic-ai/sdk` are one
   family). Several entries may point at one call: each is checked, and the call is read as the
   first accepted entry that names an import of its library says; an entry naming only
   addresses never decides it. One call is one library: a later entry on it of another family
   that names an import is refused `library_mismatch`. A `no_calls` entry is checked the same
   way: its file must be one the
   scan read, a lead must be on its line (else `lead_not_found`), the line must read as `text`
   (else `line_changed`), that lead must be of its library (else `library_mismatch`), and its
   reason must be one line of 1 to 200 characters (else `reason_invalid`). A lead the scan or a
   call entry explains keeps that state, with no `no_call`. An entry that fails is listed in
   `result.additions_rejected` with its `list` (`calls` or `no_calls`), its `index` in that list,
   `path` (cut to 200 characters, control characters dropped), `line` and `code` (`not_walked`
   (with `left_out`, the reason, when the scan found the file but left it out: `minified`,
   `excluded`, `analysis_limit`, `test`, `tests`, `node_modules`, and `build` or `dist` for such
   a folder a `.gitignore` lists...), `no_matching_call`,
   `line_changed`, `library_unknown` (a library neither the catalog nor its leads name, in an
   entry with no `reason`), `method_invalid`, `lead_not_found` (a reference that is no lead, or
   none in an entry with no `reason`), `lead_out_of_reach`, `library_mismatch`,
   `reason_invalid`, `already_counted` (with `counted`, the found call's `path:line`)); it
   explains no lead, and the others are kept. For `already_counted`, a run whose entries add a
   call also looks for every function that leads to a call the scan found: one more pass over
   every file it read for each level of the deepest chain of calls. That took 0.09 s for 30
   levels over 430 files, but a very large repository may take minutes. An accepted call entry
   with a method the catalog does not know is in `result.additions_warned`, with its `index`, `path`, `line`, `code`
   (`method_unknown`) and `methods`: read it, and fix or drop the entry. An entry
   is accepted when it is not in `result.additions_rejected`; `found_by` only says which source
   gave the call kept: `scan` when the scan found that call by itself (an entry on it is then
   matched, not added), `agent` when only an entry found it. A method the catalog knows can show
   `agent`: the scan missed that call there, such as one on an object it could not tie to the
   SDK's client (a client passed in as a parameter with no type), whether or not the file
   imports the library.
   Fix or drop each rejected entry and run it again. While the code does not change, pass the
   file with `--add` on every later scan of it (such as `scan --understand`): a scan run without
   it has none of the calls only its entries found, and leaves the leads they explain
   `not_explained`. An entry is tied to lines, not to its call: its own line and the lines of
   the leads it explains. Once the code changes, an entry is refused with `no_matching_call`
   when its call moved or went, `line_changed` when another call with that callee now starts on
   its line but the line reads differently, `not_walked` when its file was renamed or removed
   (or is now left out, with `left_out`), and `lead_not_found` when a lead it explains (or a
   `no_calls` entry's lead) moved. One limit:
   a line that reads exactly the same is still accepted. So after each change to the code, check
   the scan again from step 1, without `--add`, and write the entries afresh. Delete the file
   when no entry is needed any more, and at the latest when the audit is closed: `close` does
   not remove it. A file that is not valid JSON of this shape (an object of objects) refuses the
   whole run with `additions_invalid`; `lines[0]` says where. So does an entry of one list
   written in the other: a call entry in `no_calls`, or a `no_calls` entry in `calls`.
4. For the leads still `not_explained`, and every call and lead with `priced: false`, tell the
   person where they are and why: imported for its errors only, imported and not used, or a
   library this audit does not price. A call site is `priced: false` when the scan does not
   price it: a call whose cost is not in tokens the traces carry (audio, images, video,
   moderation, OCR and reranking calls; batches, priced at
   batch rates, not the standard ones the audit holds; realtime and live sessions; hosted agent
   turns: an Anthropic Managed Agents session's events or start, its dreams and deployments,
   `beta.agents.sessions`, `bedrock-agent-runtime`'s agents and flows, `bedrock-agentcore`; a
   `sagemaker-runtime` endpoint's call, whose cost is the endpoint's; the Claude Agent SDK's
   `query`, whose own process calls the model, out of the app's traces); the calls of a library
   the audit does not price (`groq`, `mistralai`); and any call whose `provider` the audit does
   not price, whatever the client's class: a provider other than OpenAI, Azure OpenAI (an Azure
   AI Foundry address, `azure`, too), Anthropic (its Foundry and AWS clients too), Bedrock,
   Vertex AI and Gemini (LangChain's `ChatNVIDIA`, litellm's `groq/...` model, the AI SDK's
   `@ai-sdk/groq`, and the OpenAI SDK or `ChatOpenAI` pointed at Groq); a local server,
   `ollama` (ollama's own client too) or `self-hosted` (a local model is left out of the price
   list on purpose); and `openai-compatible (...)`, an address the kit does not know (the kit
   cannot tell who serves it, so it claims no price). The rule applies to what the label names:
   a class the catalog cannot map to a provider (LlamaIndex's `Groq` or `OpenAILike`, the AI
   SDK's `createOpenAICompatible`) says `unknown`, which counts as priced. The scan does not
   price a `priced: false` call; once its traces are read, its cost counts when they record a
   cost or a model the price list holds, and `unpriced_calls` counts the rest. A hosted agent
   turn, and an OpenAI Assistants run, runs on the provider's side: its work is in the
   provider's own logs, and a tracer in the app records the request at most.
5. **Key places.** Each of `result.key_places` has `path`, `line` and `kind`: `password`,
   `connection` (a connection string or address that holds a password), `api_key`, `token`,
   `private_key` and the others of the detectors. The scan leaves out a value that only names a
   status (`WRONG_PASSWORD = "wrong_password"`), a message (`"Wrong password: try again"`,
   `{"password": "The password is too short."}`) and a format placeholder (`"password: %s"`).
   It also leaves out: a password word in prose, a route (`"/auth/change-password"`), a label
   (`"Mot de passe"`) or a placeholder (`"__E2E_PASSWORD__"`, `"${API_KEY}"`, `"changeme"`); a
   card number without a card's prefix, length and Luhn check, or one that is part of a longer
   number, a decimal, an address, an SVG path or a list of numbers; an IBAN without its country's
   length and check; a password, card, IBAN or connection string in a locale or translation
   file (a `locales/`, `i18n/`, `l10n/`, `translations/` or `lang/` folder: its keys and tokens
   are listed); a key's placeholder (`REPLACE_ME`, `your-key`, a
   run of `0000` or `xxxx`); and a hash under a hash's name (`hashed_api_key`). It adds a
   key-shaped value under a provider-named key variable (`GROQ_KEY`, `AZURE_OPENAI_KEY`) or
   handed first to a client constructor (`cohere.ClientV2("...")`). Tests are not read unless
   `--include-tests`: `test/`, `tests/`, `__tests__/` and `e2e/` folders, and `test_*.py`,
   `*_test.py`, `tests.py`, `*_tests.py`, `conftest.py`, `*.test.*` and `*.spec.*` files. Open each line of `result.key_places`. Tell the
   person which are not keys and which are test values, by these signs: a name with no value; a function call or a variable reference; a
   template, a placeholder or a dictionary word; a value of letters only, or of low entropy; a
   test or example file. When unsure, call it real. Never print or repeat a value.
6. **Tracer.** No line goes in the app's code. Read `result.tracer`. It has an entry for
   `python` only when a Python file holds an AI call, or a sign of one the scan cannot find (the
   import of a library whose calls it does not read, such as `cohere`, or a provider's address);
   an import alone of a library it reads, priced or not, a key variable's read and a model base
   type are leads to follow first (step 2). It has one for `node` when a JavaScript or
   TypeScript file holds an AI call or imports an AI library.
   - **Tracing the app may already have comes first.** When `line` starts with "This app may
     already send traces to <X>", the code imports Langfuse, LangSmith (or sets
     `LANGSMITH_TRACING` or `LANGCHAIN_TRACING_V2`), `@vercel/otel` or
     `@opentelemetry/sdk-node`. Ask the person which of the app's processes send their traces
     there. Name that service as a source in `audit.toml`, of the kind the sentence names, for
     those processes, whose calls are recorded already, and add the tracer the rest of `line`
     gives to the other processes.
   - **The guides follow the libraries.** `libraries` lists each AI library the language uses,
     with `guide`: the guide in the kit's repository that records its calls. Follow only those
     guides. `capture/guides/python-openai.md` covers Python's `openai`;
     `capture/guides/anthropic.md` Python's `anthropic`; `capture/guides/litellm.md` Python's
     `litellm`; `capture/guides/google-genai.md` Python's `google-genai`, with one
     instrumentation below version 3 and another from 3; `capture/guides/openllmetry.md`
     Python's `ollama` and `cohere`, through OpenLLMetry's instrumentations, whose spans this kit
     reads as calls by their `llm.request.type` (they record prompts and replies by default, and
     `TRACELOOP_TRACE_CONTENT` is their switch: tell the person); `capture/guides/node.md` Node's
     `openai` (4.19 to 7), `@anthropic-ai/sdk` (from 0.134.0, the first release that traces
     itself: an older one records nothing, so it must be upgraded), the Vercel AI SDK (`ai`,
     from version 7, with `@ai-sdk/otel`) and LangChain.js over OpenAI or Anthropic, all
     through the kit's preload, `capture/node/`;
     `capture/guides/clouds.md` the Bedrock and Vertex AI clients (`boto3`, `vertexai`,
     `@aws-sdk/client-bedrock-runtime`, and LangChain's), through the cloud provider's own
     logging, with no launcher. For `boto3`, `capture/guides/bedrock.md` is the second route,
     under the launcher; use one of the two, not both, or each call is read twice. LangChain
     (`langchain`, `@langchain`) is listed once for each guide its calls follow: it is recorded
     through the SDK of the provider under each class (`langchain-openai` the OpenAI guide,
     `langchain-anthropic` the Anthropic one), and a streamed `ChatAnthropic` call has no output
     content.
   - **litellm beside the `openai` SDK.** When a Python app uses both, `openai`'s guide is
     `litellm.md` too. Install OpenLLMetry's `opentelemetry-instrumentation-openai` **instead of**
     the Python guide's `opentelemetry-instrumentation-genai-openai`: with both, each call
     through litellm's `openai/` and `azure/` routes is recorded twice (two spans for one call).
     The kit counts the two records once when they share a response id, a model and both token
     counts and start within 5 seconds of each other; a server that sends no response id leaves
     the call counted twice. The litellm guide's instrumentation records prompts and replies by
     default; its switch is
     `TRACELOOP_TRACE_CONTENT`. Tell the person, so that content capture is their decision.
   - **The AI SDK records content always.** Through `@ai-sdk/otel`, its spans carry prompts and
     replies whatever the Node guide's content switches say. A company that keeps no content
     leaves out `@ai-sdk/otel`, and its AI SDK calls are then not recorded. Tell the person.
   - **A library with `guide: null` has no guide yet**: LlamaIndex, `mistralai`, LangChain over a
     provider other than OpenAI (or Azure OpenAI), Anthropic, Bedrock or Vertex AI (Ollama and
     Cohere included), the Claude Agent SDK (its own process calls the model, out of the
     app's traces: Anthropic's guide does not record it), and any other. Do not count on the
     guides to record its calls. Tell the person, naming each such library, that its calls may not
     be recorded and the money figure may not cover them. Some
     may be recorded where the library calls a covered SDK inside it, but never count on it. A
     call that reaches Bedrock or Vertex AI is recorded by that provider's own logging once it is
     on (`clouds.md`), whatever library makes it.
   - **How to start.** `line` says the same in sentences. A Python process starts under
     `opentelemetry-instrument`, put in front of the command that starts it. That command runs
     the program that loads the code, not the file itself: `python` for a script, and for a web
     app its server, such as `opentelemetry-instrument uvicorn app.main:app` or
     `opentelemetry-instrument gunicorn app.server:app`. A Node process starts under the kit's
     preload, with `<kit>` a copy of the kit's repository: `node --require
     <kit>/capture/node/preload.cjs` in front of the file it runs (a CommonJS app); `node --import
     <kit>/capture/node/preload.mjs` for an ES-module app (`"type": "module"`, or a `.mjs` or
     `.mts` file); `NODE_OPTIONS="--require <kit>/capture/node/preload.cjs"` in front of a tsx
     start. A Next.js app (`next` among its dependencies, or an `instrumentation` file) has no
     start file: its `instrumentation.ts` loads the preload from `CLEDION_PRELOAD`, and
     `next.config.js` needs `serverExternalPackages: ['openai']`, as `node.md` shows; `checks`
     then asks for no start file. The places in `not_covered` get no command. The preload sends
     each call within half a second: a Node process that calls `process.exit()` sooner after a
     call loses it (a short job that ends with `process.exit()` right after its calls loses them
     all), and a call made in a worker thread is not recorded. Tell the person, where the app
     does either.
   - **One program, several processes.** The map names a traced call's process by its prompt
     name, else by `gen_ai.agent.name` on its span, else by the service name
     (`OTEL_SERVICE_NAME`, one per program). So when the scan finds several processes in one
     program (a classifier and an extractor, say), their traces under its one service name merge
     them into one process in the map, never judged one by one. Tell the person, and give the
     guides' ways to keep them apart: a fixed prompt name or `gen_ai.agent.name` per task, set on
     each call's span by the app, or each task run as a process of its own, under its own
     `OTEL_SERVICE_NAME`.
   - **Where.** `file` is the scan's guess at a start file, and never the whole app. It is set
     only when there is exactly one candidate and no other start beside it (`others`, several
     Procfile processes, or a build output); otherwise the scan's choice is in `candidates`. For
     Python it looks for a FastAPI or Flask app, then a `wsgi.py` or `asgi.py` (a Django
     project's candidates; never `manage.py`), then the module a console script names in
     `pyproject.toml` (`[project.scripts]`: `mytool = "mytool.cli:app"` gives `mytool/cli.py`,
     or `src/mytool/cli.py`), then a main guard, then a package's `__main__.py` (what
     `python -m` runs), then `main.py` or `app.py`.
     `candidates` are files the scan could not choose between, or, for Node, the start files of
     several packages. Both are files the repository holds; for Node, only of packages that use an
     AI library, themselves or through a package of the repository they run (one their
     `dependencies` name; `devDependencies` do not count). In a workspace, a library (a package
     another package of the repository runs, the workspace's root included, such as
     `packages/llm` under `"@mono/llm": "workspace:*"`) is run by those packages: their start
     files are named, and the library's `main` never is, sure or candidate; only a `start` script
     of its own makes it a process. A workspace's member whose start is its `main`, with no
     `start` script, is at most a candidate: a package may reach it through a path alias, with no
     dependency the scan can see. A start under `examples/`, `demos/`, `scripts/`, `docs/` or a
     test folder counts only when nothing else starts. `built` lists start files that are build
     output: under a `dist/` or `build/` folder a `.gitignore` lists (even when a local build left
     them on disk), or not there yet. One under such a folder the repository holds is a start
     file.
     `others` are other starts (a main guard or a web app) that use an AI library.
     `result.tracer.starts` lists each process a Procfile starts, by `name`, with the `file` its
     command runs when the scan can tell.
   - **`not_covered`: places no guide covers yet**, each `what` with the `path` of the file:
     - `edge_runtime`: a route on the Edge runtime, which never runs in Node;
     - `browser`: a file that runs in the browser (it starts with `"use client"`, sits in a
       `client/` folder or an Electron app's `renderer/` folder, or is in the `src/` of a page a
       bundler builds), whose calls no server-side tracer sees. Its package is no start file for
       them; when every call found is in the browser, `line` says so;
     - `raw_http`: a call you added whose callee is a raw HTTP request (`fetch`, `axios`,
       `requests`, `httpx`), which no SDK's instrumentation sees;
     - `tsx_commonjs`: `openai`, or LangChain.js over OpenAI, in an app started with tsx as
       CommonJS (no `"type": "module"`, not an `.mts` or `.mjs` file). tsx loads such an app's
       modules past the OpenAI instrumentation's hook, so the preload records those calls only in
       ES modules. The Anthropic SDK and the AI SDK are recorded there all the same.

     Their calls are not in `libraries`, but a Bedrock or Vertex AI client's, whose provider logs
     the call wherever it runs. Use no guide's command there. Tell the person, naming each place,
     that no guide covers it yet and its calls will not be recorded for now. The scan reads these
     from the files; check other front-end code by hand.
   - **`checks`**, each to act on:
     - `no_start_file`: no file looks like a start;
     - `several_processes`: more than one process starts (a Procfile names several, several Node
       packages each start one, a Next.js app that uses an AI library among them, or `others` is
       not empty);
     - `build_output`: a start file is build output under `dist/` or `build/`, ignored by git or
       not built yet (`built`), so the tracer goes on the command that runs it after the build;
     - `provider_address`: a string holds a provider's address, and no guide records a raw HTTP
       call that uses it (step 2 says how to follow it).
   - Then find how each process starts: a Dockerfile `CMD`, a Procfile, a `uvicorn` or `gunicorn`
     command, the `start` script of `package.json`, a compose file. Name each start command to
     change, the one that runs built output included, and every process that calls a model.
7. In your summary to the person, say which calls the scan found and which were found by reading
   (`found_by` on each of `result.call_sites`: `scan` or `agent`), and list each lead you read as
   no model call, with its place and reason: "read: no model call here: <reason>".
8. **The company's model reads the processes** (`--understand`), only if the person wants it: it
   sends each process's code, masked, to a model provider. **Stop and ask** which provider and
   model the company uses, and, for a model on this computer or a company server, its address.
   Run the scan without `--offline`, with `--understand --provider
   <anthropic|openai|ollama|openai-compatible>` and `--model <model>` (and `--add <file>` while
   you need it). For example:

   ```sh
   # A hosted provider: the key in ANTHROPIC_API_KEY (or OPENAI_API_KEY for openai).
   cledion-audit scan <folder> --dir <audit-folder> --understand --provider anthropic --json
   # Ollama on this computer, its default model qwen3.5:4b (ollama pull qwen3.5:4b first).
   cledion-audit scan <folder> --dir <audit-folder> --understand --provider ollama --json
   # Ollama elsewhere, or a llama.cpp or company server speaking the OpenAI API.
   cledion-audit scan <folder> --dir <audit-folder> --understand --provider ollama \
     --base-url http://127.0.0.1:11500 --model <model> --json
   cledion-audit scan <folder> --dir <audit-folder> --understand --provider openai-compatible \
     --base-url https://models.example.com --model <model> --key-env <VARIABLE> --json
   ```

   The key is read from the variable `--key-env` names,
   else from `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, which must then be set; `openai-compatible`
   reads `OPENAI_API_KEY` when it is set and sends no key when it is not, and ollama sends none
   unless `--key-env` names one. For ollama or `openai-compatible`, `--base-url` is `https` on
   any host, or `http` on 127.0.0.1 or localhost at any port (ollama's default is
   `http://127.0.0.1:11434`; `openai-compatible` needs it). For ollama, give the server's root,
   without `/v1`; `openai-compatible` takes the root or the root with `/v1`, both work. A
   setting that cannot work is
   refused before the preview, and `lines[0]` says what is allowed. Without `--model`, the
   model is `claude-sonnet-5-5` for anthropic, `gpt-6.2-sol` for openai and `qwen3.5:4b` for
   ollama; for `openai-compatible`, give the name the server serves. Before the preview, the
   tool asks ollama, with no key, for its models and the model's context length, the second with
   the model's name alone (a server that will not list them without a key is not checked then):
   one it does not have refuses with `model_not_found` (the
   person runs `ollama pull <model>` there), and an ollama it cannot reach with
   `llm_transport`.
   That run sends no code and no key (for ollama it only asks the server, with no key, which
   models it has and the model's context length): it refuses with
   `yes_required`, and `lines[0]` is the preview: the processes, the provider and the address
   the requests go to, the variable the key is read from, the tokens and the cost, each
   process's files with their sizes, the plan file (`scan/<name>.plan.txt`: the provider, the
   model, the address and the key's variable, and every request exactly as it would be sent,
   masked; the hash is its SHA-256), and the plan's hash after `--plan`. **Stop and ask:** show
   the person `lines[0]` and tell them the plan file is theirs to read, then: "This sends
   the code of these <n> processes, masked, to <provider> at <address> (<model>), for about
   <cost>. May I send exactly this?" With their yes, run the same
   command again with `--yes --plan <hash>`. It sends only the plan the person saw. On
   `plan_changed`, something changed since the preview (the code, the `--add` file, the
   settings or an option): no code and no key was sent, and `lines[0]` is the new preview: ask
   again.
   After the run that sends, read `result.understanding`: `processes_read` of
   `processes_sent`, `answers_invalid` (answers that failed the schema twice) and
   `calls_failed` (failed calls, by code). When some were not read, `result.warnings` holds
   `model_reads_failed`: tell the person which processes and why (each process's `read_status`
   and `read_error`). When none was read, the run refuses with `model_reads_failed`, says why
   in `lines[0]`, and writes no scan file. When the server refuses the key, the run sends nothing
   more and refuses with `llm_auth`, naming the variable. A process the model does not answer
   within `--model-timeout` seconds (120 for anthropic and openai, 600 for ollama and
   openai-compatible, unless given) is asked once more, then counted under `timeout`; a slow
   local model needs a larger value. `--model-timeout` is not part of the plan's hash.
   With ollama, each request asks for a context long enough for it and its answer (`num_ctx`),
   since ollama keeps 4,096 tokens unless asked and cuts a longer request without saying so. The
   context is one for the run, decided before the preview from the model's context length, and
   the plan file states it for each request, with the one resend at twice it for a request
   ollama cuts at half that context: after the yes, exactly that is sent. A
   process too long for the model is not sent (`read_error` `context_too_small`; the plan file
   says so), and an answer
   ollama gave after cutting a request is not kept (`prompt_cut`): its count of the prompt reached
   half the context asked for, or fell well under the tool's estimate, under 70% of it, or 85%
   when ollama did not give the model's context length (the model may then keep less than it was
   asked for). In that last case a text the model counts in far fewer tokens than the estimate,
   in another alphabet, may be taken for a cut. Neither means a larger model
   would do better: tell the person to give `--model` one with a longer context
   (`ollama show <model>` prints it), or to check that nothing between the tool and ollama drops
   `num_ctx`. `openai-compatible` cannot ask for a context: for an Ollama server, use
   `--provider ollama`, not its OpenAI API (`/v1`), which keeps Ollama's own.

**The provider of a call.** Each of `result.call_sites` has a `provider`: where its prompts go.
A client that speaks OpenAI's API (the OpenAI SDK, LangChain's `ChatOpenAI`, LlamaIndex's
`OpenAI`) may be pointed at another server by its base URL (`base_url`, `baseURL`). Its calls
then name the provider of that address (`groq`, `deepseek`, `together`, `openrouter`, `mistral`,
`xai`, `azure_openai` and others), `ollama` for Ollama's port, `self-hosted` for a local or
private address (`localhost`, a private IP, a compose service's name), `openai-compatible (base
URL <host>)` for another host, or `openai-compatible (base URL from <name>)` when the address
comes from a setting or a variable. For that last one, find where the setting is given (an
`.env.example`, a config file, the deployment) and tell the person which server it points at; if
you cannot tell, say so. A base URL the scan cannot see (inside a `**kwargs` splat, or set only
by the `OPENAI_BASE_URL` variable) is not read, and the call says `openai`. `priced` follows
that label, not the client's class: `OpenAI` or `ChatOpenAI` pointed at Groq is `priced: false`,
as `ChatGroq` is; so is one pointed at Ollama's port or at a local server (`ollama`,
`self-hosted`: a local model has no price in the list); and so is `openai-compatible (...)`, the
kit's decision for an address it does not know: it cannot tell who serves it, so it claims no
price. Once you know which server it is, tell the person. The scan does not price such a call;
once its traces are read, its cost counts when they record a cost or a model the price list
holds, and `unpriced_calls` counts the rest. The rule applies to what the label names: a class
the catalog cannot map to a provider says `unknown`, which counts as priced. The class still
picks the tracer's guide: `ChatOpenAI` pointed at Groq keeps the OpenAI guide.

**A call bound by a switch.** When the code binds a callee or a client in the branches of an
`if`, `else`, `switch` or `match`, or by a conditional expression (`X() if c else Y()`), the scan
keeps every binding. A callee bound to two libraries (`completion = litellm.completion` in one
branch, `client.chat.completions.create` in the other) makes one call site per library on that
line, each read with its own client and explaining its own lead; they count as one call of
their function. A client bound to one library's clients of several providers (Anthropic's own,
Vertex's or Bedrock's, by a setting) makes one call site whose `provider` names them all, as
`anthropic or vertex or bedrock`, priced only when each one is. Tell the person which one the
setting picks, if you can find it.

**A route's handler.** A handler written in place in an Express or Fastify route
(`app.post("/summarize", async (req, res) => ...)`, `router.get(...)`, `fastify.route({ method,
url, handler })`) is its own process, named by method and path (`POST /summarize`); a second
handler of the same route in one file gets its line (`POST /answer (line 9)`).

**Callers of a wrapper.** A function called from two places or more is a wrapper
(`result.wrappers`), and each caller found is a process. The scan links a caller when it can tell
the object is of the wrapper's class: one made in the same file (`assistant = Assistant()`), or a
parameter whose type names the class, which the file defines or imports (`def answer(assistant:
Assistant)`, `Optional[Assistant]`, `assistant: Assistant | undefined`). It also links a method
called on what a function of the repository returns (`provider = get_provider(name)`, then
`provider.get_reply(...)`; `self.llm = LlmFactory.create(config)`, then
`self.llm.generate_response(...)`) to that method of every class that has one. A function called
from one place only is passed through on the way up, up to three in a row: when the function
reached is called from two places or more, it is the wrapper, and each of its callers is a
process named by that caller, so a helper every task calls is not one process for all of them.
An `--add` entry on a line that reaches the call that way is refused `already_counted`. A known
limit: a caller that receives the object as a parameter with no type (`def answer(assistant,
question)`) is not linked, and is not among the processes. To find such callers, search the repository for the
wrapper's method name (the last part of its `function`, such as `.ask(`), open each match, and
tell the person which callers the scan did not list.

## Every error code

Act on `error.code`. For any code not listed here, stop and show the person `lines[0]`. Exit 2
comes only with the codes marked 2 below; every other refusal is exit 1. The codes and statuses
of the steps that call a model (`scan --understand`, `card draft` with a model) are in one table
of their own: [The model steps](#the-model-steps-every-code-and-status).

| Code | Exit | What it means | What you do next |
|---|---|---|---|
| `usage` | 2 | The command line is wrong (a missing or unknown option). | Check the command against this file. |
| `not_an_audit_folder` | 2 | The folder has no `audit.toml`, or the audit was closed (`lines[0]` says so and points to `deletion-record.json`). | Check `--dir`; run `init` for a new audit. A closed audit runs nothing more: read `report/`, `verdicts/` and `deletion-record.json` as files. |
| `config_invalid` | 2 | A field of `audit.toml` is wrong; `lines[0]` names it, its line when the file does not parse, and what it expects, never the value written there (which may be a key pasted in the wrong place). | Fix that field (on Windows, check backslashes in paths). If it is a setting, ask the person. |
| `two_folders`, `folder_missing` | 2 | `init` got two folders, or none. | Give the folder once, as the argument. |
| `key_env_invalid` | 2 | `CLEDION_AUDIT_KEY` is not 64 hex characters, or `--key-env` names it. | Tell the person. |
| `provider_missing` | 2 | `card draft` got neither `--template` nor `--provider` and `--model`. | Use `--template`, or ask the person about a model. |
| `source_unknown` | 2 | `--reset-resume` named no source. | Give the source's number in `audit.toml`, from 1. |
| `out_outside_folder` | 2 | `--out` must name a `.json` file in `settle/`. | Leave out `--out`. |
| `queues_differ` | 2 | The settle files given belong to different answers. | Import them one by one, or ask the people for the files of the same queue. |
| `yes_required` | 2 | `close` needs `--yes`; `scan --understand` and `card draft` with a model need `--yes --plan <hash>`. | For `close`, ask the close question of step 15. For `scan` and `card draft`, show the person the preview in `lines[0]` and the plan file it names, and ask ([Checking a scan](#checking-a-scan), step 8). |
| `folder_not_empty`, `audit_exists` | 1 | `init` needs a new or empty folder. | Ask the person for another folder. |
| `store_without_key`, `key_exists` | 1 | An earlier `init` left a store without its key, or a key file and `CLEDION_AUDIT_KEY` are both there. | Tell the person; do not delete anything yourself. |
| `owner_only_unavailable` | 1 | The folder cannot be made owner-only, so no key file was written. | Tell the person; they may set `CLEDION_AUDIT_KEY` and run `init` again. |
| `key_missing`, `key_permissions`, `key_invalid` | 1 | The store key is missing, readable by others, or not 64 hex characters. | Tell the person. Never print the key. |
| `audit_folder_busy` | 1 | Another `cledion-audit` holds the folder (often the review page). | Wait for it to end, or stop the review page. |
| `close_unfinished` | 1 | A `close` stopped part way. | Ask the person, then run `close --yes` again. |
| `no_sources` | 1 | `audit.toml` names no source (`probe` and `read` say so). | Go back to step 2. |
| `consent_required` | 1 | A source has `consent = false` (the others were read). | Ask the consent question of step 2; remove a declined source's block. |
| `source_key_missing`, `model_key_missing` | 1 | An environment variable holding a key is not set. | Ask the person to set it. Never ask for the key. |
| `host_not_allowed` | 1 | A trace service's `host` in `audit.toml` is not an address the tool may call: it must be `https://` (or `http://` on 127.0.0.1 or localhost), the service's root, with no user name, password, path, query or fragment. `lines[0]` names the source. `--offline` skips the service without this check. | Ask the person for the service's https API address (LangSmith: `https://api.smith.langchain.com`, or `https://eu.api.smith.langchain.com`), and fix `host`. |
| `offline` | 1 | The step needs the network and `--offline` was given. | Ask the person; run without `--offline` only with their yes. |
| `link_in_path`, `link_in_folder`, `hard_link_in_folder` | 1 | A link is where the tool expects a real file or folder. | Tell the person which path; they replace the link with the file or folder itself. |
| `no_files` | 1 | A file source's path holds no `.json`, `.jsonl` or `.ndjson` file, gzipped or not, and no other `.gz` file; `lines[0]` names the path. A `.zst` file is listed and named as not read yet. | No traces yet, or a wrong `path`: step 3's question. |
| `unreadable` | 1 | A file source's path does not exist or cannot be read; `lines[0]` names it and why (`<path> does not exist`, `<path> cannot be read: permission denied`), the path as `audit.toml` gives it and, for a path as Git Bash writes it (`/c/Users/...`), the Windows form (`c:/Users/...`). | Fix `path` in `audit.toml` with the person, then `read` again. |
| `file_too_large` | 1 | A file source holds a file past the 512 MB one file may hold uncompressed; the message names it and its size. Nothing of the source is stored. `probe` names it too and, with no other call, gives no switch. | Tell the person which file; they split it, or set `rotation:` on the collector's file exporter, then read again. Never advise content capture for it. |
| `not_enough_memory` | 1 | A file source's files to read need more memory than is free: up to about 20 times their bytes uncompressed (up to about 20 KB a call). The message names the estimate and the free memory. Nothing of the source is read or stored; `probe` says the same and does not probe it. | Tell the person; they read the files in parts: move them into subfolders by time, each period's trace files and log files together, each subfolder a source of its own in `audit.toml`, then `read` again (sources are read one after another). A call whose records fall into two parts is read in each part apart, counted twice or without its content, so they split where no call runs. Or free memory, or use a computer with more. |
| `no_calls` | 1 | A file source's files, or a trace service since the window's start, hold no model call. When a file could not be read, the message names it and why (`1 skipped (<path>: a broken gzip stream)`). | No traces yet, the wrong files, or a service's keys that reach another project: step 3's question. A named file is not "no traces yet": tell the person which file and why. |
| `datadog_web_address` | 1 | A Datadog source's `host` is the site's web address (`https://app.datadoghq.eu`), not its API's; the message names the API address. | Tell the person; set `host` to the API address named. |
| `too_many_projects` | 1 | A LangSmith workspace lists more than 100,000 projects. | Tell the person; a key scoped to one workspace with fewer projects reads. |
| `source_partial` | 1 | The trace service answered with part of a page (Datadog's `timeout`), again after the tool asked again. The pull's resume point did not move, so nothing was skipped. | `read` again later; if it keeps coming, tell the person the service did not answer whole pages. |
| `pull_too_long` | 1 | The trace service has more pages than one pull reads (5,000). | Ask the person. If the source has never been read completely: a shorter `window_days` in `audit.toml` (older traces are then left out), or exported files instead. If it has: `read --reset-resume <source-number>`. |
| `pull_running`, `pull_taken_over` | 1 | Another `read` is pulling this source, or took the pull over. | Wait, then run `read` again. |
| `source_not_read`, `file_source`, `pull_under_way` | 1 | `--reset-resume` named a source not yet read, a file source, or a pull still running. | Give the number of a trace service that has been read. |
| `process_unknown` | 1 | No process with that key or label. | Run `map`; copy the key. |
| `process_ambiguous` | 1 | Two processes share that label. | Give the key. |
| `no_card` | 1 | The process has no card. | Run `card draft` first. |
| `card_exists` | 1 | `card draft` found the process's draft file there already (it may hold the person's edits), its confirmed card, or both, as `lines[0]` names; it left them as they are and asked no model. | Use the draft file (step 8); a confirmed card is done. Run `card draft` again with `--replace` only if the person says to replace what is named. |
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
| `process_key_secret` | 1 | `freeze`: the process key holds a secret an earlier version stored unredacted; the key names the set and stands in its manifest, so nothing is frozen. | Tell the person; to freeze this process, make a new audit folder and read the source again (the key is redacted at read now). |
| `no_answers` | 1 | No measured answers are imported for this process. | Run `answers import` first (step 11). |
| `read_failed`, `file_too_large` | 1 | A file given could not be read, or is too large. | Check the path with the person. |
| `additions_invalid` | 1 | The `--add` file is not valid JSON of its shape; `lines[0]` says where. | Fix the file ([Checking a scan](#checking-a-scan), step 2), then run `scan` again. |
| `scan_name_taken` | 1 | `scan`: the scan file of this name holds another source's scan (two folders of one name, such as `one/app` and `two/app`, or one repository moved or cloned again); `lines[0]` names both and the old file's path. Nothing was cloned, read, sent or written, and the earlier scan file is kept. | Ask the person which it is. Another repository: run the scan again with `--name <another name>`, such as the one `lines[0]` suggests. The same repository, moved or cloned again: remove the old scan file at the path `lines[0]` names, or move it out of the audit folder, then scan again. |
| `scan_source_taken` | 1 | `scan`: another scan file holds this repository's scan already, under another name; `lines[0]` names it. Two files of one repository would count its processes twice. Nothing was cloned, read, sent or written. | Scan it again under that name (`--name <that name>`), or, with the person's yes, remove that file first. |
| `plan_changed` | 1 | `scan --understand` or `card draft` built another plan than the one approved with `--plan`; no code and no key was sent. | Show the person the new preview in `lines[0]` and ask again ([Checking a scan](#checking-a-scan), step 8). |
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
| `write_failed`, `lock_failed` | 1 | The tool could not write or delete a file, or lock the folder; `write_failed`'s reason ends with the system's error code, such as `(OS error 13)`, and its `error.details` give it as codes: `os_error` (the number) and `kind` (such as `permission_denied`; on Windows `access_denied` for 5 and `sharing_violation` for 32). On Windows a write or delete that a file another program holds for a moment refuses (an antivirus scan: codes 5 and 32) is made again for about five seconds in all first: a write whole, the retries within it sharing those five seconds. | Check the disk and the folder's permissions with the person. A `close` that stopped this way says so: running the same `close --yes` again is safe and finishes it. |
| `unexpected` | 4 | A bug in the tool. | Stop. Tell the person the command and `error.type`. |
| `interrupted` | 130 | The command was stopped (Ctrl-C). `read` and `probe` stop at the next file, batch or page and close the store first, so what `read` stored stays whole; a second Ctrl-C ends them at once. Every other command stops at once. | Run it again if the person wants; `read` goes on where it stopped. |

### The model steps: every code and status

`scan --understand` and `card draft` with a model. A code is `error.code` (with its exit); a
`read_status` and a `read_error` are on each process of the scan file, `calls_failed` in
`result.understanding` counts the `read_error`s, and a warning is in `result.warnings`. No code
and no key is sent before the person's yes (for ollama the tool only asks the server, with no
key, which models it has and the model's context length), and a refusal after it writes no scan
file and no card (the plan
file `scan --understand` wrote for the preview stays, for the person to read).

| Code or status | Where | What it means | What you do next |
|---|---|---|---|
| `provider_missing` | exit 2 | `scan --understand` without `--provider`, or `card draft` with neither `--provider` and `--model` nor `--template`. | Ask the person which model to use, or use `--template`. |
| `key_env_invalid` | exit 2 | `--key-env` names `CLEDION_AUDIT_KEY`, the store's key. | Name the model's own variable. |
| `max_processes_zero` | exit 2 | `--max-processes 0`. | Give 1 or more (200 unless given). |
| `yes_required` | exit 2 | The preview: no code and no key was sent. `lines[0]` lists what would be sent, where, with which key's variable, for how many tokens and what cost, the plan file that holds every request exactly as it would be sent, masked (`scan/<name>.plan.txt`, or `drafts/<name>.plan.txt` for `card draft`), and the plan's hash, the file's SHA-256. | Show the person `lines[0]` and the plan file, and ask. With their yes, run the same command again with `--yes --plan <hash>`. |
| `offline` | exit 1 | A model step was run with `--offline`. | Ask the person; run it without `--offline` only with their yes. |
| `scan_name_taken` | exit 1 | `scan --understand` too: the scan file of this name holds another source's scan; `lines[0]` names both and the old file's path. Nothing was sent. | Another repository: run it again with `--name <another name>`, such as the one `lines[0]` suggests. The same repository, moved or cloned again: remove the old scan file `lines[0]` names, or move it out of the audit folder, then run it again. |
| `scan_source_taken` | exit 1 | `scan --understand` too: another scan file holds this repository's scan under another name; `lines[0]` names it. Nothing was sent. | Run it again under that name (`--name <that name>`), or remove that file first. |
| `model_key_missing` | exit 1 | The variable the key is read from is not set. | Ask the person to set it. Never ask for the key. |
| `host_not_allowed` | exit 1 | `--base-url` is not an address the provider may send to; `lines[0]` says what is allowed. Nothing was sent. | For ollama and `openai-compatible`: `https` on any host, or `http` on 127.0.0.1 or localhost. For `anthropic` and `openai`, leave out `--base-url`. |
| `not_configured` | exit 1 | `openai-compatible` without `--base-url`, or an `anthropic` model it does not have; `lines[0]` names the fix. Nothing was sent. | Ask the person for the missing setting. |
| `model_not_found` | exit 1 | The ollama server does not have the model; `lines[0]` names the models it has. Nothing was sent. | Ask the person to run `ollama pull <model>` there, or to choose one it has. |
| `plan_changed` | exit 1 | The plan is not the one approved with `--plan` (the code, the samples, a setting or an option changed). No code and no key was sent; `lines[0]` is the new preview. | Show it to the person and ask again. |
| `model_reads_failed` | exit 1 | `scan --understand`: the model read none of the processes sent; `lines[0]` counts the failures and says why. No scan file was written. | Tell the person. Once the cause is fixed, run the same command again with the same `--plan`, or scan without `--understand`. |
| `no_traces` | exit 1 | `card draft`: the process has no traces to draft from. | Read the traces first, or use `--template`. |
| `llm_auth` | exit 1 | The server refused the key (HTTP 401 or 403), or asked for one when none was sent; `lines[0]` names the variable. Nothing more was sent; no scan file or card was written. | Ask the person to check the key in that variable, or to name the right one with `--key-env`. |
| `llm_rate_limited` | exit 1 | `card draft`: the server asked to slow down (HTTP 429), three times. With ollama, `scan --understand` and `card draft` also give it when ollama asked to slow down as it was asked for its models, before the preview. | Wait, then run it again. |
| `llm_http` | exit 1 | `card draft`: the server answered with another HTTP error. With ollama, `scan --understand` and `card draft` also give it when ollama answered with an HTTP error as it was asked for its models, before the preview. | Check `--base-url` and `--model` with the person. |
| `llm_transport` | exit 1 | The server could not be reached (for ollama, already when asked for its models before the preview). | Ask the person to start the server, or to check `--base-url`. |
| `llm_timeout` | exit 1 | `card draft`: the model did not answer within `--model-timeout` seconds, twice. With ollama, `scan --understand` and `card draft` also give it when ollama did not list its models within that time, before the preview. | With the person's yes, run it again with a larger `--model-timeout`. |
| `llm_decode` | exit 1 | `card draft`: the answer could not be read, twice (not JSON, or cut short). With ollama, `scan --understand` and `card draft` also give it when ollama's list of its models could not be read, before the preview. | For an answer: a larger model, or `--template`. For the list: check with the person that `--base-url` is ollama's root. |
| `llm_schema_invalid` | exit 1 | `card draft`: the answer did not match the card's shape, twice. | A larger model, or `--template`. |
| `llm_refused` | exit 1 | `card draft`: the model declined. | Another model, or `--template`. |
| `llm_context_too_small` | exit 1 | `card draft` with ollama: the samples and the answer need a longer context than the model has. Nothing was sent; no card was written. | Ask the person for a model with a longer context (`ollama show <model>` prints its length), or use `--template`. |
| `llm_prompt_cut` | exit 1 | `card draft` with ollama: ollama cut the request to fit its context, so the model read only part of it. Its answer was not kept; no card was written. | Check with the person that nothing between the tool and ollama drops the context the tool asks for (`num_ctx`), or use a model with a longer context. |
| `read` | `read_status` | The model read the process; `reading` holds what it said. | Tell the person what it read. |
| `not_read_by_a_model` | `read_status` | No `--understand`: the code facts alone. | Nothing. |
| `answer_invalid` | `read_status` | The model's answer failed the schema twice (`answers_invalid` counts them). | A larger model may do better. |
| `call_failed` | `read_status` | The call failed; `read_error` gives its code. | See the `read_error` rows. |
| `over_the_cap` | `read_status` | Past `--max-processes`: not sent. | A larger `--max-processes`, with a new preview. |
| `auth` | `read_error` | The server refused the key. The run stops there and refuses with `llm_auth`. | As `llm_auth`. |
| `rate_limited` | `read_error` | The server asked to slow down, three times. | Wait, then run it again. |
| `http` | `read_error` | The server answered with another HTTP error. | Check `--base-url` and `--model`. |
| `transport` | `read_error` | The server could not be reached. | Check that it runs, and `--base-url`. |
| `timeout` | `read_error` | No answer within `--model-timeout` seconds, twice. | A larger `--model-timeout` (600 for ollama and `openai-compatible`, 120 for the others, unless given). |
| `refused` | `read_error` | The model declined to read the process. | Another model. |
| `context_too_small` | `read_error` | Ollama: the process's request and its answer need a longer context than the model has; it was not sent. | A model with a longer context, not a larger one. |
| `prompt_cut` | `read_error` | Ollama cut the process's request to fit its context; the answer was not kept. | Check that nothing drops `num_ctx`, or a model with a longer context. |
| `model_reads_failed` | warning | Some processes sent were not read; its message counts them by reason. | Tell the person which and why. |
| `readings_replaced` | warning | A scan without `--understand` replaced a file that held the model's readings: they were dropped. | Tell the person; a scan with `--understand` and a new yes brings them back. |
| `context_unchecked` | warning | Ollama did not give the model's context length (it is asked without the key): that the model holds the context asked for was not checked, and a cut is seen only when ollama's count of the prompt is under 85% of the estimate. The readings, or the card draft, are kept. `card draft` gives it in `result.warnings` too. | Tell the person; an ollama that gives `/api/show` without the key lets the tool check. |
| `prompt_uncounted` | warning | Ollama gave no count of the prompt: whether it cut it could not be checked. The readings, or the card draft, are kept. `card draft` gives it in `result.warnings` too. | Tell the person. |

## Done

Hand the person:

- the report: `<audit-folder>/report/report.html` and `report.pdf` (and `report.json` for
  programs);
- what the scan found, and where each tracer goes, for the processes with no traces yet;
- the confirmed cards under `cards/` and the test sets under `testsets/`, with the outbox's file
  list and hashes;
- `deletion-record.json`, with `all_verified` and the `record_sha256` that `close` printed;
- every point where you stopped, what the person decided, and any refusal you could not resolve.
