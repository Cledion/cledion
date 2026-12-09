# The audit kit: `cledion-audit`

`cledion-audit` is a command-line tool that audits a company's AI processes on the company's own
computer. It reads the records the company keeps of its calls to AI models (its "traces"), finds
the AI processes in them, and writes a map of those processes with their cost and an estimated
outcome for each, the money figures, a test set per process and a report. If the company also runs
the measuring job on its own GPU, the tool takes the measured answers back and adds a verdict per
process.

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
in each process the scan lists: a trace service, or the capture recipe below.

**Leads.** The scan finds the calls its catalog knows. Every import of an AI library, and every
string holding a provider address from its catalog, is also a lead: a place to look. Each lead in
`result.leads` has `path`, `line`, `library`, `kind` (`import` or `provider_url`), `priced` and
`state`:

- `explained_by_scan`: a call the scan found in that file has its library;
- `explained_by_agent`: an entry you added explains it;
- `not_explained`: a place to read. A call may hide behind a helper, a wrapper or a raw HTTP call.

A lead with `priced: false` names a library the kit cannot price yet. `--add` refuses an entry
that names it (`library_unknown`): skip that lead, and tell the person where it is.

**Adding the calls you read.** Follow each `not_explained` lead with `priced: true` to each call
that reaches a model; a `provider_url` lead is explained only by an entry that names it. Write
one entry per call, in a file outside the repository and the audit folder:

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
call reaches, and `explains` lists the leads the call explains, each `path:line`. Then scan again:

```sh
cledion-audit scan <your-repository> --dir <audit-folder> --offline --json --add <file>
```

The scan checks each entry on its own and lists a refused one in `result.additions_rejected`
with its code; the others are kept. After the code changes, an entry is refused with
`no_matching_call` when no call with its callee starts on its line any more, and with
`line_changed` when one does but the line no longer reads as its `text`. So an old entry is
refused rather than read as another call, unless its line reads exactly as before. After a
change, check the scan again and write the entries afresh.
[AGENTS.md, Checking a scan](AGENTS.md#checking-a-scan) has every step and code.

**If your app records no traces yet,** this is the way to a map today:

1. Set up the capture recipe in [`capture/`](../capture/README.md). It records your app's AI calls
   with standard OpenTelemetry into files on your own storage. Recording starts the day it is
   switched on; earlier calls are not captured.
2. Run your app as usual, so its calls are recorded.
3. Make an audit folder with `cledion-audit init`, and name the capture folder as an `otel`
   source ([Connecting traces](#connecting-traces)).
4. Run `cledion-audit read`, then `cledion-audit map`.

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
cledion-audit read: no_files: source 1 (otel): no .json, .jsonl or .gz files there
```

For a folder whose files hold no call yet (`0 calls in 1 files` from `probe`), `read` refuses
with `no_calls`:

```text
cledion-audit read: no_calls: source 1 (otel): the files hold no model calls this source writes
```

Both mean "no traces yet": run your app for a while with the capture on, then read again. An
audit folder with no source at all gets `no_sources` from `read`.

## What it reads, and what leaves the computer

**What it reads.** Only the sources named in the audit folder's settings file, `audit.toml`, and
only those a person has allowed with `consent = true`. A source is either a folder of exported
trace files or a trace service the company uses (Langfuse, LangSmith or Datadog).

**What it keeps.** Before anything is stored, the tool removes secrets (API keys, passwords,
tokens and the like). With the default privacy setting it also removes email addresses and phone
numbers. What remains is kept encrypted in the folder's store, `store.db`. The key to the store is
the folder's `key` file. The folder is made readable by its owner only.

**What reaches the network.** Nothing, when you add `--offline` to a command. Without it, three
kinds of step make network calls:

- `read`, for a trace service source: it pulls the traces from the company's own service, with
  the keys the company gives it.
- A model provider's calls. `card draft` with a model (`--provider`) sends a few redacted sample
  calls to the model provider you name; with `--template` instead, no model is asked. `scan
  --understand` sends each process's capped, masked slice of code to the company's own model,
  and only after `--yes`.
- `scan --git <url>`: it clones the company's repository from its git host, with the system git,
  into `repos/` in the audit folder.

With `--offline`, `scan` refuses `--git` and `--understand`.

**What is meant to leave.** Only the frozen test sets under `testsets/`, and only if the company
decides to send them to the measuring job. The tool never uploads them; a person moves them. Each
case in a test set holds its input and its reference answer (the answer the company's live
system gave), so both leave with the set. Before anything leaves, run `cledion-audit outbox`: it
lists every file that would leave, with its size and SHA-256 hash, and previews three cases of
each test set: their start only, cut at 240 characters and marked ` [...]`. The plain output shows
each preview's input; `--json` shows its input and its reference. To read every case in full
before approving, open the files the outbox lists (`cases.jsonl`, one case per line, and
`manifest.json`) in a text editor.

**What never leaves.** The store, the key, `audit.toml`, the map, the money file and the drafts.
`close` overwrites and deletes the store and the key, deletes the rest of these, and writes a
record of what it deleted.

Keep the audit folder out of synced folders (Dropbox, iCloud Drive and the like): a
sync client would copy the store and the key to another computer.

## Requirements and install

<!-- Release download: a prebuilt download of cledion-audit will be described here. Until then, build it from source as below. -->

Today the tool is built from source. The kit's own checks build it on Linux and on Windows; the
steps for macOS below have not been tried on a Mac.

### What every system needs

- A copy of this repository.
- Rust, installed with [rustup](https://rustup.rs). The file `kit/rust-toolchain.toml` names the
  Rust version (1.100.1). The first build **downloads**: rustup downloads that Rust version, and
  cargo downloads the crates (the libraries the tool is built from) that `kit/Cargo.lock` names.
  Later builds reuse them.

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

It prints `cledion-audit 0.1.2`.

### Windows

The build uses Microsoft's C++ build tools. rustup's installer (`rustup-init.exe`) asks to install
them if they are missing. The encrypted store needs OpenSSL's crypto library: the steps below
build it with vcpkg (Microsoft's C and C++ library manager) at a fixed release, as a static library,
so the finished `cledion-audit.exe` needs no OpenSSL file beside it. They need Git, and they
**download** vcpkg and the OpenSSL source. The network calls use Windows' own TLS.

In PowerShell:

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
  sessions   0 of 34; to fill it: set labels for the session and user on each request; stored only as keyed hashes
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
nothing twice (`0 new`).

**5. Make the map.**

```sh
cledion-audit map --dir ~/quick-audit --offline
```

```text
3 processes, 505 calls in 30 days; written map/map.json and map/map.html
  name:doc-type-classify  21.0 a day  $23.60 a month  card: none  outcome: unlikely to pay (estimated)
  prompt:ticket-fields  1.7 a day  $0.03 a month  card: none  outcome: out of scope (too few cases)
  template:6ef8c350b0b2  1.6 a day  $0.02 a month  card: none  outcome: out of scope (too few cases)
No process is worth measuring on this estimate.
```

Open `~/quick-audit/map/map.html` in a browser to see the same table with the flags and the
ranking.

**6. Price the measurable processes.**

```sh
cledion-audit money --dir ~/quick-audit --offline
```

```text
1 process priced with the defaults bundled (sha256 c7ed6cecdee0); written map/money.json
the figure covers only calls read from traces: put a tracer in each process the scan lists
  name:doc-type-classify  unlikely to pay  saving a month -$2395.91 / -$1971.70 / -$1759.47 (low / expected / high), 1 GPU(s) expected; if quality holds
  prompt:ticket-fields  not priced: out_of_scope (too_few_cases)
  template:6ef8c350b0b2  not priced: out_of_scope (too_few_cases)
```

A negative saving means the small model on the company's own GPU would cost more a month than
today's calls. A `not priced` line names a process `money` did not price, with the map's reason.
`money` takes these figures from the map, which `map` made with the money model's bundled
defaults, or with `money-defaults.json` in the audit folder if you put one there before `map`.

**7. Write the report.**

```sh
cledion-audit report --dir ~/quick-audit --offline
```

```text
3 AI processes were found in the 30 days to 30 Nov 2026: $23 a month at the window's rate, a partial cost: it counts only the calls with a known price; extrapolated to the calls without one at the average price of their process's priced calls, $24.
No provider's bill was checked, so the share of the bill these processes explain is not known.
Outcomes: 1 unlikely to pay, 2 out of scope; none was measured on the company's own cases, 1 is the map's estimate.
No process is worth measuring on this estimate.
An estimated saving holds only if the candidate model's quality holds on the company's own cases.
written report/report.json, report/report.html, report/report.pdf
```

"$23" counts only the calls whose price is known (the map's $23.60, $0.03 and $0.02 already
include the rest, at their process's average price); "$24" adds the calls without a known
price. Open `~/quick-audit/report/report.html` or `report.pdf`.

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
| 2 | Name the sources | edit `<audit-folder>/audit.toml` ([Connecting traces](#connecting-traces)) | A person gives consent for each source (`consent = true`) | `audit.toml` |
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
  with its reasons (for example `too_few_cases`, `free_text_output` or `output_not_recorded`).

The estimate reads only the traces and the money defaults, never a card. It never states a
quality figure and never says to move a process to another model. Each estimated outcome means:

| Outcome | What it means for you |
|---|---|
| `worth_measuring` | If quality holds, a small model on the company's own GPU would save at least as much as the money model's bar asks. Measure it on the company's own cases to know. |
| `unlikely_to_pay` | Even if quality holds, the expected saving is below that bar (or negative). Measuring it is unlikely to change that. |
| `measure_to_know` | The money model has no estimate at this process's speed goal. Only a measurement tells. |
| out of scope | Mapped only: the process cannot be measured this way, for the reasons given. |

"If quality holds" means: the saving is real only if the small model answers as well as today's
model on the company's own cases, which only the measured path shows.

### The process card

The card says what the process does and how to judge it. `card draft --template` writes a blank
card as a JSON file; a person fills it. Keep every member the draft has and add none: a file with
a member removed or added at its top refuses with `card_file_invalid`.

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

The provider is `anthropic`, `openai`, `ollama` or `openai-compatible`. The key is read from
`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, or from the variable `--key-env <VARIABLE>` names.
`--base-url <address>` gives the address of an Ollama or OpenAI-compatible server. A person still
checks and confirms the drafted card.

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

```text
testsets/.../cases.jsonl  434510 bytes  409 cases  sha256 <hash>
testsets/.../manifest.json  2005 bytes  sha256 <hash>
2 files, 436515 bytes would leave
sample <case-id> (testsets/.../cases.jsonl): <the case's input, cut at 240 characters> [...]
...
```

The samples are previews: the first, middle and last case of each `cases.jsonl`, cut at 240
characters. With `--json`, each sample also has the case's `reference` answer, and each file says
how many secrets, email addresses and phone numbers a strict pass still finds in it (`found`);
`warnings` and `flagged` list anything to resolve first. A person reads this, and the full files,
before any file leaves.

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
`vertex` (Vertex AI request-response logging exports).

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
host = "<your-langsmith-api-address>"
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

The variable names are your choice: capital letters, digits and `_`. None of them may be
`CLEDION_AUDIT_KEY`, which is the store key's variable. Use read-only keys where the service has
them. With `--offline`, `read` skips a trace service (its result says `skipped`, code `offline`).

A later `read` continues each service from where its last complete pull ended. One pull reads at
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
  may have been missed.

### Consent

`consent = true` means a person at the company confirms the sentence in `audit.toml`'s header for
that source, for example for files: "I'm allowed to read these logs for this company. Cledion
reads the files on this computer, redacts secrets before anything is stored, keeps no user ids,
and keeps everything encrypted on this computer." Without it, `probe` does not look at the source,
and `read` reads the other sources and then refuses (`consent_required`, exit 1). So a source the
person declines is best left out of `audit.toml`: do not add its block, or delete it. Setting
`consent = true` back to `false` withdraws it: the store records that, and `read` refuses until
the block is removed.

### The probe

`probe` says, for each file source, how many calls carry each field (`input`, `output`, `tokens`,
`cost`, `latency`, `trace_ids`, `sessions`, `users`), and what to switch on at the source to fill a
missing one. It reads no trace into the store. It looks at file sources only: a trace service
shows `not_probed`, with the code `offline` under `--offline` (and `probe_api_not_built` without
it). Check a trace service with `read` instead.

### When nothing is recorded yet

See [Traces, and what to do if you have none yet](#traces-and-what-to-do-if-you-have-none-yet).
The capture recipe in [`capture/`](../capture/README.md) writes OpenTelemetry files on the
company's own storage; name its folder as an `otel` source.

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
- from `none` to `redacted`: only calls read from then on keep their content. Calls already stored
  stay without it, even when the same files are read again, and cannot go into a test set. To have
  them with content, make a new audit folder with `--content redacted`, name the sources again with
  the person's consent, read them, and do the map and the cards again before `freeze`.

**Months.** The map and the report's summary give a cost a month as 30 days at the window's daily
rate. The money model (`money`, and the report's money section) prices a month as 730 hours
(30.4 days), so the same cost reads 1.4% higher there. The report's money section says so.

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

**Measured** (all steps). The company runs the measuring job on its own GPU or in its own AWS
account, on the frozen test sets. Its runbook is not in this repository yet. Then:

1. `answers import` takes the job's folder holding `predictions.json` and `predictions.jsonl`
   (`--deletion-record <file>` also keeps the job's deletion record).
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
   this computer only (127.0.0.1) and prints one address for each person. Give each person only
   their own address. It stops on Ctrl-C, or after 30 minutes without a request. While it runs,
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
| Answers, labels, verdicts | `answers/`, `labels/`, `verdicts/`, `measuring-job/` | yes |
| Drafts and queues | `drafts/`, `settle/` | no |

The report has eight sections: the summary, the map, the money, where the data goes today, what
was not measured and why, the method, when each figure was measured, and the data-handling record.
It reads the map and the money file, so run `map` and `money` before `report`, and run all three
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

`close` overwrites and deletes the store and the key, deletes `audit.toml`, the map, the money
file, the drafts and the settle queues, and keeps the folders in the table above. It writes
`deletion-record.json`: each deleted file with its size and whether its deletion was checked, and
each kept file with its SHA-256 hash. Without `--yes` it refuses with `yes_required` (exit 2) and
deletes nothing. If `close` stops part way, run it again to finish; until then every other command
refuses with `close_unfinished`. After `close` the folder is no longer an audit folder: commands
refuse with `not_an_audit_folder` (exit 2).

If the key came from `CLEDION_AUDIT_KEY`, `close` cannot delete it: remove it from wherever it is
kept.

## Troubleshooting

Every refusal ends with a line `cledion-audit <command>: <code>: <reason>` on the error stream.
The exit code says what kind of stop it was:

| Exit | Meaning |
|---|---|
| 0 | Done. |
| 1 | Refused: the tool will not do it as things stand (a check failed, a setting or a person's answer is missing). |
| 2 | The call itself is wrong: an unknown option, a wrong setting in `audit.toml`, a folder that is not an audit folder, a missing `--yes`. Fix the command or the setting. |
| 4 | An unexpected error: a bug in the tool. |
| 130 | Interrupted (Ctrl-C). |

[AGENTS.md, Every error code](AGENTS.md#every-error-code) lists every code with its exit. The
common ones:

| Code | What it means | Fix |
|---|---|---|
| `not_an_audit_folder` | The folder has no `audit.toml` (or it was closed). Exit 2. | Check `--dir`, or run `init` first. |
| `config_invalid` | A field of `audit.toml` is missing or wrong; the reason names it. Exit 2. | Fix that field. On Windows, check the paths' backslashes ([Connecting traces](#connecting-traces)). |
| `no_files` | A file source's path holds no `.json`, `.jsonl` or `.gz` file. | Check `path`; if nothing is recorded yet, see [Traces](#traces-and-what-to-do-if-you-have-none-yet). |
| `no_calls` | A file source's files hold no model call. | No traces yet: see [Traces](#traces-and-what-to-do-if-you-have-none-yet). |
| `consent_required` | A source has no `consent = true`. | Ask the person; set `consent = true` if they agree, or remove the source's block. |
| `source_key_missing` | An environment variable a trace service needs is not set. | Set it in the shell, then run `read` again. |
| `process_unknown` | No process has that key or label. | Run `map` and copy the key. |
| `card_incomplete` | The card lacks the fields the reason lists. | Fill them in, then run `card confirm` again. |
| `card_not_confirmed` | `freeze` needs a confirmed card. | Draft, fill and confirm the card first. |
| `test_set_too_small` | Fewer than 300 usable cases. | Read more traces (a longer window), or choose other `--weeks`. |
| `content_not_stored` | `audit.toml` says `content = "none"`. | Only the company can choose content; see [Settings](#settings-in-plain-words) for what changing it does. |
| `money_nothing_to_price` | The money model priced no process: none is measurable, or none could be priced; the reason names each measurable process's code. | Nothing to do: go on to `report`. |
| `money_file_mismatch` | `map/money.json` was not made from this audit's `map/map.json`, store and money defaults. | Run `map`, `money`, then `report` again. |
| `audit_folder_busy` | Another `cledion-audit` (often the review page) holds the folder. | Wait for it, or stop the review page with Ctrl-C. |
