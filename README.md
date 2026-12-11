<div align="center">

# cledion-audit

Audit a company's AI processes on the company's own computer.

[![licence Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

**[Getting started](#getting-started)** · **[Build by hand](kit/README.md#requirements-and-install)** · **[What leaves your computer](#what-leaves-your-computer)** · **[Contributing](CONTRIBUTING.md)** · **[Security](SECURITY.md)**

</div>

## Overview

An audit starts with `cledion-audit` scanning a company's code for its calls to AI models, and
needs no traces to start. Then the tool reads the records the company already keeps of those calls
(its traces), if it has any, finds the processes in them, and writes a map of those processes with
their cost, a test set per process and a report.

- **Built from source.** The agent skill builds the tool from this repository's newest release
  tag, with the locked dependencies.
- **People decide.** The agent asks before each step that reads files or reaches the network, and
  shows what would leave the computer before anything does.
- **Offline unless you say yes.** With the skill, every command runs with `--offline` unless a step
  needs the network and you agreed to it.

## Getting started

### Claude Code

```sh
claude plugin marketplace add Cledion/cledion
claude plugin install cledion-audit@cledion
```

Then ask your agent to run a Cledion audit. The skill builds the tool and follows
[`kit/AGENTS.md`](kit/AGENTS.md).

### Codex

Add `Cledion/cledion` as a marketplace and enable `cledion-audit@cledion`.

### Other agents

Agents that read Agent Skills (`SKILL.md`): copy the folder
[`plugins/cledion-audit/skills/cledion-audit/`](plugins/cledion-audit/skills/cledion-audit/) into
the folder your agent reads skills from.

### By hand

- Build from source: [`kit/README.md`, "Requirements and install"](kit/README.md#requirements-and-install).
- Try it on invented traces first:
  [`kit/README.md`, "Quick start on the synthetic traces"](kit/README.md#quick-start-on-the-synthetic-traces).

## What leaves your computer

Nothing, when a command runs with `--offline`. Without it, only three kinds of step reach the
network:

- reading the company's own trace service;
- asking a model provider the company names, with its own key, including `scan --understand`,
  which sends a redacted slice of the code of each process;
- `scan --git`, which clones the repository it is given.

The details:
[`kit/README.md`, "What it reads, and what leaves the computer"](kit/README.md#what-it-reads-and-what-leaves-the-computer).

## Project structure

| Directory                | Purpose                                                                   |
| ------------------------ | ------------------------------------------------------------------------- |
| `kit/`                   | The `cledion-audit` tool: a Rust workspace with its tests and fixtures    |
| `capture/`               | A recipe for recording traces: collector configuration, guides, a test app |
| `plugins/cledion-audit/` | The agent skill, packaged for Claude Code and Codex                       |
| `example/`               | The small Python modules the capture recipe's tests import                |
| `packages/`              | One JSON Schema that a test of the kit holds its own schema equal to      |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report a vulnerability privately, as
[SECURITY.md](SECURITY.md) says.

## Licence

Apache-2.0, in [LICENSE](LICENSE). Third-party licences: [THIRD-PARTY.md](THIRD-PARTY.md).