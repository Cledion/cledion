# Contributing to cledion-audit

## How changes reach this repository

This repository is exported from Cledion's development repository: each release is one commit
here.

- **Issues** are welcome. Use the bug form. Report a security problem privately, as
  [SECURITY.md](SECURITY.md) says, never in an issue.
- **Pull requests** are welcome. We review them here. When we accept one, we make the change in
  our development repository with you as co-author, and it reaches this repository with the next
  release; we then close the pull request with a link to that release.

## Before you open a pull request

- One change per pull request.
- Build and test from `kit/` (requirements: [`kit/README.md`, "Requirements and install"](kit/README.md#requirements-and-install)):

  ```sh
  cargo fmt --all --check
  cargo clippy --all-targets --locked -- -D warnings
  cargo test --locked
  ```

- For a change under `capture/`, also run its tests from the repository's root:
  `uv run pytest capture/tests` ([`capture/README.md`, "How it is tested"](capture/README.md#how-it-is-tested)
  says which need Docker).
- Test data is invented. Never add traces, prompts, keys or records from a real company.
- By contributing, you agree that your change is licensed under Apache-2.0, as [LICENSE](LICENSE)
  says.

Agents working in this repository: read [AGENTS.md](AGENTS.md).