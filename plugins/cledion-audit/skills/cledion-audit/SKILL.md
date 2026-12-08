---
name: cledion-audit
description: Build the cledion-audit tool from source and run an audit of a company's AI processes on this computer. Use when asked to audit, map or measure a company's AI calls or traces with Cledion's audit kit.
---

# Installing and running `cledion-audit`

This skill builds the `cledion-audit` tool from the source of github.com/Cledion/cledion, then
hands over to the kit's own guide for agents, `kit/AGENTS.md`.

## Rules

- Ask the person before installing anything, before reading any file, folder or repository of
  theirs, and before any step that reaches the network.
- Never print, copy or write a key. Keys stay in the environment variables the person names.
- Add `--offline` to every `cledion-audit` command, unless a step must reach a trace source, a
  model or a git host (`scan --git`) and the person has said yes to that step.
- A step that asks a model uses only the company's own key. Tell the person what it sends and
  what it costs first.
- Show `cledion-audit outbox` to the person before anything leaves the computer.
- A person decides consent, what a process card says and every settled answer. Never fill these
  in yourself.

## 1. Check the build tools

Run each check. If a tool is missing, stop: name it and give its official page. Install nothing
without the person's yes.

- git: `git --version` (https://git-scm.com/downloads).
- Rust: `cargo --version` and `rustup --version` (https://rustup.rs). On the first build rustup
  installs the Rust version that `kit/rust-toolchain.toml` names.
- A C compiler, because the encrypted store is compiled in:
  - Windows: the Visual Studio Build Tools with "Desktop development with C++"
    (https://visualstudio.microsoft.com/visual-cpp-build-tools/);
  - macOS: the Xcode command-line tools (`xcode-select --install`);
  - Linux: `build-essential`.
- OpenSSL: on Linux the packages `libssl-dev` and `pkg-config`; on Windows and macOS, as
  `kit/README.md` says under "Requirements and install".

## 2. Get the source

Ask the person which folder to use. Build from the newest release tag, never from `main`:

```sh
git ls-remote --tags --refs https://github.com/Cledion/cledion 'v*'
git clone --depth 1 --branch <newest v tag> https://github.com/Cledion/cledion <folder>
```

## 3. Build

```sh
cd <folder>/kit
cargo build --release --locked -p cledion-kit --bin cledion-audit
```

The first build compiles many crates and takes several minutes. The program is
`<folder>/kit/target/release/cledion-audit` (`cledion-audit.exe` on Windows). Check it runs:

```sh
<folder>/kit/target/release/cledion-audit --version
```

If the build fails, read `kit/README.md`, "Requirements and install", and its troubleshooting
section before trying anything else. Never change the source or the lock file to make it build.

## 4. Run the audit

Read `<folder>/kit/AGENTS.md` and follow it from its first step. `kit/README.md` explains the
tool to the person; `kit/crates/cledion-kit/SKILL.md` is the full command reference.

If the person wants to see the tool first, run the README's "Quick start on the synthetic
traces": invented data, nothing real.
