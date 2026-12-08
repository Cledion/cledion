# cledion-audit agent plugin

One skill, shared by the Claude Code and Codex plugins. It tells a coding agent how to build
`cledion-audit` from this repository's newest release tag and run an audit, asking the person
before each step that reads their files or reaches the network.

Claude Code:

```sh
claude plugin marketplace add Cledion/cledion
claude plugin install cledion-audit@cledion
```

Codex: add `Cledion/cledion` as a marketplace and enable `cledion-audit@cledion`.

Other agents that read Agent Skills (`SKILL.md`): copy the folder
[`skills/cledion-audit/`](skills/cledion-audit/) into the folder your agent reads skills from.