# cledion-audit repository guidance

This is the public repository of `cledion-audit` and its agent skill. Never commit traces, prompts,
keys, tokens or records from a real company; test data is invented.

## Start here

- To run an audit: the skill in
  [`plugins/cledion-audit/skills/cledion-audit/SKILL.md`](plugins/cledion-audit/skills/cledion-audit/SKILL.md),
  then [`kit/AGENTS.md`](kit/AGENTS.md).
- To change the tool: the Rust workspace in `kit/`. The checks a change must pass are in
  [CONTRIBUTING.md](CONTRIBUTING.md).
- Pull requests: one change each, with the template's evidence filled in.