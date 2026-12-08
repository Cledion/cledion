# The golden exchange folders

Copied unchanged from this repository's Python package (`PIN` says from where):
`packages/cledion/src/cledion/records/tests/fixtures/golden/{1.0,1.1,1.2}/`. The package freezes
each folder by its files' SHA-256 and never writes it again; a later minor version adds a folder
beside them. The verdict schema the reader prunes newer minor versions with is
`crates/cledion-audit/contracts/Verdict.schema.json`, the package's generated
`packages/cledion/src/cledion/records/schemas/Verdict.schema.json`, copied unchanged; a test
holds it byte-equal to the package's file in the same tree, whatever `PIN` says. Golden 1.2 was
frozen before the verdict's `run.bar` and holds none.

The app's readers read these in CI (`cargo test -p cledion-audit`: the three verdicts, golden
1.2's c* and cut rate, a newer minor read leniently, unknown or newer members in 1.0 and 1.1
refused).

To move the pin when a new minor version lands, copy the new folder and the schema from the
package at that merge commit, unchanged, write the commit to `PIN`, and check them in with the
reader's changes, never from a moving branch.
