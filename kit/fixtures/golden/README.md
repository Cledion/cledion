# The golden exchange folders

Copied unchanged from the golden folders of the platform's Python package, `cledion`,
which this repository does not hold but for its verdict schema (below). The package freezes
each folder by its files' SHA-256 and never writes it again; a later minor version adds a folder
beside them. The verdict schema the reader prunes newer minor versions with is
`crates/cledion-audit/contracts/Verdict.schema.json`, the package's generated
`packages/cledion/src/cledion/records/schemas/Verdict.schema.json`, copied unchanged; a test
holds it byte-equal to the package's file in the same tree. Golden 1.2 was
frozen before the verdict's `run.bar` and holds none.

The kit's tests read these (`cargo test -p cledion-audit`: the three verdicts, golden 1.2's c*
and cut rate, a newer minor read leniently, unknown or newer members in 1.0 and 1.1 refused).

A new minor version's folder and schema come from the package, unchanged, and reach this
repository in a release, with the reader's changes.
