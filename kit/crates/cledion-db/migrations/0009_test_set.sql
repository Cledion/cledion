-- Test sets: a frozen set of real cases of one process, cut by time, handed to the
-- training platform to score models on. A set never changes once written; building again makes
-- a new version. Each case is stored as the exact line written to cases.jsonl, so exporting a
-- version again writes the same bytes and the same hash.
CREATE TABLE test_set (
    id              TEXT PRIMARY KEY,
    schema_version  TEXT NOT NULL,
    workspace_id    TEXT REFERENCES workspace(id) ON DELETE CASCADE,
    process_key     TEXT NOT NULL,
    version         INTEGER NOT NULL,
    -- Cases started at or after this instant are in the set; older ones are not.
    cutoff_at       TEXT NOT NULL,
    window_weeks    INTEGER NOT NULL,
    case_count      INTEGER NOT NULL,
    -- sha256 of cases.jsonl, the hash the platform checks.
    cases_sha256    TEXT NOT NULL,
    -- manifest.json exactly as written.
    manifest        TEXT NOT NULL,
    export_path     TEXT,
    created_at      TEXT NOT NULL,
    UNIQUE (workspace_id, process_key, version)
);
CREATE INDEX test_set_process ON test_set(workspace_id, process_key);

-- One case of a set. trace_id points back at the trace it came from while that trace exists;
-- the line itself is the frozen copy.
CREATE TABLE test_case (
    test_set_id     TEXT NOT NULL REFERENCES test_set(id) ON DELETE CASCADE,
    ordinal         INTEGER NOT NULL,
    trace_id        TEXT,
    line            TEXT NOT NULL,
    PRIMARY KEY (test_set_id, ordinal)
);
