-- Verdicts: what the training platform returned for one frozen test set. The file
-- is stored as it came, with its hash, so the report can always say which file it read. A test
-- set can be scored again (each new open release); the newest import is the current verdict.
CREATE TABLE verdict (
    id              TEXT PRIMARY KEY,
    schema_version  TEXT NOT NULL,
    workspace_id    TEXT REFERENCES workspace(id) ON DELETE CASCADE,
    process_key     TEXT NOT NULL,
    test_set_id     TEXT NOT NULL REFERENCES test_set(id) ON DELETE CASCADE,
    -- now · close · not_yet
    decision        TEXT NOT NULL CHECK (decision IN ('now', 'close', 'not_yet')),
    run_id          TEXT NOT NULL,
    finished_at     TEXT NOT NULL,
    file_sha256     TEXT NOT NULL,
    body            TEXT NOT NULL,
    imported_at     TEXT NOT NULL,
    UNIQUE (workspace_id, file_sha256)
);

CREATE INDEX verdict_workspace_process ON verdict(workspace_id, process_key, imported_at);
