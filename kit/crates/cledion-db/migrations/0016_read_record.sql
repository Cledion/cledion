-- What each read of a source used: the privacy level its rows were redacted at and whether their
-- prompt and answer content was stored ('none' or 'redacted', audit.toml's content). The store's
-- own privacy level follows audit.toml on every open; these rows keep what a read used. A read
-- is 'reading' until its rows are stored, then 'done', or 'failed' if it stopped part way.
-- cleared counts the stored rows whose content a read under 'none' nulled.
CREATE TABLE read_record (
    id              TEXT PRIMARY KEY,
    schema_version  TEXT NOT NULL,
    workspace_id    TEXT REFERENCES workspace(id) ON DELETE CASCADE,
    source_id       TEXT NOT NULL REFERENCES trace_source(id) ON DELETE CASCADE,
    privacy_level   TEXT NOT NULL CHECK (privacy_level IN ('strict', 'standard')),
    content         TEXT NOT NULL CHECK (content IN ('none', 'redacted')),
    status          TEXT NOT NULL CHECK (status IN ('reading', 'done', 'failed')),
    cleared         INTEGER NOT NULL DEFAULT 0,
    read_at         TEXT NOT NULL
);
CREATE INDEX read_record_workspace ON read_record(workspace_id, read_at);

-- A keyed fingerprint of the redacted input (HMAC-SHA256 under a subkey of the store key),
-- written whether or not the input itself is stored: the inventory counts repeated inputs by it,
-- so the count is the same when no content is stored, and no guessed input can be checked
-- without the key. Rows stored before it get theirs when the store opens.
ALTER TABLE trace ADD COLUMN input_hmac TEXT;

-- The read that last wrote the row: stored it, or cleared its content.
ALTER TABLE trace ADD COLUMN read_id TEXT REFERENCES read_record(id) ON DELETE SET NULL;
CREATE INDEX trace_read ON trace(read_id);
