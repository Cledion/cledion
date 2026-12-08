-- The rows the input fingerprint backfill still has to fill, and only those: once every stored
-- input has its fingerprint the index is empty, so the backfill at each open reads no finished
-- row.
CREATE INDEX trace_input_hmac_missing ON trace(id)
    WHERE input_hmac IS NULL AND input_json IS NOT NULL;

-- A read found 'reading' when another read takes its source over (a pull's claim, or a file
-- import beginning) was stopped before it ended: it is marked 'abandoned', and keeps what it had committed (cleared,
-- and the rows that name it). SQLite cannot widen a CHECK in place, so read_record is rebuilt.
-- Dropping the old table sets trace.read_id to null (ON DELETE SET NULL), so each trace's read is
-- kept aside, keyed on the trace, and written back in one pass.
CREATE TABLE trace_read_links (id TEXT PRIMARY KEY, read_id TEXT NOT NULL);
INSERT INTO trace_read_links (id, read_id) SELECT id, read_id FROM trace WHERE read_id IS NOT NULL;
CREATE TABLE read_record_new (
    id              TEXT PRIMARY KEY,
    schema_version  TEXT NOT NULL,
    workspace_id    TEXT REFERENCES workspace(id) ON DELETE CASCADE,
    source_id       TEXT NOT NULL REFERENCES trace_source(id) ON DELETE CASCADE,
    privacy_level   TEXT NOT NULL CHECK (privacy_level IN ('strict', 'standard')),
    content         TEXT NOT NULL CHECK (content IN ('none', 'redacted')),
    status          TEXT NOT NULL
        CHECK (status IN ('reading', 'done', 'failed', 'abandoned')),
    cleared         INTEGER NOT NULL DEFAULT 0,
    read_at         TEXT NOT NULL
);
-- In rowid order: read_records() breaks ties on read_at by rowid, so the copy keeps that order.
INSERT INTO read_record_new (id, schema_version, workspace_id, source_id, privacy_level, content,
    status, cleared, read_at)
    SELECT id, schema_version, workspace_id, source_id, privacy_level, content, status, cleared,
        read_at FROM read_record ORDER BY rowid;
DROP TABLE read_record;
ALTER TABLE read_record_new RENAME TO read_record;
CREATE INDEX read_record_workspace ON read_record(workspace_id, read_at);
UPDATE trace SET read_id = l.read_id FROM trace_read_links l WHERE l.id = trace.id;
DROP TABLE trace_read_links;
