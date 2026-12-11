-- A call is keyed by its source, its trace id and its span id: OpenTelemetry span ids are unique
-- only within a trace, and some generators number their spans from 1 in every trace, so two
-- traces' calls that share a span id are two calls. SQLite cannot change a UNIQUE constraint in
-- place, so trace is rebuilt with its rows and rowids, its columns in their order, its foreign keys
-- and its indexes. Dropping the old table sets example.trace_id to null (ON DELETE SET NULL), so
-- each example's trace is kept aside, keyed on the example, and written back in one pass.
CREATE TABLE example_trace_links (id TEXT PRIMARY KEY, trace_id TEXT NOT NULL);
INSERT INTO example_trace_links (id, trace_id)
    SELECT id, trace_id FROM example WHERE trace_id IS NOT NULL;
CREATE TABLE trace_new (
    id               TEXT PRIMARY KEY,
    schema_version   TEXT NOT NULL,
    source_id        TEXT NOT NULL REFERENCES trace_source(id) ON DELETE CASCADE,
    workspace_id     TEXT REFERENCES workspace(id) ON DELETE CASCADE,
    external_trace_id TEXT NOT NULL,
    external_span_id  TEXT NOT NULL,
    process_key      TEXT,
    prompt_name      TEXT,
    prompt_version   TEXT,
    span_name        TEXT,
    provider         TEXT,
    model            TEXT,
    system_text      TEXT,
    input_json       TEXT,
    tools_json       TEXT,
    output_json      TEXT,
    tokens_in        INTEGER,
    tokens_out       INTEGER,
    cost_usd         REAL,
    latency_ms       INTEGER,
    status           TEXT NOT NULL DEFAULT 'ok' CHECK (status IN ('ok', 'error')),
    outcome_json     TEXT,
    split_group      TEXT,
    redaction_count  INTEGER NOT NULL DEFAULT 0,
    started_at       TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    user_group       TEXT,
    session_group    TEXT,
    input_hmac       TEXT,
    read_id          TEXT REFERENCES read_record(id) ON DELETE SET NULL,
    UNIQUE (source_id, external_trace_id, external_span_id)
);
INSERT INTO trace_new (rowid, id, schema_version, source_id, workspace_id, external_trace_id,
    external_span_id, process_key, prompt_name, prompt_version, span_name, provider, model,
    system_text, input_json, tools_json, output_json, tokens_in, tokens_out, cost_usd, latency_ms,
    status, outcome_json, split_group, redaction_count, started_at, created_at, user_group,
    session_group, input_hmac, read_id)
    SELECT rowid, id, schema_version, source_id, workspace_id, external_trace_id,
        external_span_id, process_key, prompt_name, prompt_version, span_name, provider, model,
        system_text, input_json, tools_json, output_json, tokens_in, tokens_out, cost_usd,
        latency_ms, status, outcome_json, split_group, redaction_count, started_at, created_at,
        user_group, session_group, input_hmac, read_id
    FROM trace ORDER BY rowid;
DROP TABLE trace;
ALTER TABLE trace_new RENAME TO trace;
CREATE INDEX trace_workspace_started ON trace(workspace_id, started_at);
CREATE INDEX trace_process_key ON trace(workspace_id, process_key);
CREATE INDEX trace_read ON trace(read_id);
CREATE INDEX trace_input_hmac_missing ON trace(id)
    WHERE input_hmac IS NULL AND input_json IS NOT NULL;
UPDATE example SET trace_id = l.trace_id FROM example_trace_links l WHERE l.id = example.id;
DROP TABLE example_trace_links;
