-- Trace first. Additive except for the example table, which is rebuilt so its
-- origin can be 'trace' and each row can say where it came from.

-- Rows written before workspaces mattered belong to the workspace that was active.
UPDATE task SET workspace_id = (SELECT active_workspace_id FROM app_settings WHERE id = 1)
    WHERE workspace_id IS NULL;
UPDATE capture_session SET workspace_id = (SELECT active_workspace_id FROM app_settings WHERE id = 1)
    WHERE workspace_id IS NULL;
UPDATE consent_record SET workspace_id = (SELECT active_workspace_id FROM app_settings WHERE id = 1)
    WHERE workspace_id IS NULL;

-- A read-only connection to a store of AI traces the customer already keeps (Langfuse first).
-- The API key lives in the Keychain under keychain_ref; base_url is the only host it calls.
CREATE TABLE trace_source (
    id              TEXT PRIMARY KEY,
    schema_version  TEXT NOT NULL,
    workspace_id    TEXT REFERENCES workspace(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL CHECK (kind IN ('langfuse', 'langsmith', 'datadog', 'otel', 'bedrock', 'vertex', 'file')),
    name            TEXT NOT NULL,
    base_url        TEXT,
    keychain_ref    TEXT,
    -- When the owner of the source agreed that its traces may be read, and the text they saw.
    consent_at      TEXT,
    consent_sha256  TEXT,
    status          TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'pulling', 'ok', 'error', 'paused')),
    error_code      TEXT,
    -- Where the next incremental pull starts (an opaque cursor or a timestamp).
    pull_cursor     TEXT,
    pulled_until    TEXT,
    trace_count     INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE INDEX trace_source_workspace_id ON trace_source(workspace_id);

-- One model call from a source, redacted before it was written. The raw user and session ids
-- are never stored: split_group is a keyed hash of the user (else the session), used only to
-- keep one person's cases on one side of a test split. Nothing groups or measures by it; the
-- purpose lock treats it as a person identifier.
CREATE TABLE trace (
    id               TEXT PRIMARY KEY,
    schema_version   TEXT NOT NULL,
    source_id        TEXT NOT NULL REFERENCES trace_source(id) ON DELETE CASCADE,
    workspace_id     TEXT REFERENCES workspace(id) ON DELETE CASCADE,
    external_trace_id TEXT NOT NULL,
    external_span_id  TEXT NOT NULL,
    -- How the trace is grouped into a process: the keys the source already carries.
    process_key      TEXT,
    prompt_name      TEXT,
    prompt_version   TEXT,
    span_name        TEXT,
    provider         TEXT,
    model            TEXT,
    -- Redacted content as JSON: system instructions, input messages, tool definitions,
    -- tool calls and results, output.
    system_text      TEXT,
    input_json       TEXT,
    tools_json       TEXT,
    output_json      TEXT,
    tokens_in        INTEGER,
    tokens_out       INTEGER,
    cost_usd         REAL,
    latency_ms       INTEGER,
    status           TEXT NOT NULL DEFAULT 'ok' CHECK (status IN ('ok', 'error')),
    -- Scores, feedback and retries the source recorded about the output.
    outcome_json     TEXT,
    split_group      TEXT,
    redaction_count  INTEGER NOT NULL DEFAULT 0,
    started_at       TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    UNIQUE (source_id, external_span_id)
);
CREATE INDEX trace_workspace_started ON trace(workspace_id, started_at);
CREATE INDEX trace_process_key ON trace(workspace_id, process_key);

-- example: origin may be 'trace', and each row records where its parts came from.
CREATE TABLE example_new (
    id              TEXT PRIMARY KEY,
    schema_version  TEXT NOT NULL,
    task_id         TEXT NOT NULL REFERENCES task(id) ON DELETE CASCADE,
    session_id      TEXT REFERENCES capture_session(id) ON DELETE SET NULL,
    input           TEXT NOT NULL,
    expected_output TEXT NOT NULL,
    origin          TEXT NOT NULL CHECK (origin IN ('capture', 'manual', 'synthetic', 'demo', 'trace')),
    reviewed        INTEGER NOT NULL DEFAULT 0,
    sha256          TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    step_id         TEXT REFERENCES step(id) ON DELETE SET NULL,
    split           TEXT CHECK (split IN ('train', 'held_out')),
    excluded        INTEGER NOT NULL DEFAULT 0,
    trace_id        TEXT REFERENCES trace(id) ON DELETE SET NULL,
    -- JSON: which field came from where (customer input, provider output, tool result,
    -- code, a person), the model and its provider terms version.
    provenance      TEXT
);
INSERT INTO example_new (id, schema_version, task_id, session_id, input, expected_output,
    origin, reviewed, sha256, created_at, step_id, split, excluded)
    SELECT id, schema_version, task_id, session_id, input, expected_output, origin, reviewed,
        sha256, created_at, step_id, split, excluded FROM example;
DROP TABLE example;
ALTER TABLE example_new RENAME TO example;
CREATE INDEX example_task_id ON example(task_id);
CREATE INDEX example_trace_id ON example(trace_id);
