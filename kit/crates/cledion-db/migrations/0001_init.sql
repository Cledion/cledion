-- Cledion local database, first layout. SQLCipher, ULID text ids, ISO-8601 UTC text timestamps.
-- Every table carries schema_version (the cledion-schemas version that wrote the row).
-- No table puts a person identifier next to a measure.

CREATE TABLE app_settings (
    id                    INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version        TEXT NOT NULL,
    device_id             TEXT NOT NULL,
    account_id            TEXT,
    active_workspace_id   TEXT,
    consent_version_seen  TEXT,
    privacy_level         TEXT NOT NULL DEFAULT 'standard' CHECK (privacy_level IN ('standard', 'strict')),
    capture_scope_default TEXT NOT NULL DEFAULT 'window' CHECK (capture_scope_default IN ('window', 'apps')),
    documents_enabled     INTEGER NOT NULL DEFAULT 1,
    clicks_enabled        INTEGER NOT NULL DEFAULT 1,
    launch_at_login       INTEGER NOT NULL DEFAULT 0,
    show_menu_bar         INTEGER NOT NULL DEFAULT 1,
    record_shortcut       TEXT NOT NULL DEFAULT 'cmd+shift+r',
    locale                TEXT NOT NULL DEFAULT 'en',
    theme                 TEXT NOT NULL DEFAULT 'system' CHECK (theme IN ('system', 'light', 'dark')),
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL
);

-- Cached from the cloud: plan and role of this device's workspaces.
CREATE TABLE workspace (
    id                 TEXT PRIMARY KEY,
    schema_version     TEXT NOT NULL,
    name               TEXT NOT NULL,
    plan               TEXT NOT NULL DEFAULT 'basic' CHECK (plan IN ('basic', 'plus', 'group')),
    plan_fetched_at    TEXT,
    role               TEXT NOT NULL DEFAULT 'owner',
    sync_task_metadata INTEGER NOT NULL DEFAULT 0,
    member_count       INTEGER NOT NULL DEFAULT 1,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);

CREATE TABLE consent_record (
    id              TEXT PRIMARY KEY,
    schema_version  TEXT NOT NULL,
    workspace_id    TEXT REFERENCES workspace(id) ON DELETE SET NULL,
    consent_version TEXT NOT NULL,
    privacy_level   TEXT NOT NULL CHECK (privacy_level IN ('standard', 'strict')),
    scope           TEXT NOT NULL,
    accepted_at     TEXT NOT NULL,
    revoked_at      TEXT
);

CREATE TABLE task (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    workspace_id   TEXT REFERENCES workspace(id) ON DELETE SET NULL,
    title          TEXT NOT NULL,
    summary        TEXT,
    status         TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'reviewed', 'archived')),
    prompt_sha     TEXT,
    provider       TEXT,
    model          TEXT,
    -- Counts maintained by the structuring pipeline; the UI shows these records.
    step_count     INTEGER NOT NULL DEFAULT 0,
    decision_count INTEGER NOT NULL DEFAULT 0,
    capture_count  INTEGER NOT NULL DEFAULT 0,
    example_count  INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

-- One user-started recording. Status is the session's life; redaction_status is the review state.
CREATE TABLE capture_session (
    id                  TEXT PRIMARY KEY,
    schema_version      TEXT NOT NULL,
    workspace_id        TEXT REFERENCES workspace(id) ON DELETE SET NULL,
    task_id             TEXT REFERENCES task(id) ON DELETE SET NULL,
    task_title          TEXT NOT NULL,
    scope               TEXT NOT NULL DEFAULT 'window' CHECK (scope IN ('window', 'apps')),
    mic_enabled         INTEGER NOT NULL DEFAULT 0,
    documents_enabled   INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL CHECK (status IN ('recording', 'paused', 'review', 'kept', 'discarded')),
    redaction_status    TEXT NOT NULL DEFAULT 'redacting'
                        CHECK (redaction_status IN ('redacting', 'redacted', 'awaiting_review', 'approved', 'needs_attention')),
    started_at          TEXT NOT NULL,
    ended_at            TEXT,
    duration_seconds    INTEGER NOT NULL DEFAULT 0,
    step_count          INTEGER NOT NULL DEFAULT 0,
    frame_count         INTEGER NOT NULL DEFAULT 0,
    event_count         INTEGER NOT NULL DEFAULT 0,
    segment_count       INTEGER NOT NULL DEFAULT 0,
    document_count      INTEGER NOT NULL DEFAULT 0,
    redaction_count     INTEGER NOT NULL DEFAULT 0,
    apps                TEXT NOT NULL DEFAULT '[]',
    paused_reason_codes TEXT NOT NULL DEFAULT '[]',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);
CREATE INDEX capture_session_started_at ON capture_session(started_at);
CREATE INDEX capture_session_task_id ON capture_session(task_id);

-- A keyframe or click picture, sealed on disk (cledion-crypto); file_bytes is its sealed size.
CREATE TABLE frame (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    session_id     TEXT NOT NULL REFERENCES capture_session(id) ON DELETE CASCADE,
    ordinal        INTEGER NOT NULL,
    captured_at    TEXT NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('keyframe', 'click')),
    file_path      TEXT NOT NULL,
    file_bytes     INTEGER NOT NULL DEFAULT 0,
    width          INTEGER NOT NULL DEFAULT 0,
    height         INTEGER NOT NULL DEFAULT 0,
    app_name       TEXT,
    window_title   TEXT,
    sha256         TEXT,
    redacted       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX frame_session_id ON frame(session_id, ordinal);

CREATE TABLE event (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    session_id     TEXT NOT NULL REFERENCES capture_session(id) ON DELETE CASCADE,
    ordinal        INTEGER NOT NULL,
    at             TEXT NOT NULL,
    kind           TEXT NOT NULL,
    app_name       TEXT,
    payload        TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX event_session_id ON event(session_id, ordinal);

-- Narration text. The audio it came from is deleted after transcription.
CREATE TABLE transcript_segment (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    session_id     TEXT NOT NULL REFERENCES capture_session(id) ON DELETE CASCADE,
    ordinal        INTEGER NOT NULL,
    started_ms     INTEGER NOT NULL,
    ended_ms       INTEGER NOT NULL,
    text           TEXT NOT NULL,
    redacted       INTEGER NOT NULL DEFAULT 0,
    sha256         TEXT
);
CREATE INDEX transcript_segment_session_id ON transcript_segment(session_id, ordinal);

CREATE TABLE document (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    session_id     TEXT NOT NULL REFERENCES capture_session(id) ON DELETE CASCADE,
    captured_at    TEXT NOT NULL,
    app_name       TEXT,
    title          TEXT,
    kind           TEXT NOT NULL,
    text_path      TEXT NOT NULL,
    text_bytes     INTEGER NOT NULL DEFAULT 0,
    sha256         TEXT,
    redacted       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX document_session_id ON document(session_id);

-- Counts and codes only: never the redacted content.
CREATE TABLE redaction_record (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    session_id     TEXT NOT NULL REFERENCES capture_session(id) ON DELETE CASCADE,
    target_kind    TEXT NOT NULL CHECK (target_kind IN ('frame', 'transcript_segment', 'document', 'event')),
    target_id      TEXT NOT NULL,
    code           TEXT NOT NULL,
    count          INTEGER NOT NULL DEFAULT 1,
    created_at     TEXT NOT NULL
);
CREATE INDEX redaction_record_session_id ON redaction_record(session_id);

CREATE TABLE step (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    task_id        TEXT NOT NULL REFERENCES task(id) ON DELETE CASCADE,
    ordinal        INTEGER NOT NULL,
    instruction    TEXT NOT NULL,
    app_name       TEXT,
    is_decision    INTEGER NOT NULL DEFAULT 0,
    evidence_ids   TEXT NOT NULL DEFAULT '[]',
    inputs         TEXT NOT NULL DEFAULT '[]',
    outputs        TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX step_task_id ON step(task_id, ordinal);

CREATE TABLE process_map (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    task_id        TEXT NOT NULL REFERENCES task(id) ON DELETE CASCADE,
    version        INTEGER NOT NULL DEFAULT 1,
    created_at     TEXT NOT NULL
);

CREATE TABLE process_node (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    map_id         TEXT NOT NULL REFERENCES process_map(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL CHECK (kind IN ('start', 'end', 'step', 'decision', 'subprocess')),
    step_id        TEXT REFERENCES step(id) ON DELETE SET NULL,
    label          TEXT NOT NULL,
    ordinal        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX process_node_map_id ON process_node(map_id);

CREATE TABLE process_edge (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    map_id         TEXT NOT NULL REFERENCES process_map(id) ON DELETE CASCADE,
    from_node_id   TEXT NOT NULL REFERENCES process_node(id) ON DELETE CASCADE,
    to_node_id     TEXT NOT NULL REFERENCES process_node(id) ON DELETE CASCADE,
    condition      TEXT
);
CREATE INDEX process_edge_map_id ON process_edge(map_id);

CREATE TABLE example (
    id              TEXT PRIMARY KEY,
    schema_version  TEXT NOT NULL,
    task_id         TEXT NOT NULL REFERENCES task(id) ON DELETE CASCADE,
    session_id      TEXT REFERENCES capture_session(id) ON DELETE SET NULL,
    input           TEXT NOT NULL,
    expected_output TEXT NOT NULL,
    origin          TEXT NOT NULL CHECK (origin IN ('capture', 'manual', 'synthetic', 'demo')),
    reviewed        INTEGER NOT NULL DEFAULT 0,
    sha256          TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
CREATE INDEX example_task_id ON example(task_id);

CREATE TABLE dataset (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    task_id        TEXT NOT NULL REFERENCES task(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    created_at     TEXT NOT NULL
);

CREATE TABLE dataset_version (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    dataset_id     TEXT NOT NULL REFERENCES dataset(id) ON DELETE CASCADE,
    version        INTEGER NOT NULL,
    example_ids    TEXT NOT NULL DEFAULT '[]',
    -- JSON: hashes, counts, canary, redaction counts.
    manifest       TEXT NOT NULL DEFAULT '{}',
    export_path    TEXT,
    created_at     TEXT NOT NULL
);
CREATE INDEX dataset_version_dataset_id ON dataset_version(dataset_id, version);

-- Static list of open-weight models the fit can measure (config/models/candidates.json).
CREATE TABLE model_candidate (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    name           TEXT NOT NULL,
    provider       TEXT NOT NULL,
    params_b       REAL,
    context_tokens INTEGER,
    licence        TEXT,
    enabled        INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE model_fit_run (
    id                 TEXT PRIMARY KEY,
    schema_version     TEXT NOT NULL,
    task_id            TEXT NOT NULL REFERENCES task(id) ON DELETE CASCADE,
    dataset_version_id TEXT REFERENCES dataset_version(id) ON DELETE SET NULL,
    candidate_ids      TEXT NOT NULL DEFAULT '[]',
    reference_model    TEXT,
    judge_prompt_sha   TEXT,
    seed               INTEGER NOT NULL DEFAULT 0,
    cost_cents         INTEGER NOT NULL DEFAULT 0,
    status             TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    started_at         TEXT,
    finished_at        TEXT,
    created_at         TEXT NOT NULL
);
CREATE INDEX model_fit_run_task_id ON model_fit_run(task_id);

-- Measures a model on a task's held-out examples. Subjects are models and tasks, never people.
CREATE TABLE model_fit_result (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    run_id         TEXT NOT NULL REFERENCES model_fit_run(id) ON DELETE CASCADE,
    candidate_id   TEXT NOT NULL REFERENCES model_candidate(id) ON DELETE CASCADE,
    n              INTEGER NOT NULL,
    score          REAL NOT NULL,
    ci_low         REAL,
    ci_high        REAL,
    scorer         TEXT NOT NULL,
    latency_p50_ms INTEGER,
    feasible       INTEGER NOT NULL DEFAULT 1,
    failure_codes  TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX model_fit_result_run_id ON model_fit_result(run_id);

-- The secret itself lives in the Keychain under keychain_ref; this table never holds it.
CREATE TABLE api_key (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    provider       TEXT NOT NULL CHECK (provider IN ('anthropic', 'openai', 'ollama', 'llamacpp', 'company')),
    label          TEXT NOT NULL,
    keychain_ref   TEXT NOT NULL,
    base_url       TEXT,
    created_at     TEXT NOT NULL
);

CREATE TABLE job (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    kind           TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    target_id      TEXT,
    payload        TEXT NOT NULL DEFAULT '{}',
    attempts       INTEGER NOT NULL DEFAULT 0,
    error_code     TEXT,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    started_at     TEXT,
    finished_at    TEXT
);
CREATE INDEX job_status ON job(status, created_at);
