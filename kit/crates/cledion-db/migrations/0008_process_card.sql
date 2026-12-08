-- Process cards: what one AI process does, drafted by a model from a sample of
-- its traces and confirmed by a person. One card per process and workspace. The card describes
-- the work and its data, never the people who do it: "labelers" is a role, not a name.
CREATE TABLE process_card (
    id                   TEXT PRIMARY KEY,
    schema_version       TEXT NOT NULL,
    workspace_id         TEXT REFERENCES workspace(id) ON DELETE CASCADE,
    process_key          TEXT NOT NULL,
    status               TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'confirmed')),
    -- The task in one sentence.
    task                 TEXT NOT NULL DEFAULT '',
    -- text · json · label · other
    input_kind           TEXT NOT NULL DEFAULT 'text',
    output_kind          TEXT NOT NULL DEFAULT 'text',
    -- [{name, kind, required, description}]
    input_fields_json    TEXT NOT NULL DEFAULT '[]',
    output_fields_json   TEXT NOT NULL DEFAULT '[]',
    -- [{text, evidence: [trace id]}]
    rules_json           TEXT NOT NULL DEFAULT '[]',
    error_cost           TEXT CHECK (error_cost IN ('low', 'medium', 'high')),
    error_cost_note      TEXT NOT NULL DEFAULT '',
    -- Who can say what the right output is: a role or team.
    labelers             TEXT NOT NULL DEFAULT '',
    -- Whether these traces may be used to test and train a model. Only a person sets it.
    data_rights          TEXT NOT NULL DEFAULT 'unknown' CHECK (data_rights IN ('unknown', 'allowed', 'restricted')),
    data_rights_note     TEXT NOT NULL DEFAULT '',
    open_questions_json  TEXT NOT NULL DEFAULT '[]',
    -- The traces the draft was read from.
    sample_trace_ids_json TEXT NOT NULL DEFAULT '[]',
    drafted_with         TEXT,
    prompt_sha           TEXT,
    tokens_in            INTEGER,
    tokens_out           INTEGER,
    cost_usd             REAL,
    drafted_at           TEXT,
    confirmed_at         TEXT,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE INDEX process_card_workspace_key ON process_card(workspace_id, process_key);
