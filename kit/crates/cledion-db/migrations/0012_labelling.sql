-- Labelling: the platform's predictions for one frozen test set, the list of cases
-- people settle, and their answers. The list keeps each case's distinct answers in a blind order,
-- never which system gave which. People are roles, never names.
CREATE TABLE labelling (
    id                  TEXT PRIMARY KEY,
    schema_version      TEXT NOT NULL,
    workspace_id        TEXT REFERENCES workspace(id) ON DELETE CASCADE,
    process_key         TEXT NOT NULL,
    test_set_id         TEXT NOT NULL REFERENCES test_set(id) ON DELETE CASCADE,
    -- The hash of predictions.json as imported, and its members labelling needs.
    predictions_sha256  TEXT NOT NULL,
    predictions         TEXT NOT NULL,
    -- The list, in order: case id, why it was drawn, the input and the blind answers.
    queue               TEXT NOT NULL,
    first_role          TEXT,
    second_role         TEXT,
    imported_at         TEXT NOT NULL,
    UNIQUE (workspace_id, predictions_sha256)
);

CREATE INDEX labelling_workspace_process ON labelling(workspace_id, process_key, imported_at);

-- One answer per case per person: `first` settles the case; `second` answers the two-person
-- cases only. `neither` marks an answer no system gave.
CREATE TABLE label (
    labelling_id    TEXT NOT NULL REFERENCES labelling(id) ON DELETE CASCADE,
    case_id         TEXT NOT NULL,
    pass            TEXT NOT NULL CHECK (pass IN ('first', 'second')),
    answer          TEXT NOT NULL,
    neither         INTEGER NOT NULL,
    created_at      TEXT NOT NULL,
    PRIMARY KEY (labelling_id, case_id, pass)
);
