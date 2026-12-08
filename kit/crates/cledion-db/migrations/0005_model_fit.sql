-- Model fit. Additive only. Subjects are models and tasks, never people.
-- model_candidate: the Hugging Face id behind a candidate, and whether it is a reference arm
-- (a frontier model used to measure against, never one to run the task with).
ALTER TABLE model_candidate ADD COLUMN hf_id TEXT;
ALTER TABLE model_candidate ADD COLUMN is_reference INTEGER NOT NULL DEFAULT 0;
-- model_fit_run: the prompt template's digest and why a run stopped.
ALTER TABLE model_fit_run ADD COLUMN prompt_sha TEXT;
ALTER TABLE model_fit_run ADD COLUMN error_code TEXT;
-- model_fit_result: tokens a provider reported (cost of a reference arm).
ALTER TABLE model_fit_result ADD COLUMN input_tokens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE model_fit_result ADD COLUMN output_tokens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE model_fit_result ADD COLUMN cost_usd REAL;
-- One model's answer to one held-out example, for the side-by-side comparison.
CREATE TABLE model_fit_answer (
    id             TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    run_id         TEXT NOT NULL REFERENCES model_fit_run(id) ON DELETE CASCADE,
    candidate_id   TEXT NOT NULL,
    example_id     TEXT NOT NULL,
    output         TEXT NOT NULL,
    score          REAL NOT NULL,
    latency_ms     INTEGER,
    error_code     TEXT
);
CREATE INDEX model_fit_answer_run_id ON model_fit_answer(run_id);
