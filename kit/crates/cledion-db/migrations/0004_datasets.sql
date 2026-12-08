-- Datasets and process-map upgrades. Additive only.
-- step: what the capture did not show and someone should confirm (JSON array of sentences).
ALTER TABLE step ADD COLUMN open_questions TEXT NOT NULL DEFAULT '[]';
-- process_edge: 'loop' marks a send-back to an earlier step (drawn dashed).
ALTER TABLE process_edge ADD COLUMN kind TEXT NOT NULL DEFAULT 'flow'
    CHECK (kind IN ('flow', 'loop'));
-- example: a split chosen by hand (NULL follows the dataset's rule) and an exclusion flag.
ALTER TABLE example ADD COLUMN split TEXT CHECK (split IN ('train', 'held_out'));
ALTER TABLE example ADD COLUMN excluded INTEGER NOT NULL DEFAULT 0;
-- dataset: one per task; how examples are split.
ALTER TABLE dataset ADD COLUMN split_rule TEXT NOT NULL DEFAULT 'p80'
    CHECK (split_rule IN ('p80', 'p90', 'manual'));
CREATE UNIQUE INDEX dataset_task_id ON dataset(task_id);
