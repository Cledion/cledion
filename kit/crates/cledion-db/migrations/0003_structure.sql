-- Structuring pipeline: columns the structurer and the task editor write. Additive only.
-- step: a short sentence-case title next to the imperative instruction.
ALTER TABLE step ADD COLUMN title TEXT NOT NULL DEFAULT '';
-- process_node: the editor's layout position; NULL until the map is laid out or moved.
ALTER TABLE process_node ADD COLUMN x REAL;
ALTER TABLE process_node ADD COLUMN y REAL;
-- example: the step an example illustrates, when it illustrates one.
ALTER TABLE example ADD COLUMN step_id TEXT REFERENCES step(id) ON DELETE SET NULL;
CREATE INDEX step_id_example ON example(step_id);
CREATE INDEX process_map_task_id ON process_map(task_id, version);
CREATE INDEX job_target_id ON job(target_id, created_at);
