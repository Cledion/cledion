-- When a source's resume point was last reset (Engine::reset_resume_point): traces between the
-- last complete pull and the next pull's window start may never have been read.
ALTER TABLE trace_source ADD COLUMN resume_reset_at TEXT;
