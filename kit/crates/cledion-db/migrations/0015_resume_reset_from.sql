-- The resume point the last reset cleared (Engine::reset_resume_point): with resume_reset_at it
-- bounds the traces that may never have been read, from this point to the next pull's start.
ALTER TABLE trace_source ADD COLUMN resume_reset_from TEXT;
