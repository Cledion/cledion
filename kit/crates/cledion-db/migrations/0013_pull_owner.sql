-- The engine that owns a source's pull under way. start_pull writes a new owner; the pull's
-- resume point and its final status are written only while it is still the owner, so a pull
-- taken over by another process can no longer overwrite the newer one.
ALTER TABLE trace_source ADD COLUMN pull_owner TEXT;
