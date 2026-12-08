-- The plan limits last fetched from the cloud (JSON array of plan_limits rows), so the gate
-- applies them offline too. NULL until the first sync; the built-in limits apply meanwhile.
ALTER TABLE app_settings ADD COLUMN plan_limits TEXT;
