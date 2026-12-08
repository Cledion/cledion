-- Grouping: cases group by session and by near-duplicate document, and by
-- user only when the card says the users are the people the data is about. The user and the
-- session are kept apart, each as its own keyed hash (never the raw id); `split_group` stays
-- for rows read before this. Rows read before this have neither, so a source is read again to
-- group them by session.
ALTER TABLE trace ADD COLUMN user_group TEXT;
ALTER TABLE trace ADD COLUMN session_group TEXT;

-- Set by a person on the card: the users in the traces are the people the data is about (a
-- customer-facing chat, say), so one user's cases stay together.
ALTER TABLE process_card ADD COLUMN users_are_subjects INTEGER NOT NULL DEFAULT 0;
