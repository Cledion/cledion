-- Capture pipeline: columns the recorder writes. Additive only.
-- frame: the perceptual hash used for de-duplication, the front app's bundle id, the redacted
-- OCR text and how many hits were pixelated in the picture.
ALTER TABLE frame ADD COLUMN bundle_id TEXT;
ALTER TABLE frame ADD COLUMN phash TEXT;
ALTER TABLE frame ADD COLUMN ocr_text TEXT;
ALTER TABLE frame ADD COLUMN redaction_count INTEGER NOT NULL DEFAULT 0;
-- document: the redacted text itself (the database is SQLCipher, so it is encrypted at rest),
-- its media type and the extraction outcome.
ALTER TABLE document ADD COLUMN text TEXT;
ALTER TABLE document ADD COLUMN mime TEXT;
ALTER TABLE document ADD COLUMN status TEXT NOT NULL DEFAULT 'extracted';
