-- What a file source's last complete read found of each of its files: its size, its
-- modified time in nanoseconds since 1970, the SHA-256 of its bytes, and the settings it was
-- read with. A read again passes over a file whose four are the same, since its calls are stored.
CREATE TABLE read_file (
    source_id   TEXT NOT NULL REFERENCES trace_source(id) ON DELETE CASCADE,
    path        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    modified_ns INTEGER NOT NULL,
    sha256      TEXT NOT NULL,
    settings    TEXT NOT NULL,
    read_at     TEXT NOT NULL,
    PRIMARY KEY (source_id, path)
);
