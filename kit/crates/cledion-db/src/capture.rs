//! Rows the recorder writes and the review screen reads: sessions, frames, events, transcript
//! segments, documents and redaction records. Counts on `capture_session` are derived from
//! the child tables by [`Db::refresh_session_counts`], so `captures()` keeps showing them.

use std::collections::BTreeMap;

use cledion_schemas::RedactionStatus;
use rusqlite::{params, OptionalExtension as _, Row};

use crate::types::{
    CaptureScope, CaptureSessionRow, DbText as _, DocumentRow, EventRow, FrameKind, FrameRow,
    RedactionRecordRow, RedactionTarget, SessionRecords, SessionStatus, TranscriptSegmentRow,
};
use crate::{collect, now_iso, text_enum, Db, DbError};

const SESSION_COLUMNS: &str = "schema_version, id, workspace_id, task_id, task_title, scope, \
    mic_enabled, documents_enabled, status, redaction_status, started_at, ended_at, \
    duration_seconds, step_count, frame_count, event_count, segment_count, document_count, \
    redaction_count, apps, paused_reason_codes";

const FRAME_COLUMNS: &str = "schema_version, id, session_id, ordinal, captured_at, kind, \
    file_path, file_bytes, width, height, app_name, window_title, bundle_id, sha256, redacted, \
    phash, ocr_text, redaction_count";

impl Db {
    // ---- capture_session ------------------------------------------------------------------

    /// Inserts a session; counts start at zero whatever the row says.
    pub fn insert_capture_session(&self, s: &CaptureSessionRow) -> Result<(), DbError> {
        let conn = self.conn();
        let now = now_iso();
        conn.execute(
            "INSERT INTO capture_session (id, schema_version, workspace_id, task_id, task_title, \
             scope, mic_enabled, documents_enabled, status, redaction_status, started_at, \
             ended_at, duration_seconds, apps, paused_reason_codes, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?16)",
            params![
                s.id,
                s.schema_version,
                s.workspace_id,
                s.task_id,
                s.task_title,
                s.scope.as_db(),
                s.mic_enabled as i64,
                s.documents_enabled as i64,
                s.status.as_db(),
                s.redaction_status.as_db(),
                s.started_at,
                s.ended_at,
                s.duration_seconds,
                serde_json::to_string(&s.apps)?,
                serde_json::to_string(&s.paused_reason_codes)?,
                now,
            ],
        )?;
        Ok(())
    }

    pub fn capture_session(&self, id: &str) -> Result<Option<CaptureSessionRow>, DbError> {
        let conn = self.conn();
        conn.query_row(
            &format!("SELECT {SESSION_COLUMNS} FROM capture_session WHERE id = ?1"),
            [id],
            read_session,
        )
        .optional()?
        .transpose()
    }

    /// Sets the life status; `Review`, `Kept` and `Discarded` also stamp `ended_at` and the
    /// duration when the session has no end yet.
    pub fn update_session_status(&self, id: &str, status: SessionStatus) -> Result<(), DbError> {
        let conn = self.conn();
        let now = now_iso();
        let ends = matches!(
            status,
            SessionStatus::Review | SessionStatus::Kept | SessionStatus::Discarded
        );
        let changed = if ends {
            conn.execute(
                "UPDATE capture_session SET status = ?1, updated_at = ?2, \
                 ended_at = coalesce(ended_at, ?2), \
                 duration_seconds = CASE WHEN ended_at IS NULL THEN \
                   max(0, cast((julianday(?2) - julianday(started_at)) * 86400 AS INTEGER)) \
                   ELSE duration_seconds END \
                 WHERE id = ?3",
                params![status.as_db(), now, id],
            )?
        } else {
            conn.execute(
                "UPDATE capture_session SET status = ?1, updated_at = ?2 WHERE id = ?3",
                params![status.as_db(), now, id],
            )?
        };
        if changed == 0 {
            return Err(DbError::Sqlite(rusqlite::Error::QueryReturnedNoRows));
        }
        Ok(())
    }

    pub fn update_session_redaction_status(
        &self,
        id: &str,
        status: RedactionStatus,
    ) -> Result<(), DbError> {
        let conn = self.conn();
        conn.execute(
            "UPDATE capture_session SET redaction_status = ?1, updated_at = ?2 WHERE id = ?3",
            params![status.as_db(), now_iso(), id],
        )?;
        Ok(())
    }

    /// Recomputes the counts, the app list (distinct `app_name` over frames and events) and
    /// the pause reason codes from the child tables.
    pub fn refresh_session_counts(&self, id: &str) -> Result<(), DbError> {
        let conn = self.conn();
        let count = |sql: &str| -> Result<i64, DbError> {
            Ok(conn.query_row(sql, [id], |r| r.get::<_, i64>(0))?)
        };
        let frames = count("SELECT count(*) FROM frame WHERE session_id = ?1")?;
        let events = count("SELECT count(*) FROM event WHERE session_id = ?1")?;
        let segments = count("SELECT count(*) FROM transcript_segment WHERE session_id = ?1")?;
        let documents = count("SELECT count(*) FROM document WHERE session_id = ?1")?;
        let redactions =
            count("SELECT coalesce(sum(count), 0) FROM redaction_record WHERE session_id = ?1")?;
        let mut apps: Vec<String> = {
            let mut stmt = conn.prepare(
                "SELECT app_name FROM ( \
                   SELECT app_name, min(ordinal) AS first FROM frame \
                     WHERE session_id = ?1 AND app_name IS NOT NULL AND app_name != '' \
                     GROUP BY app_name \
                   UNION ALL \
                   SELECT app_name, min(ordinal) FROM event \
                     WHERE session_id = ?1 AND app_name IS NOT NULL AND app_name != '' \
                     GROUP BY app_name) \
                 ORDER BY first, app_name",
            )?;
            let rows = stmt.query_map([id], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        apps.dedup();
        let mut seen = Vec::new();
        apps.retain(|a| {
            if seen.contains(a) {
                false
            } else {
                seen.push(a.clone());
                true
            }
        });
        let reasons: Vec<String> = {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT json_extract(payload, '$.reason') FROM event \
                 WHERE session_id = ?1 AND kind = 'pause' \
                 AND json_extract(payload, '$.reason') IS NOT NULL ORDER BY 1",
            )?;
            let rows = stmt.query_map([id], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        conn.execute(
            "UPDATE capture_session SET frame_count = ?1, event_count = ?2, segment_count = ?3, \
             document_count = ?4, redaction_count = ?5, apps = ?6, paused_reason_codes = ?7, \
             updated_at = ?8 WHERE id = ?9",
            params![
                frames,
                events,
                segments,
                documents,
                redactions,
                serde_json::to_string(&apps)?,
                serde_json::to_string(&reasons)?,
                now_iso(),
                id,
            ],
        )?;
        Ok(())
    }

    // ---- children -------------------------------------------------------------------------

    pub fn insert_frame(&self, f: &FrameRow) -> Result<(), DbError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO frame (id, schema_version, session_id, ordinal, captured_at, kind, \
             file_path, file_bytes, width, height, app_name, window_title, bundle_id, sha256, \
             redacted, phash, ocr_text, redaction_count) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                f.id,
                f.schema_version,
                f.session_id,
                f.ordinal,
                f.captured_at,
                f.kind.as_db(),
                f.file_path,
                f.file_bytes as i64,
                f.width,
                f.height,
                f.app_name,
                f.window_title,
                f.bundle_id,
                f.sha256,
                f.redacted as i64,
                f.phash,
                f.ocr_text,
                f.redaction_count,
            ],
        )?;
        Ok(())
    }

    pub fn frames_of(&self, session_id: &str) -> Result<Vec<FrameRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {FRAME_COLUMNS} FROM frame WHERE session_id = ?1 ORDER BY ordinal, id"
        ))?;
        let rows = stmt.query_map([session_id], read_frame)?;
        collect(rows)
    }

    pub fn frame(&self, id: &str) -> Result<Option<FrameRow>, DbError> {
        let conn = self.conn();
        conn.query_row(
            &format!("SELECT {FRAME_COLUMNS} FROM frame WHERE id = ?1"),
            [id],
            read_frame,
        )
        .optional()?
        .transpose()
    }

    /// Removes the frame rows of a session (the caller removes the sealed files first).
    pub fn delete_frames_of(&self, session_id: &str) -> Result<u32, DbError> {
        let conn = self.conn();
        Ok(conn.execute("DELETE FROM frame WHERE session_id = ?1", [session_id])? as u32)
    }

    pub fn insert_event(&self, e: &EventRow) -> Result<(), DbError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO event (id, schema_version, session_id, ordinal, at, kind, app_name, \
             payload) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                e.id,
                e.schema_version,
                e.session_id,
                e.ordinal,
                e.at,
                e.kind,
                e.app_name,
                serde_json::to_string(&e.payload)?,
            ],
        )?;
        Ok(())
    }

    pub fn events_of(&self, session_id: &str) -> Result<Vec<EventRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT schema_version, id, session_id, ordinal, at, kind, app_name, payload \
             FROM event WHERE session_id = ?1 ORDER BY ordinal, id",
        )?;
        let rows = stmt.query_map([session_id], read_event)?;
        collect(rows)
    }

    pub fn insert_transcript_segment(&self, s: &TranscriptSegmentRow) -> Result<(), DbError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO transcript_segment (id, schema_version, session_id, ordinal, \
             started_ms, ended_ms, text, redacted, sha256) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                s.id,
                s.schema_version,
                s.session_id,
                s.ordinal,
                s.started_ms as i64,
                s.ended_ms as i64,
                s.text,
                s.redacted as i64,
                s.sha256,
            ],
        )?;
        Ok(())
    }

    pub fn segments_of(&self, session_id: &str) -> Result<Vec<TranscriptSegmentRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT schema_version, id, session_id, ordinal, started_ms, ended_ms, text, \
             redacted, sha256 FROM transcript_segment WHERE session_id = ?1 ORDER BY ordinal, id",
        )?;
        let rows = stmt.query_map([session_id], read_segment)?;
        collect(rows)
    }

    pub fn insert_document(&self, d: &DocumentRow) -> Result<(), DbError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO document (id, schema_version, session_id, captured_at, app_name, title, \
             kind, text_path, text_bytes, sha256, redacted, text, mime, status) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                d.id,
                d.schema_version,
                d.session_id,
                d.captured_at,
                d.app_name,
                d.title,
                d.kind,
                d.text_path,
                d.text_bytes as i64,
                d.sha256,
                d.redacted as i64,
                d.text,
                d.mime,
                d.status,
            ],
        )?;
        Ok(())
    }

    pub fn documents_of(&self, session_id: &str) -> Result<Vec<DocumentRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT schema_version, id, session_id, captured_at, app_name, title, kind, \
             text_path, text_bytes, sha256, redacted, text, mime, status \
             FROM document WHERE session_id = ?1 ORDER BY captured_at, id",
        )?;
        let rows = stmt.query_map([session_id], read_document)?;
        collect(rows)
    }

    pub fn insert_redaction_record(&self, r: &RedactionRecordRow) -> Result<(), DbError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO redaction_record (id, schema_version, session_id, target_kind, \
             target_id, code, count, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                r.id,
                r.schema_version,
                r.session_id,
                r.target_kind.as_db(),
                r.target_id,
                r.code,
                r.count,
                r.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn redaction_records_of(
        &self,
        session_id: &str,
    ) -> Result<Vec<RedactionRecordRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT schema_version, id, session_id, target_kind, target_id, code, count, \
             created_at FROM redaction_record WHERE session_id = ?1 ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map([session_id], read_redaction)?;
        collect(rows)
    }

    /// Code → summed count over the session.
    pub fn redaction_counts_of(&self, session_id: &str) -> Result<BTreeMap<String, u32>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT code, sum(count) FROM redaction_record WHERE session_id = ?1 \
             GROUP BY code ORDER BY code",
        )?;
        let rows = stmt.query_map([session_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u32))
        })?;
        Ok(rows.collect::<Result<BTreeMap<_, _>, _>>()?)
    }

    /// The session with all its records, or `None` when there is no such session.
    pub fn session_records(&self, id: &str) -> Result<Option<SessionRecords>, DbError> {
        let Some(session) = self.capture_session(id)? else {
            return Ok(None);
        };
        Ok(Some(SessionRecords {
            frames: self.frames_of(id)?,
            events: self.events_of(id)?,
            segments: self.segments_of(id)?,
            documents: self.documents_of(id)?,
            redaction_counts: self.redaction_counts_of(id)?,
            session,
        }))
    }
}

// ---- readers ----------------------------------------------------------------------------------

type Read<T> = rusqlite::Result<Result<T, DbError>>;

fn read_session(r: &Row<'_>) -> Read<CaptureSessionRow> {
    let scope: String = r.get(5)?;
    let status: String = r.get(8)?;
    let redaction_status: String = r.get(9)?;
    let apps: String = r.get(19)?;
    let reasons: String = r.get(20)?;
    let (schema_version, id, workspace_id, task_id, task_title) =
        (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
    let (mic_enabled, documents_enabled) = (r.get::<_, i64>(6)?, r.get::<_, i64>(7)?);
    let (started_at, ended_at, duration_seconds, step_count) =
        (r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?);
    let (frame_count, event_count, segment_count, document_count, redaction_count) =
        (r.get(14)?, r.get(15)?, r.get(16)?, r.get(17)?, r.get(18)?);
    Ok((|| {
        Ok(CaptureSessionRow {
            schema_version,
            id,
            workspace_id,
            task_id,
            task_title,
            scope: text_enum::<CaptureScope>("capture_session.scope", scope)?,
            mic_enabled: mic_enabled != 0,
            documents_enabled: documents_enabled != 0,
            status: text_enum::<SessionStatus>("capture_session.status", status)?,
            redaction_status: text_enum::<RedactionStatus>(
                "capture_session.redaction_status",
                redaction_status,
            )?,
            started_at,
            ended_at,
            duration_seconds,
            step_count,
            frame_count,
            event_count,
            segment_count,
            document_count,
            redaction_count,
            apps: serde_json::from_str(&apps)?,
            paused_reason_codes: serde_json::from_str(&reasons)?,
        })
    })())
}

fn read_frame(r: &Row<'_>) -> Read<FrameRow> {
    let kind: String = r.get(5)?;
    let (schema_version, id, session_id, ordinal, captured_at) =
        (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
    let (file_path, file_bytes, width, height) =
        (r.get(6)?, r.get::<_, i64>(7)?, r.get(8)?, r.get(9)?);
    let (app_name, window_title, bundle_id, sha256, redacted) = (
        r.get(10)?,
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
        r.get::<_, i64>(14)?,
    );
    let (phash, ocr_text, redaction_count) = (r.get(15)?, r.get(16)?, r.get(17)?);
    Ok(
        text_enum::<FrameKind>("frame.kind", kind).map(|kind| FrameRow {
            schema_version,
            id,
            session_id,
            ordinal,
            captured_at,
            kind,
            file_path,
            file_bytes: file_bytes.max(0) as u64,
            width,
            height,
            app_name,
            window_title,
            bundle_id,
            sha256,
            redacted: redacted != 0,
            phash,
            ocr_text,
            redaction_count,
        }),
    )
}

fn read_event(r: &Row<'_>) -> Read<EventRow> {
    let payload: String = r.get(7)?;
    let (schema_version, id, session_id, ordinal, at, kind, app_name) = (
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    );
    Ok(serde_json::from_str(&payload)
        .map_err(DbError::from)
        .map(|payload| EventRow {
            schema_version,
            id,
            session_id,
            ordinal,
            at,
            kind,
            app_name,
            payload,
        }))
}

fn read_segment(r: &Row<'_>) -> Read<TranscriptSegmentRow> {
    Ok(Ok(TranscriptSegmentRow {
        schema_version: r.get(0)?,
        id: r.get(1)?,
        session_id: r.get(2)?,
        ordinal: r.get(3)?,
        started_ms: r.get::<_, i64>(4)?.max(0) as u64,
        ended_ms: r.get::<_, i64>(5)?.max(0) as u64,
        text: r.get(6)?,
        redacted: r.get::<_, i64>(7)? != 0,
        sha256: r.get(8)?,
    }))
}

fn read_document(r: &Row<'_>) -> Read<DocumentRow> {
    Ok(Ok(DocumentRow {
        schema_version: r.get(0)?,
        id: r.get(1)?,
        session_id: r.get(2)?,
        captured_at: r.get(3)?,
        app_name: r.get(4)?,
        title: r.get(5)?,
        kind: r.get(6)?,
        text_path: r.get(7)?,
        text_bytes: r.get::<_, i64>(8)?.max(0) as u64,
        sha256: r.get(9)?,
        redacted: r.get::<_, i64>(10)? != 0,
        text: r.get(11)?,
        mime: r.get(12)?,
        status: r.get(13)?,
    }))
}

fn read_redaction(r: &Row<'_>) -> Read<RedactionRecordRow> {
    let target: String = r.get(3)?;
    let (schema_version, id, session_id, target_id, code, count, created_at) = (
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
    );
    Ok(
        text_enum::<RedactionTarget>("redaction_record.target_kind", target).map(|target_kind| {
            RedactionRecordRow {
                schema_version,
                id,
                session_id,
                target_kind,
                target_id,
                code,
                count,
                created_at,
            }
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::new_id;
    use cledion_schemas::SCHEMA_VERSION;

    const KEY: &str = "0f0e0d0c0b0a09080706050403020100ffeeddccbbaa99887766554433221100";

    fn db() -> Db {
        Db::open_in_memory(KEY).unwrap()
    }

    fn session(id: &str) -> CaptureSessionRow {
        CaptureSessionRow {
            schema_version: SCHEMA_VERSION.into(),
            id: id.into(),
            workspace_id: None,
            task_id: None,
            task_title: "Invoice intake".into(),
            scope: CaptureScope::Window,
            mic_enabled: true,
            documents_enabled: true,
            status: SessionStatus::Recording,
            redaction_status: RedactionStatus::Redacting,
            started_at: "2026-11-28T09:12:00Z".into(),
            ended_at: None,
            duration_seconds: 0,
            step_count: 0,
            frame_count: 0,
            event_count: 0,
            segment_count: 0,
            document_count: 0,
            redaction_count: 0,
            apps: vec![],
            paused_reason_codes: vec![],
        }
    }

    fn frame(session_id: &str, ordinal: u32, app: &str) -> FrameRow {
        FrameRow {
            schema_version: SCHEMA_VERSION.into(),
            id: new_id(),
            session_id: session_id.into(),
            ordinal,
            captured_at: now_iso(),
            kind: FrameKind::Keyframe,
            file_path: format!("{ordinal}.png.enc"),
            file_bytes: 1000,
            width: 320,
            height: 200,
            app_name: Some(app.into()),
            window_title: Some("Rechnung".into()),
            bundle_id: Some("com.apple.Numbers".into()),
            sha256: None,
            redacted: true,
            phash: Some("abcd".into()),
            ocr_text: Some("Rechnung [IBAN]".into()),
            redaction_count: 1,
        }
    }

    fn event(
        session_id: &str,
        ordinal: u32,
        kind: &str,
        app: &str,
        payload: serde_json::Value,
    ) -> EventRow {
        EventRow {
            schema_version: SCHEMA_VERSION.into(),
            id: new_id(),
            session_id: session_id.into(),
            ordinal,
            at: now_iso(),
            kind: kind.into(),
            app_name: Some(app.into()),
            payload,
        }
    }

    #[test]
    fn session_round_trip_and_status() {
        let db = db();
        db.insert_capture_session(&session("s1")).unwrap();
        let got = db.capture_session("s1").unwrap().unwrap();
        assert_eq!(got, session("s1"));
        assert!(db.capture_session("nope").unwrap().is_none());
        db.update_session_status("s1", SessionStatus::Paused)
            .unwrap();
        assert_eq!(
            db.capture_session("s1").unwrap().unwrap().status,
            SessionStatus::Paused
        );
        db.update_session_status("s1", SessionStatus::Review)
            .unwrap();
        let got = db.capture_session("s1").unwrap().unwrap();
        assert_eq!(got.status, SessionStatus::Review);
        assert!(got.ended_at.is_some());
        assert!(got.duration_seconds > 0);
        db.update_session_redaction_status("s1", RedactionStatus::AwaitingReview)
            .unwrap();
        assert_eq!(
            db.capture_session("s1").unwrap().unwrap().redaction_status,
            RedactionStatus::AwaitingReview
        );
        assert!(db
            .update_session_status("nope", SessionStatus::Kept)
            .is_err());
        // The list keeps working and shows the session.
        let list = db.captures().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "s1");
        assert_eq!(list[0].step_count, 0);
    }

    #[test]
    fn children_and_derived_counts() {
        let db = db();
        db.insert_capture_session(&session("s1")).unwrap();
        db.insert_frame(&frame("s1", 0, "Numbers")).unwrap();
        db.insert_frame(&frame("s1", 1, "Numbers")).unwrap();
        db.insert_event(&event(
            "s1",
            0,
            "app_activated",
            "Numbers",
            serde_json::json!({}),
        ))
        .unwrap();
        db.insert_event(&event(
            "s1",
            1,
            "app_activated",
            "Mail",
            serde_json::json!({"title": "x"}),
        ))
        .unwrap();
        db.insert_event(&event(
            "s1",
            2,
            "pause",
            "1Password",
            serde_json::json!({"reason": "DENY_LIST"}),
        ))
        .unwrap();
        db.insert_transcript_segment(&TranscriptSegmentRow {
            schema_version: SCHEMA_VERSION.into(),
            id: new_id(),
            session_id: "s1".into(),
            ordinal: 0,
            started_ms: 0,
            ended_ms: 1800,
            text: "Ich öffne die Rechnung.".into(),
            redacted: false,
            sha256: None,
        })
        .unwrap();
        db.insert_document(&DocumentRow {
            schema_version: SCHEMA_VERSION.into(),
            id: new_id(),
            session_id: "s1".into(),
            captured_at: now_iso(),
            app_name: Some("Mail".into()),
            title: Some("Rechnung_2024-118.pdf".into()),
            kind: "pdf".into(),
            text_path: String::new(),
            text_bytes: 12,
            sha256: Some("00".into()),
            redacted: true,
            text: Some("Betrag [IBAN]".into()),
            mime: Some("application/pdf".into()),
            status: "extracted".into(),
        })
        .unwrap();
        for (code, n) in [("IBAN", 2), ("CARD", 1), ("IBAN", 1)] {
            db.insert_redaction_record(&RedactionRecordRow {
                schema_version: SCHEMA_VERSION.into(),
                id: new_id(),
                session_id: "s1".into(),
                target_kind: RedactionTarget::Frame,
                target_id: "f".into(),
                code: code.into(),
                count: n,
                created_at: now_iso(),
            })
            .unwrap();
        }
        db.refresh_session_counts("s1").unwrap();
        let s = db.capture_session("s1").unwrap().unwrap();
        assert_eq!(s.frame_count, 2);
        assert_eq!(s.event_count, 3);
        assert_eq!(s.segment_count, 1);
        assert_eq!(s.document_count, 1);
        assert_eq!(s.redaction_count, 4);
        assert_eq!(s.apps, vec!["Numbers", "Mail", "1Password"]);
        assert_eq!(s.paused_reason_codes, vec!["DENY_LIST"]);
        let records = db.session_records("s1").unwrap().unwrap();
        assert_eq!(records.frames.len(), 2);
        assert_eq!(records.events[1].payload["title"], "x");
        assert_eq!(records.segments[0].ended_ms, 1800);
        assert_eq!(records.documents[0].text.as_deref(), Some("Betrag [IBAN]"));
        assert_eq!(records.redaction_counts["IBAN"], 3);
        assert_eq!(records.redaction_counts["CARD"], 1);
        assert_eq!(db.redaction_records_of("s1").unwrap().len(), 3);
        let one = db.frame(&records.frames[0].id).unwrap().unwrap();
        assert_eq!(one.ocr_text.as_deref(), Some("Rechnung [IBAN]"));
        let list = db.captures().unwrap();
        assert_eq!(list[0].apps, vec!["Numbers", "Mail", "1Password"]);
        assert_eq!(list[0].redaction_count, 4);
        assert_eq!(db.workspace_summary().unwrap().local_storage_bytes, 2000);
        assert_eq!(db.delete_frames_of("s1").unwrap(), 2);
        assert!(db.frames_of("s1").unwrap().is_empty());
        assert!(db.session_records("nope").unwrap().is_none());
    }

    #[test]
    fn discarded_sessions_leave_the_list() {
        let db = db();
        db.insert_capture_session(&session("s1")).unwrap();
        db.update_session_status("s1", SessionStatus::Discarded)
            .unwrap();
        assert!(db.captures().unwrap().is_empty());
    }

    #[test]
    fn capture_rows_are_strict_and_person_free() {
        for schema in [
            schemars::schema_for!(CaptureSessionRow),
            schemars::schema_for!(FrameRow),
            schemars::schema_for!(EventRow),
            schemars::schema_for!(TranscriptSegmentRow),
            schemars::schema_for!(DocumentRow),
            schemars::schema_for!(RedactionRecordRow),
            schemars::schema_for!(SessionRecords),
        ] {
            let text = serde_json::to_string(&schema).unwrap();
            assert!(text.contains("\"additionalProperties\":false"));
            for forbidden in ["user_id", "employee", "person", "seat_id", "score"] {
                assert!(!text.contains(forbidden), "{forbidden} in {text}");
            }
        }
    }
}
