//! Model fit: candidates, runs, per-model results and per-example answers. Subjects are
//! models and tasks, never people.

use cledion_schemas::SCHEMA_VERSION;
use rusqlite::{params, OptionalExtension as _};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{new_id, now_iso, Db, DbError};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct FitCandidateRow {
    pub id: String,
    pub name: String,
    /// `ollama`, `anthropic`, `open_ai`, `open_ai_compatible`.
    pub provider: String,
    pub params_b: Option<f64>,
    pub licence: Option<String>,
    pub hf_id: Option<String>,
    pub is_reference: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct FitRunRow {
    pub id: String,
    pub task_id: String,
    pub dataset_version_id: Option<String>,
    pub candidate_ids: Vec<String>,
    pub reference_model: Option<String>,
    pub seed: i64,
    pub prompt_sha: Option<String>,
    /// queued · running · done · failed · cancelled
    pub status: String,
    pub error_code: Option<String>,
    pub cost_cents: i64,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct FitResultRow {
    pub candidate_id: String,
    pub name: String,
    pub hf_id: Option<String>,
    pub licence: Option<String>,
    pub is_reference: bool,
    pub n: u32,
    pub score: f64,
    pub ci_low: Option<f64>,
    pub ci_high: Option<f64>,
    pub scorer: String,
    pub latency_p50_ms: Option<u64>,
    pub feasible: bool,
    pub failure_codes: Vec<String>,
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub cost_usd: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct FitAnswerRow {
    pub candidate_id: String,
    pub example_id: String,
    pub output: String,
    pub score: f64,
    pub latency_ms: Option<u64>,
    pub error_code: Option<String>,
}

const RUN_COLUMNS: &str = "id, task_id, dataset_version_id, candidate_ids, reference_model, seed, \
     prompt_sha, status, error_code, cost_cents, started_at, finished_at, created_at";

fn read_run(r: &rusqlite::Row<'_>) -> rusqlite::Result<(FitRunRow, String)> {
    Ok((
        FitRunRow {
            id: r.get(0)?,
            task_id: r.get(1)?,
            dataset_version_id: r.get(2)?,
            candidate_ids: Vec::new(),
            reference_model: r.get(4)?,
            seed: r.get(5)?,
            prompt_sha: r.get(6)?,
            status: r.get(7)?,
            error_code: r.get(8)?,
            cost_cents: r.get(9)?,
            started_at: r.get(10)?,
            finished_at: r.get(11)?,
            created_at: r.get(12)?,
        },
        r.get(3)?,
    ))
}

impl Db {
    /// Records (or refreshes) a candidate so results can point at it.
    pub fn upsert_fit_candidate(&self, c: &FitCandidateRow) -> Result<(), DbError> {
        self.conn().execute(
            "INSERT INTO model_candidate (id, schema_version, name, provider, params_b, licence, \
             hf_id, is_reference, enabled) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1) \
             ON CONFLICT(id) DO UPDATE SET name = excluded.name, provider = excluded.provider, \
             params_b = excluded.params_b, licence = excluded.licence, hf_id = excluded.hf_id, \
             is_reference = excluded.is_reference",
            params![
                c.id,
                SCHEMA_VERSION,
                c.name,
                c.provider,
                c.params_b,
                c.licence,
                c.hf_id,
                c.is_reference as i64
            ],
        )?;
        Ok(())
    }

    /// Starts a run (status `running`) and returns it.
    pub fn insert_fit_run(
        &self,
        task_id: &str,
        dataset_version_id: &str,
        candidate_ids: &[String],
        reference_model: Option<&str>,
        seed: i64,
        prompt_sha: &str,
    ) -> Result<FitRunRow, DbError> {
        let id = new_id();
        let now = now_iso();
        self.conn().execute(
            "INSERT INTO model_fit_run (id, schema_version, task_id, dataset_version_id, \
             candidate_ids, reference_model, seed, prompt_sha, status, started_at, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'running', ?9, ?9)",
            params![
                id,
                SCHEMA_VERSION,
                task_id,
                dataset_version_id,
                serde_json::to_string(candidate_ids)?,
                reference_model,
                seed,
                prompt_sha,
                now
            ],
        )?;
        self.fit_run(&id)?
            .ok_or(DbError::Sqlite(rusqlite::Error::QueryReturnedNoRows))
    }

    pub fn finish_fit_run(
        &self,
        id: &str,
        status: &str,
        error_code: Option<&str>,
        cost_cents: i64,
    ) -> Result<(), DbError> {
        self.conn().execute(
            "UPDATE model_fit_run SET status = ?2, error_code = ?3, cost_cents = ?4, \
             finished_at = ?5 WHERE id = ?1",
            params![id, status, error_code, cost_cents, now_iso()],
        )?;
        Ok(())
    }

    /// Runs still marked running that `alive` does not know: the app quit mid-run.
    pub fn interrupt_fit_runs(&self, alive: impl Fn(&str) -> bool) -> Result<u32, DbError> {
        let ids: Vec<String> = {
            let conn = self.conn();
            let mut stmt = conn.prepare("SELECT id FROM model_fit_run WHERE status = 'running'")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<_, _>>()?
        };
        let mut n = 0;
        for id in ids.iter().filter(|id| !alive(id)) {
            self.finish_fit_run(id, "failed", Some("INTERRUPTED"), 0)?;
            n += 1;
        }
        Ok(n)
    }

    pub fn fit_run(&self, id: &str) -> Result<Option<FitRunRow>, DbError> {
        let found = self
            .conn()
            .query_row(
                &format!("SELECT {RUN_COLUMNS} FROM model_fit_run WHERE id = ?1"),
                [id],
                read_run,
            )
            .optional()?;
        found
            .map(|(mut run, ids)| {
                run.candidate_ids = serde_json::from_str(&ids)?;
                Ok(run)
            })
            .transpose()
    }

    /// A task's runs, newest first.
    pub fn fit_runs(&self, task_id: &str, limit: u32) -> Result<Vec<FitRunRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {RUN_COLUMNS} FROM model_fit_run WHERE task_id = ?1 \
             ORDER BY created_at DESC, rowid DESC LIMIT ?2"
        ))?;
        let rows = stmt.query_map(params![task_id, limit], read_run)?;
        let mut out = Vec::new();
        for row in rows {
            let (mut run, ids) = row?;
            run.candidate_ids = serde_json::from_str(&ids)?;
            out.push(run);
        }
        Ok(out)
    }

    /// Stores one model's result and its answers together.
    pub fn insert_fit_result(
        &self,
        run_id: &str,
        r: &FitResultRow,
        answers: &[FitAnswerRow],
    ) -> Result<(), DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO model_fit_result (id, schema_version, run_id, candidate_id, n, score, \
             ci_low, ci_high, scorer, latency_p50_ms, feasible, failure_codes, input_tokens, \
             output_tokens, cost_usd) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                new_id(),
                SCHEMA_VERSION,
                run_id,
                r.candidate_id,
                r.n,
                r.score,
                r.ci_low,
                r.ci_high,
                r.scorer,
                r.latency_p50_ms.map(|v| v as i64),
                r.feasible as i64,
                serde_json::to_string(&r.failure_codes)?,
                r.input_tokens,
                r.output_tokens,
                r.cost_usd
            ],
        )?;
        for a in answers {
            tx.execute(
                "INSERT INTO model_fit_answer (id, schema_version, run_id, candidate_id, \
                 example_id, output, score, latency_ms, error_code) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    new_id(),
                    SCHEMA_VERSION,
                    run_id,
                    a.candidate_id,
                    a.example_id,
                    a.output,
                    a.score,
                    a.latency_ms.map(|v| v as i64),
                    a.error_code
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// A run's results, best first, references last.
    pub fn fit_results(&self, run_id: &str) -> Result<Vec<FitResultRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT r.candidate_id, COALESCE(c.name, r.candidate_id), c.hf_id, c.licence, \
             COALESCE(c.is_reference, 0), r.n, r.score, r.ci_low, r.ci_high, r.scorer, \
             r.latency_p50_ms, r.feasible, r.failure_codes, r.input_tokens, r.output_tokens, \
             r.cost_usd \
             FROM model_fit_result r LEFT JOIN model_candidate c ON c.id = r.candidate_id \
             WHERE r.run_id = ?1 \
             ORDER BY COALESCE(c.is_reference, 0), r.feasible DESC, r.score DESC, r.rowid",
        )?;
        let rows = stmt.query_map([run_id], |r| {
            let codes: String = r.get(12)?;
            Ok((
                FitResultRow {
                    candidate_id: r.get(0)?,
                    name: r.get(1)?,
                    hf_id: r.get(2)?,
                    licence: r.get(3)?,
                    is_reference: r.get::<_, i64>(4)? != 0,
                    n: r.get(5)?,
                    score: r.get(6)?,
                    ci_low: r.get(7)?,
                    ci_high: r.get(8)?,
                    scorer: r.get(9)?,
                    latency_p50_ms: r.get::<_, Option<i64>>(10)?.map(|v| v as u64),
                    feasible: r.get::<_, i64>(11)? != 0,
                    failure_codes: Vec::new(),
                    input_tokens: r.get(13)?,
                    output_tokens: r.get(14)?,
                    cost_usd: r.get(15)?,
                },
                codes,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (mut res, codes) = row?;
            res.failure_codes = serde_json::from_str(&codes)?;
            out.push(res);
        }
        Ok(out)
    }

    pub fn fit_answers(&self, run_id: &str) -> Result<Vec<FitAnswerRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT candidate_id, example_id, output, score, latency_ms, error_code \
             FROM model_fit_answer WHERE run_id = ?1 ORDER BY rowid",
        )?;
        let rows = stmt.query_map([run_id], |r| {
            Ok(FitAnswerRow {
                candidate_id: r.get(0)?,
                example_id: r.get(1)?,
                output: r.get(2)?,
                score: r.get(3)?,
                latency_ms: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
                error_code: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0f0e0d0c0b0a09080706050403020100ffeeddccbbaa99887766554433221100";

    #[test]
    fn runs_results_and_answers_round_trip() {
        let db = Db::open_in_memory(KEY).unwrap();
        let task = db.create_task("Invoice intake", None).unwrap();
        db.upsert_fit_candidate(&FitCandidateRow {
            id: "qwen3.5-4b".into(),
            name: "Qwen3.5 4B".into(),
            provider: "ollama".into(),
            params_b: Some(4.0),
            licence: Some("Apache-2.0".into()),
            hf_id: Some("Qwen/Qwen3.5-4B".into()),
            is_reference: false,
        })
        .unwrap();
        let ds = db.dataset_for_task(&task).unwrap();
        let v = db
            .insert_dataset_version(&ds.id, &[], |_, _, _| Ok("{}".into()))
            .unwrap();
        let run = db
            .insert_fit_run(&task, &v.id, &["qwen3.5-4b".into()], None, 7, "sha")
            .unwrap();
        assert_eq!(run.status, "running");
        let result = FitResultRow {
            candidate_id: "qwen3.5-4b".into(),
            name: String::new(),
            hf_id: None,
            licence: None,
            is_reference: false,
            n: 2,
            score: 0.75,
            ci_low: Some(0.5),
            ci_high: Some(1.0),
            scorer: "fields".into(),
            latency_p50_ms: Some(120),
            feasible: true,
            failure_codes: vec!["decode".into()],
            input_tokens: 10,
            output_tokens: 4,
            cost_usd: None,
        };
        let answer = FitAnswerRow {
            candidate_id: "qwen3.5-4b".into(),
            example_id: "ex1".into(),
            output: "{\"net\":1}".into(),
            score: 1.0,
            latency_ms: Some(120),
            error_code: None,
        };
        db.insert_fit_result(&run.id, &result, std::slice::from_ref(&answer))
            .unwrap();
        let got = db.fit_results(&run.id).unwrap();
        assert_eq!(got[0].name, "Qwen3.5 4B");
        assert_eq!(got[0].failure_codes, vec!["decode".to_string()]);
        assert_eq!(db.fit_answers(&run.id).unwrap(), vec![answer]);
        assert_eq!(db.interrupt_fit_runs(|_| true).unwrap(), 0);
        assert_eq!(db.interrupt_fit_runs(|_| false).unwrap(), 1);
        let after = db.fit_run(&run.id).unwrap().unwrap();
        assert_eq!(after.status, "failed");
        assert_eq!(after.error_code.as_deref(), Some("INTERRUPTED"));
        assert_eq!(db.fit_runs(&task, 5).unwrap().len(), 1);
        let best = db
            .tasks()
            .unwrap()
            .into_iter()
            .find(|t| t.id == task)
            .unwrap()
            .best_fit;
        assert_eq!(best.map(|b| b.model_id), Some("qwen3.5-4b".to_string()));
    }
}
