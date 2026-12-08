//! Fictional demo data for development and tests. Names are made-up suppliers and files, never
//! real customers and never people.

use crate::*;

fn v() -> String {
    SCHEMA_VERSION.to_string()
}

pub fn workspace_summary() -> WorkspaceSummary {
    WorkspaceSummary {
        schema_version: v(),
        workspace_name: "Exampla GmbH".into(),
        plan: Plan::Basic,
        member_count: 3,
        tasks_taught: 4,
        captures_this_month: 37,
        examples_ready: 312,
        examples_needed: 40,
        local_storage_bytes: 1_874_000_000,
        setup: SetupProgress {
            signed_in: true,
            permissions_granted: true,
            model_available: true,
            first_task_recorded: false,
            team_invited: false,
        },
    }
}

pub fn captures() -> Vec<CaptureSummary> {
    let c = |id: &str, task: &str, at: &str, dur: u32, steps: u32, apps: &[&str], status, red| {
        CaptureSummary {
            schema_version: v(),
            id: id.into(),
            task_title: task.into(),
            started_at: at.into(),
            duration_seconds: dur,
            step_count: steps,
            apps: apps.iter().map(|s| s.to_string()).collect(),
            status,
            redaction_count: red,
        }
    };
    vec![
        c(
            "cap_01jdq8",
            "Invoice intake",
            "2026-11-28T09:12:00Z",
            134,
            12,
            &["Numbers", "Mail"],
            RedactionStatus::Redacting,
            3,
        ),
        c(
            "cap_01jdq7",
            "Invoice intake",
            "2026-11-28T08:03:00Z",
            100,
            9,
            &["Numbers"],
            RedactionStatus::Approved,
            1,
        ),
        c(
            "cap_01jdp9",
            "Ticket triage",
            "2026-11-27T16:22:00Z",
            291,
            21,
            &["Safari", "Finder", "Preview"],
            RedactionStatus::AwaitingReview,
            0,
        ),
        c(
            "cap_01jdp4",
            "Ticket triage",
            "2026-11-27T11:40:00Z",
            212,
            17,
            &["Safari", "Preview"],
            RedactionStatus::Redacted,
            2,
        ),
        c(
            "cap_01jdn1",
            "Supplier onboarding",
            "2026-11-25T14:05:00Z",
            388,
            26,
            &["Mail", "Numbers", "Safari"],
            RedactionStatus::NeedsAttention,
            5,
        ),
    ]
}

pub fn tasks() -> Vec<TaskSummary> {
    vec![
        TaskSummary {
            schema_version: v(),
            id: "task_invoice_intake".into(),
            title: "Invoice intake".into(),
            status: TaskStatus::Reviewed,
            step_count: 12,
            decision_count: 2,
            capture_count: 8,
            example_count: 112,
            best_fit: Some(ModelFit {
                model_id: "qwen3.5:4b".into(),
                score: 0.84,
                n: 22,
            }),
        },
        TaskSummary {
            schema_version: v(),
            id: "task_ticket_triage".into(),
            title: "Ticket triage".into(),
            status: TaskStatus::Draft,
            step_count: 21,
            decision_count: 4,
            capture_count: 3,
            example_count: 40,
            best_fit: None,
        },
        TaskSummary {
            schema_version: v(),
            id: "task_supplier_onboarding".into(),
            title: "Supplier onboarding".into(),
            status: TaskStatus::Draft,
            step_count: 26,
            decision_count: 5,
            capture_count: 1,
            example_count: 0,
            best_fit: None,
        },
    ]
}
