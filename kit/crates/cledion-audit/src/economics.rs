//! Is it cheaper? The cost formulas:
//!
//! - API cost per month = requests a day × 30 × cost per request (here: what the traces
//!   recorded, or the list price where they recorded none);
//! - self-hosted cost per month = GPUs × hourly price × 730, × 2 with a standby copy, shared
//!   between the processes on those GPUs, plus operations;
//! - break-even requests a day = self-hosted cost per month ÷ (30 × API cost per request);
//! - payback = one-time cost ÷ monthly saving.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::verdict::Hosting;

pub const HOURS_A_MONTH: f64 = 730.0;
pub const DAYS_A_MONTH: f64 = 30.0;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct Economics {
    pub requests_per_day: f64,
    pub api_usd_month: f64,
    pub api_usd_per_request: f64,
    pub self_hosted_usd_month: f64,
    /// API minus self-hosted; negative when self-hosting costs more.
    pub saving_usd_month: f64,
    pub break_even_requests_per_day: f64,
    /// Months to earn back the one-time cost; `None` when there is nothing to earn back or no
    /// saving to earn it with.
    pub payback_months: Option<f64>,
    pub one_time_usd: f64,
}

pub fn self_hosted_usd_month(h: &Hosting) -> f64 {
    let standby = if h.standby { 2.0 } else { 1.0 };
    f64::from(h.gpus) * h.hourly_usd * HOURS_A_MONTH * standby / f64::from(h.processes_sharing)
        + h.operations_usd_month
}

/// `None` when the process has no traffic or no known cost to compare with.
pub fn economics(
    requests_per_day: f64,
    api_usd_month: Option<f64>,
    hosting: &Hosting,
    one_time_usd: f64,
) -> Option<Economics> {
    let api = api_usd_month.filter(|c| c.is_finite() && *c > 0.0)?;
    if !(requests_per_day.is_finite() && requests_per_day > 0.0) {
        return None;
    }
    let per_request = api / (DAYS_A_MONTH * requests_per_day);
    let hosted = self_hosted_usd_month(hosting);
    let saving = api - hosted;
    Some(Economics {
        requests_per_day,
        api_usd_month: api,
        api_usd_per_request: per_request,
        self_hosted_usd_month: hosted,
        saving_usd_month: saving,
        break_even_requests_per_day: hosted / (DAYS_A_MONTH * per_request),
        payback_months: (one_time_usd > 0.0 && saving > 0.0).then(|| one_time_usd / saving),
        one_time_usd,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l4(hourly: f64) -> Hosting {
        Hosting {
            gpu: "L4".into(),
            gpus: 1,
            hourly_usd: hourly,
            standby: false,
            processes_sharing: 1,
            operations_usd_month: 0.0,
            region: None,
        }
    }

    /// The worked example: 10,000 requests a day, 3,000 tokens in and 300 out, on Claude Sonnet
    /// 5.5 ($2 and $10 per million) is $2,700 a month; a 4B on one L4 is $623 a month. It saves
    /// $2,077 and breaks even at about 2,300 requests a day.
    #[test]
    fn worked_example() {
        let per_request: f64 = (3_000.0 * 2.0 + 300.0 * 10.0) / 1e6;
        let api = 10_000.0 * 30.0 * per_request;
        assert!((api - 2_700.0).abs() < 1e-6);
        let e = economics(10_000.0, Some(api), &l4(623.0 / 730.0), 900.0).unwrap();
        assert!((e.self_hosted_usd_month - 623.0).abs() < 1e-6);
        assert!((e.saving_usd_month - 2_077.0).abs() < 1e-6);
        assert_eq!(e.break_even_requests_per_day.round(), 2_307.0);
        // $900 of training pays back in under half a month.
        assert!((e.payback_months.unwrap() - 900.0 / 2_077.0).abs() < 1e-9);
    }

    #[test]
    fn standby_sharing_and_operations() {
        let mut h = l4(1.0);
        h.standby = true;
        h.processes_sharing = 9;
        h.operations_usd_month = 10.0;
        assert!((self_hosted_usd_month(&h) - (730.0 * 2.0 / 9.0 + 10.0)).abs() < 1e-9);
    }

    #[test]
    fn a_cheap_api_costs_more_to_replace() {
        // Haiku-class: $135 a month at 10,000 a day; one L4 alone costs more.
        let e = economics(10_000.0, Some(135.0), &l4(623.0 / 730.0), 900.0).unwrap();
        assert!(e.saving_usd_month < 0.0);
        assert!(e.payback_months.is_none());
        assert_eq!((e.break_even_requests_per_day / 1_000.0).round(), 46.0);
        assert!(economics(0.0, Some(1.0), &l4(1.0), 0.0).is_none());
        assert!(economics(1.0, None, &l4(1.0), 0.0).is_none());
    }
}
