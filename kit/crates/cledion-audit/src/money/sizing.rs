//! How many GPUs a goal needs (W, N, G and batch GPU-hours).
//! Every count is checked: one that overflows or passes [`MAX_COPIES`] is `None`, never wrapped.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// W, in seconds: time to first token + output tokens ÷ decode tokens a second.
pub fn hold_seconds(ttft_ms: f64, output_tokens: f64, decode_tokens_per_s: f64) -> f64 {
    ttft_ms / 1000.0 + output_tokens / decode_tokens_per_s
}

/// The most model copies a sizing may give.
pub const MAX_COPIES: u32 = 100_000;

/// Rounds up, except that a value within 1e-9 of a whole number is that number, so that
/// 26 ÷ 13 = 2.0000000000000004 stays 2 GPUs; `None` past [`MAX_COPIES`] or when not finite.
pub fn ceil_whole(x: f64) -> Option<u32> {
    let r = x.round();
    let whole = if (x - r).abs() < 1e-9 { r } else { x.ceil() };
    (whole.is_finite() && whole <= f64::from(MAX_COPIES)).then(|| whole.max(0.0) as u32)
}

/// One process's traffic as the sizing sees it.
pub struct Traffic<'a> {
    pub hold_seconds: f64,
    pub rate: Rate<'a>,
}

#[derive(Clone, Copy)]
pub enum Rate<'a> {
    /// The same peak rate in every minute.
    Peak(f64),
    /// Requests in each minute, from `start_minute` on.
    PerMinute {
        start_minute: i64,
        requests: &'a [u32],
    },
}

/// N: requests in flight at the deployment's peak. Little's law per process (rate × W), summed
/// minute by minute over the processes, and the busiest minute taken; a process known only by
/// its peak counts that peak in every minute. `None` for a hold time that is not finite: a minute
/// of no requests would make it NaN, which the busiest minute would skip.
pub fn in_flight_peak(traffic: &[Traffic<'_>]) -> Option<f64> {
    let mut constant = 0.0;
    let mut minutes: BTreeMap<i64, f64> = BTreeMap::new();
    for t in traffic {
        if !t.hold_seconds.is_finite() {
            return None;
        }
        match t.rate {
            Rate::Peak(rps) => constant += rps * t.hold_seconds,
            Rate::PerMinute {
                start_minute,
                requests,
            } => {
                for (i, n) in requests.iter().enumerate() {
                    let minute = start_minute.checked_add(i64::try_from(i).ok()?)?;
                    *minutes.entry(minute).or_insert(0.0) += f64::from(*n) / 60.0 * t.hold_seconds;
                }
            }
        }
    }
    Some(constant + minutes.values().copied().fold(0.0, f64::max))
}

/// The always-on GPUs of one deployment in one case.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OnlineSizing {
    /// N, requests in flight at the busiest minute.
    pub in_flight_peak: f64,
    /// c* of one model copy in this case (the measured or estimated c* × the case's factor).
    pub concurrency_per_copy: f64,
    /// Model copies, spare included.
    pub copies: u32,
    pub spare: bool,
    pub gpus: u32,
    pub gpu_hours_month: f64,
    /// Sized on a c* that is only a lower bound: at most this many.
    pub upper_bound: bool,
}

/// G = ceil(N × headroom ÷ c*), at least one copy, plus one spare copy when asked; the spare
/// counts toward [`MAX_COPIES`]. A c* of 0 never reaches here: that candidate does not fit and is
/// left out before sizing.
pub fn online(
    in_flight_peak: f64,
    concurrency_per_copy: f64,
    headroom: f64,
    spare: bool,
    gpus_per_copy: u32,
    hours_a_month: f64,
    upper_bound: bool,
) -> Option<OnlineSizing> {
    let copies = ceil_whole(in_flight_peak * headroom / concurrency_per_copy)?
        .max(1)
        .checked_add(u32::from(spare))
        .filter(|n| *n <= MAX_COPIES)?;
    let gpus = copies.checked_mul(gpus_per_copy)?;
    Some(OnlineSizing {
        in_flight_peak,
        concurrency_per_copy,
        copies,
        spare,
        gpus,
        gpu_hours_month: f64::from(gpus) * hours_a_month,
        upper_bound,
    })
}

/// A batch process in one case: GPUs started per run and stopped after it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BatchSizing {
    pub tokens_month: f64,
    /// Input and output tokens a second of one model copy in this case.
    pub tokens_per_s_per_copy: f64,
    /// Copy-hours one run takes.
    pub copy_hours_per_run: f64,
    pub deadline_hours: f64,
    /// Copies run side by side so that one run, with headroom, ends by the deadline.
    pub copies: u32,
    pub hours_per_run: f64,
    pub gpus: u32,
    pub gpu_hours_month: f64,
}

/// GPU-hours = total tokens ÷ throughput; copies = ceil(copy-hours per run × headroom ÷
/// deadline). Running copies side by side shortens a run but not the GPU-hours billed.
pub fn batch(
    tokens_month: f64,
    runs_per_month: f64,
    deadline_hours: f64,
    tokens_per_s_per_copy: f64,
    headroom: f64,
    gpus_per_copy: u32,
) -> Option<BatchSizing> {
    // Divided one at a time: a huge rate times 3,600 would be infinite, and the hours 0.
    let copy_hours_month = tokens_month / tokens_per_s_per_copy / 3600.0;
    let copy_hours_per_run = copy_hours_month / runs_per_month;
    let copies = ceil_whole(copy_hours_per_run * headroom / deadline_hours)?.max(1);
    Some(BatchSizing {
        tokens_month,
        tokens_per_s_per_copy,
        copy_hours_per_run,
        deadline_hours,
        copies,
        hours_per_run: copy_hours_per_run / f64::from(copies),
        gpus: copies.checked_mul(gpus_per_copy)?,
        gpu_hours_month: copy_hours_month * f64::from(gpus_per_copy),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_numbers_do_not_round_up_from_float_noise() {
        assert_eq!(ceil_whole(26.0 / 13.0), Some(2));
        assert_eq!(ceil_whole(0.1 + 0.2 + 2.7), Some(3));
        assert_eq!(ceil_whole(2.01), Some(3));
        assert_eq!(ceil_whole(0.0), Some(0));
    }

    #[test]
    fn spare_copy_at_high_uptime() {
        // N = 20, headroom 1.3, c* = 24: 26 ÷ 24 = 1.083 → 2 copies; a spare makes 3.
        let s = online(20.0, 24.0, 1.3, false, 1, 730.0, false).unwrap();
        assert_eq!((s.copies, s.gpus), (2, 2));
        let s = online(20.0, 24.0, 1.3, true, 1, 730.0, false).unwrap();
        assert_eq!((s.copies, s.gpus), (3, 3));
        assert_eq!(s.gpu_hours_month, 3.0 * 730.0);
        // A copy of two GPUs doubles the GPUs, not the copies.
        let s = online(20.0, 24.0, 1.3, true, 2, 730.0, false).unwrap();
        assert_eq!((s.copies, s.gpus), (3, 6));
        // No traffic still keeps one copy up.
        assert_eq!(
            online(0.0, 24.0, 1.3, false, 1, 730.0, false)
                .unwrap()
                .copies,
            1
        );
    }

    fn series(start_minute: i64, requests: &[u32], hold_seconds: f64) -> Traffic<'_> {
        Traffic {
            hold_seconds,
            rate: Rate::PerMinute {
                start_minute,
                requests,
            },
        }
    }

    #[test]
    fn sharing_processes_are_sized_on_their_combined_busiest_minute() {
        // A peaks at minute 0 (120/min = 2 rps), B at minute 1 (180/min = 3 rps), W = 2 s each.
        // Summing each one's peak would give 2 × 2 + 3 × 2 = 10 in flight; minute by minute the
        // busiest is minute 1: (30 + 180) / 60 × 2 = 7.
        let a = [120, 30, 60];
        let b = [60, 180, 0];
        let n = in_flight_peak(&[series(100, &a, 2.0), series(100, &b, 2.0)]).unwrap();
        assert!((n - 7.0).abs() < 1e-12);
        // B one minute later lines its peak up with A's minute 2: (60 + 180) / 60 × 2 = 8.
        let n = in_flight_peak(&[series(100, &a, 2.0), series(101, &b, 2.0)]).unwrap();
        assert!((n - 8.0).abs() < 1e-12);
        // A process known only by its peak adds it to every minute: 7 + 0.5 × 4 = 9.
        let peak = Traffic {
            hold_seconds: 4.0,
            rate: Rate::Peak(0.5),
        };
        let n = in_flight_peak(&[series(100, &a, 2.0), series(100, &b, 2.0), peak]).unwrap();
        assert!((n - 9.0).abs() < 1e-12);
    }

    #[test]
    fn batch_work_is_sized_against_its_deadline() {
        // 300M tokens a month in 30 runs = 10M tokens a run; at 2,000 tokens a second one copy
        // takes 10M ÷ 2,000 ÷ 3,600 = 1.3889 h a run. Deadline 1 h: 1.3889 × 1.3 = 1.8056 → 2
        // copies, each run lasting 0.6944 h. GPU-hours a month: 300M ÷ 2,000 ÷ 3,600 = 41.667.
        let b = batch(300e6, 30.0, 1.0, 2_000.0, 1.3, 1).unwrap();
        assert_eq!(b.copies, 2);
        assert!((b.copy_hours_per_run - 10e6 / 2_000.0 / 3_600.0).abs() < 1e-12);
        assert!((b.hours_per_run - 10e6 / 2_000.0 / 3_600.0 / 2.0).abs() < 1e-12);
        assert!((b.gpu_hours_month - 300e6 / 2_000.0 / 3_600.0).abs() < 1e-9);
        assert!(b.hours_per_run * 1.3 <= b.deadline_hours);
        // A loose deadline needs one copy; the GPU-hours stay the same.
        let loose = batch(300e6, 30.0, 8.0, 2_000.0, 1.3, 1).unwrap();
        assert_eq!(loose.copies, 1);
        assert_eq!(loose.gpu_hours_month, b.gpu_hours_month);
    }

    #[test]
    fn a_count_that_overflows_or_passes_the_cap_is_none_never_wrapped() {
        assert_eq!(ceil_whole(f64::NAN), None);
        assert_eq!(ceil_whole(f64::INFINITY), None);
        assert_eq!(ceil_whole(1e12), None);
        assert_eq!(ceil_whole(f64::from(MAX_COPIES)), Some(MAX_COPIES));
        // 2 copies of 2^31 GPUs is 2^32: refused, not 0 GPUs.
        assert_eq!(online(4.0, 2.0, 1.0, false, 1 << 31, 730.0, false), None);
        assert_eq!(
            online(4.0, 2.0, 1.0, false, 1 << 30, 730.0, false)
                .unwrap()
                .gpus,
            1 << 31
        );
        assert_eq!(online(1e12, 24.0, 1.3, true, 1, 730.0, false), None);
        assert_eq!(batch(300e6, 30.0, 0.25, 2_000.0, 1.3, u32::MAX), None);
        // A huge but finite rate gives a sliver of a GPU-hour, never 0 from an infinite product.
        let fast = batch(300e6, 30.0, 2.0, 2e306, 1.3, 1).unwrap();
        assert!(fast.gpu_hours_month > 0.0 && fast.gpu_hours_month.is_finite());
        // A series whose later minutes pass i64::MAX is refused; one minute at i64::MAX is not.
        assert_eq!(in_flight_peak(&[series(i64::MAX, &[60, 60], 1.0)]), None);
        assert_eq!(in_flight_peak(&[series(i64::MAX, &[60], 1.0)]), Some(1.0));
    }

    /// A hold time that is not finite is refused before the sum: 0 requests × ∞ is NaN, which
    /// `f64::max` skipped, so the minute counted 0 in flight. Minutes of
    /// no requests stay valid when the hold time is finite.
    #[test]
    fn a_hold_time_that_is_not_finite_is_refused_before_the_sum() {
        let w = hold_seconds(500.0, 300.0, 1e-308);
        assert!(w.is_infinite());
        assert_eq!(in_flight_peak(&[series(0, &[0, 0], w)]), None);
        assert_eq!(
            in_flight_peak(&[series(0, &[0, 60], 2.0), series(0, &[0], f64::NAN)]),
            None
        );
        let peak = Traffic {
            hold_seconds: w,
            rate: Rate::Peak(0.0),
        };
        assert_eq!(in_flight_peak(&[peak]), None);
        assert_eq!(in_flight_peak(&[series(0, &[0, 0], 2.0)]), Some(0.0));
    }

    /// The cap counts the spare: 100,000 copies and a spare are 100,001, refused.
    #[test]
    fn the_copy_cap_counts_the_spare() {
        let copies =
            |n: f64, spare: bool| online(n, 1.0, 1.0, spare, 1, 730.0, false).map(|s| s.copies);
        assert_eq!(copies(100_000.0, false), Some(MAX_COPIES));
        assert_eq!(copies(99_999.0, true), Some(MAX_COPIES));
        assert_eq!(copies(100_000.0, true), None);
    }
}
