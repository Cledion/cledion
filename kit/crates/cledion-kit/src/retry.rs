//! A write, rename or delete Windows refuses for a moment, retried.
//!
//! A scanner such as Microsoft Defender opens a file just written to look at it, and while it
//! holds the file Windows refuses to rename, link or delete it: access denied (OS error 5) or a
//! sharing violation (32). The scan ends within moments, so those two are retried, a little
//! longer apart each time, for about five seconds in all ([`BUDGET`]): a scan under load, as in a
//! full test suite on a runner with Defender on, holds a file longer than a scan of one file
//! alone. Every other error, and every error on other systems, is given back at once.
//!
//! Retries nested in one operation share its five seconds: a write made again whole, whose every
//! try removes its temporary file with retries of their own, waits about five seconds in all, not
//! five for each removal.

use std::cell::Cell;
use std::io;
use std::time::Duration;

/// How long the retries may wait in all: about five seconds, then the error is given back.
const BUDGET: Duration = Duration::from_millis(5_000);
/// The first wait, doubled after each try up to [`LONGEST`].
const FIRST: Duration = Duration::from_millis(10);
const LONGEST: Duration = Duration::from_millis(400);

/// When an operation is tried again, and how the time between two tries passes.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    /// Whether an error is a refusal of a moment, worth another try.
    pub held: fn(&io::Error) -> bool,
    /// The wait between two tries.
    pub wait: fn(Duration),
}

impl Rule {
    /// The system's: Windows' 5 and 32, waited for with a real sleep.
    pub const SYSTEM: Rule = Rule {
        held: transient,
        wait: std::thread::sleep,
    };

    /// Runs `op` until it succeeds, fails with an error this rule does not hold, or about
    /// [`BUDGET`] of waits have passed.
    pub fn retried<T>(self, op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        retried_with(op, self.held, self.wait)
    }
}

/// Windows' access denied (5) and sharing violation (32), what a file held by another program
/// gives.
fn windows_transient(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(5 | 32))
}

/// Whether `e` is worth a retry here: only on Windows, only those two.
pub fn transient(e: &io::Error) -> bool {
    cfg!(windows) && windows_transient(e)
}

/// Runs `op` (a rename or a delete) until it succeeds, fails with an error that is not
/// [`transient`], or about five seconds of waits have passed.
pub fn retried<T>(op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    Rule::SYSTEM.retried(op)
}

thread_local! {
    /// The waits of the outermost retry running on this thread, which every retry nested in it
    /// adds to: `None` when none runs.
    static WAITED: Cell<Option<Duration>> = const { Cell::new(None) };
}

/// The outermost retry of a thread: it starts the waits its nested retries share, and ends them
/// when it returns (or unwinds).
struct Outermost(bool);

impl Outermost {
    fn begin() -> Outermost {
        let first = WAITED.with(|w| w.get().is_none());
        if first {
            WAITED.with(|w| w.set(Some(Duration::ZERO)));
        }
        Outermost(first)
    }
}

impl Drop for Outermost {
    fn drop(&mut self) {
        if self.0 {
            WAITED.with(|w| w.set(None));
        }
    }
}

/// The waits so far of the operation this thread runs.
fn waited() -> Duration {
    WAITED.with(|w| w.get().unwrap_or_default())
}

/// [`retried`] with its rule and its wait given, so a test can inject both.
fn retried_with<T>(
    mut op: impl FnMut() -> io::Result<T>,
    transient: impl Fn(&io::Error) -> bool,
    mut wait: impl FnMut(Duration),
) -> io::Result<T> {
    let _outermost = Outermost::begin();
    let mut next = FIRST;
    loop {
        match op() {
            Err(e) if transient(&e) && waited() < BUDGET => {
                wait(next);
                WAITED.with(|w| w.set(Some(w.get().unwrap_or_default() + next)));
                next = (next * 2).min(LONGEST);
            }
            done => return done,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io;
    use std::time::Duration;

    /// A rename that fails as Windows fails one while a scanner holds the new file (a sharing
    /// violation, then access denied), then succeeds.
    #[test]
    fn a_rename_a_scanner_holds_is_retried_until_it_succeeds() {
        let tries = Cell::new(0);
        let waited = Cell::new(Duration::ZERO);
        let renamed = retried_with(
            || {
                tries.set(tries.get() + 1);
                match tries.get() {
                    1 => Err(io::Error::from_raw_os_error(32)),
                    2 => Err(io::Error::from_raw_os_error(5)),
                    _ => Ok("renamed"),
                }
            },
            windows_transient,
            |d| waited.set(waited.get() + d),
        );
        assert_eq!(renamed.unwrap(), "renamed");
        assert_eq!(tries.get(), 3);
        assert!(
            waited.get() > Duration::ZERO && waited.get() < Duration::from_millis(100),
            "{:?}",
            waited.get()
        );
    }

    /// A scan under load (a full test suite on a Windows runner with Defender on) holds a file
    /// longer than a scan of one file alone: a held file is waited for five seconds, not two.
    #[test]
    fn another_error_is_not_retried_and_a_held_file_is_given_up_after_about_five_seconds() {
        let tries = Cell::new(0);
        let gone = retried_with(
            || {
                tries.set(tries.get() + 1);
                Err::<(), _>(io::Error::from(io::ErrorKind::NotFound))
            },
            windows_transient,
            |_| {},
        );
        assert_eq!(gone.unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(tries.get(), 1);

        let waited = Cell::new(Duration::ZERO);
        let held = retried_with(
            || Err::<(), _>(io::Error::from_raw_os_error(32)),
            windows_transient,
            |d| waited.set(waited.get() + d),
        );
        assert_eq!(held.unwrap_err().raw_os_error(), Some(32));
        let w = waited.get();
        assert!(
            w >= Duration::from_millis(4_500) && w <= Duration::from_millis(5_500),
            "{w:?}"
        );
    }

    /// Retries nested in one operation (a write made again whole, each try removing its temporary
    /// file with retries of its own) wait about five seconds in all, not five seconds each.
    #[test]
    fn retries_nested_in_one_operation_wait_about_five_seconds_in_all() {
        let waited = Cell::new(Duration::ZERO);
        let tries = Cell::new(0u32);
        let add = |d| waited.set(waited.get() + d);
        let held = retried_with(
            || {
                tries.set(tries.get() + 1);
                let removed = retried_with(
                    || Err::<(), _>(io::Error::from_raw_os_error(32)),
                    windows_transient,
                    add,
                );
                assert!(removed.is_err());
                Err::<(), _>(io::Error::from_raw_os_error(32))
            },
            windows_transient,
            add,
        );
        assert_eq!(held.unwrap_err().raw_os_error(), Some(32));
        let w = waited.get();
        assert!(
            w <= Duration::from_millis(5_500),
            "{w:?} of waits over {} tries",
            tries.get()
        );
        // Once the operation is over, the next has its own five seconds.
        waited.set(Duration::ZERO);
        let alone = retried_with(
            || Err::<(), _>(io::Error::from_raw_os_error(32)),
            windows_transient,
            add,
        );
        assert!(alone.is_err());
        assert!(
            waited.get() >= Duration::from_millis(4_500),
            "{:?}",
            waited.get()
        );
    }

    #[test]
    fn only_windows_retries() {
        // Elsewhere 5 and 32 are other errors (EIO and EPIPE on Linux): never retried.
        assert_eq!(transient(&io::Error::from_raw_os_error(32)), cfg!(windows));
        assert_eq!(transient(&io::Error::from_raw_os_error(5)), cfg!(windows));
        assert!(!transient(&io::Error::from(io::ErrorKind::NotFound)));
    }

    /// A file held open with no sharing, as a scanner holds one, for 300 ms: the rename over it
    /// waits, then replaces it.
    #[cfg(windows)]
    #[test]
    fn a_file_held_open_briefly_is_replaced_once_it_is_let_go() {
        use std::os::windows::fs::OpenOptionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("held.json");
        std::fs::write(&target, b"old").unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&target)
            .unwrap();
        let let_go = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        let temp = tmp.path().join("held.json.tmp");
        std::fs::write(&temp, b"new").unwrap();
        retried(|| std::fs::rename(&temp, &target)).unwrap();
        let_go.join().unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
    }
}
