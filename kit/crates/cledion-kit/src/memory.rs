//! The memory free for a read, for its pre-check: a read of files whose estimate is over it is
//! refused before it reads. `None` where the system does not say: nothing is refused.

/// The memory free now, in bytes: Linux's `MemAvailable`, Windows' available physical memory.
/// Elsewhere (macOS) `None`, and the README's rule, up to about 20 KB a call, is the guide.
pub fn available() -> Option<u64> {
    available_here()
}

#[cfg(target_os = "linux")]
fn available_here() -> Option<u64> {
    let info = std::fs::read_to_string("/proc/meminfo").ok()?;
    mem_available(&info)
}

/// `MemAvailable` in `/proc/meminfo`'s text, in bytes.
#[cfg(any(target_os = "linux", test))]
fn mem_available(info: &str) -> Option<u64> {
    let line = info.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kb: u64 = line
        .trim_start_matches("MemAvailable:")
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()?;
    kb.checked_mul(1024)
}

#[cfg(windows)]
fn available_here() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    // SAFETY: a zeroed MEMORYSTATUSEX is a valid value of it (integers only).
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = u32::try_from(std::mem::size_of::<MEMORYSTATUSEX>()).ok()?;
    // SAFETY: `status` is a MEMORYSTATUSEX with its length set, as the call asks.
    let done = unsafe { GlobalMemoryStatusEx(&mut status) };
    (done != 0).then_some(status.ullAvailPhys)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn available_here() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_says_its_available_memory_in_kilobytes() {
        let info = "MemTotal:       65000000 kB\nMemFree:  1000 kB\nMemAvailable:   61340000 kB\n";
        assert_eq!(mem_available(info), Some(61_340_000 * 1024));
        assert_eq!(mem_available("MemTotal: 1 kB\n"), None);
    }
}
