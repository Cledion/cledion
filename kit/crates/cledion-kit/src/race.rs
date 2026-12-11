//! A folder swapped for a link to an outside folder and back, over and over, while a site runs:
//! the race a check-then-use site loses. The outside folder is the test's own; the swapping
//! thread ends when the race is dropped. On Windows, where a link to a folder takes a privilege,
//! only the folder moved aside and back is raced ([`Swapping::aside`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const CANARY: &[u8] = b"outside the audit";

/// What was planted outside: a file holding [`CANARY`], an empty folder, or a folder holding a
/// `canary` file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Planted {
    File,
    EmptyDir,
    Dir,
}

/// A condition on the real folder's path that starts one swap.
type When = Box<dyn FnMut(&Path) -> bool + Send>;

/// How the swapping thread swaps. Each wait and hold is drawn from a fixed seeded sequence
/// between its two bounds, so a run's timing varies the same way every time.
pub struct Swapping {
    /// The folder is swapped for a link; without one it is only moved aside and back.
    link: bool,
    /// How long the real folder stays in place before a swap (after `when` holds, with one).
    wait: (Duration, Duration),
    /// How long the link (or the gap) stays.
    hold: (Duration, Duration),
    when: Option<When>,
}

impl Swapping {
    /// Over and over, with the link and the real folder each in place up to 200 µs.
    pub fn links() -> Swapping {
        let most = Duration::from_micros(200);
        Swapping {
            link: true,
            wait: (Duration::ZERO, most),
            hold: (Duration::ZERO, most),
            when: None,
        }
    }

    /// Over and over, the folder moved aside and back with no link, each way up to `most`.
    pub fn aside(most: Duration) -> Swapping {
        Swapping {
            link: false,
            wait: (Duration::ZERO, most),
            hold: (Duration::ZERO, most),
            when: None,
        }
    }

    /// One swap each time `when` holds, after a wait up to `wait`, with the link kept `hold`.
    pub fn after(
        when: impl FnMut(&Path) -> bool + Send + 'static,
        wait: Duration,
        hold: Duration,
    ) -> Swapping {
        Swapping {
            link: true,
            wait: (Duration::ZERO, wait),
            hold: (hold, hold),
            when: Some(Box::new(when)),
        }
    }
}

pub struct Race {
    folder: PathBuf,
    aside: PathBuf,
    outside: PathBuf,
    stop: Arc<AtomicBool>,
    hold: Arc<AtomicBool>,
    held: Arc<AtomicBool>,
    cycles: Arc<AtomicU64>,
    planted: Arc<Mutex<BTreeMap<String, Planted>>>,
    lost: Mutex<BTreeMap<String, u64>>,
    swapper: Option<JoinHandle<()>>,
}

fn shape(name: &str) -> String {
    for end in [".partial", ".replaced", ".staging", ".tmp", ".old"] {
        if name.ends_with(end) {
            return format!("*{end}");
        }
    }
    name.to_string()
}

/// The next of a fixed xorshift sequence, as a time between `least` and `most`.
fn draw(seed: &mut u64, (least, most): (Duration, Duration)) -> Duration {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    let span = u64::try_from((most - least).as_nanos()).unwrap_or(u64::MAX);
    least + Duration::from_nanos(*seed % span.saturating_add(1))
}

/// Waits `d` without sleeping, which on Linux rounds up to tens of microseconds.
fn spin(d: Duration) {
    let start = Instant::now();
    while start.elapsed() < d {
        std::hint::spin_loop();
    }
}

impl Race {
    /// Swaps `folder` for a link to `outside` until dropped ([`Swapping::links`]). With `mirror`,
    /// every name the real folder holds that `mirror` takes is planted outside too, each time it
    /// is aside, as a site following the link would look for it.
    pub fn start(folder: &Path, outside: &Path, mirror: Option<fn(&str) -> bool>) -> Race {
        Race::with(folder, outside, mirror, Swapping::links())
    }

    /// [`Race::start`], swapping as `swapping` says.
    pub fn with(
        folder: &Path,
        outside: &Path,
        mirror: Option<fn(&str) -> bool>,
        mut swapping: Swapping,
    ) -> Race {
        std::fs::create_dir_all(outside).unwrap();
        let name = folder.file_name().unwrap().to_string_lossy();
        let mut race = Race {
            folder: folder.to_path_buf(),
            aside: folder.with_file_name(format!(".{name}.aside")),
            outside: outside.to_path_buf(),
            stop: Arc::default(),
            hold: Arc::default(),
            held: Arc::default(),
            cycles: Arc::default(),
            planted: Arc::default(),
            lost: Mutex::default(),
            swapper: None,
        };
        let (folder, aside, outside) = (
            race.folder.clone(),
            race.aside.clone(),
            race.outside.clone(),
        );
        let (stop, hold, held, cycles, planted) = (
            race.stop.clone(),
            race.hold.clone(),
            race.held.clone(),
            race.cycles.clone(),
            race.planted.clone(),
        );
        race.swapper = Some(std::thread::spawn(move || {
            let mut seed: u64 = 0x5EED_0A11_D0C5_1E57;
            while !stop.load(Ordering::SeqCst) {
                if hold.load(Ordering::SeqCst) {
                    held.store(true, Ordering::SeqCst);
                    std::thread::yield_now();
                    continue;
                }
                held.store(false, Ordering::SeqCst);
                if let Some(when) = swapping.when.as_mut() {
                    if !when(&folder) {
                        std::thread::yield_now();
                        continue;
                    }
                }
                spin(draw(&mut seed, swapping.wait));
                if hold.load(Ordering::SeqCst) || std::fs::rename(&folder, &aside).is_err() {
                    continue;
                }
                // The link first, before a site makes the folder again; a swap counts only when
                // its link was made.
                #[cfg(unix)]
                let linked = swapping.link && std::os::unix::fs::symlink(&outside, &folder).is_ok();
                #[cfg(not(unix))]
                let linked = false;
                if let Some(take) = mirror {
                    plant_names(&aside, &outside, take, &planted);
                }
                spin(draw(&mut seed, swapping.hold));
                if linked {
                    let _ = std::fs::remove_file(&folder);
                }
                put_back(&folder, &aside);
                if linked || !swapping.link {
                    cycles.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
        race
    }

    /// A file `name` outside, holding the canary.
    pub fn plant(&self, name: &str) {
        self.planted
            .lock()
            .unwrap()
            .insert(name.into(), Planted::File);
        make(&self.outside.join(name), Planted::File);
    }

    /// An empty folder `name` outside.
    pub fn plant_empty_dir(&self, name: &str) {
        self.planted
            .lock()
            .unwrap()
            .insert(name.into(), Planted::EmptyDir);
        make(&self.outside.join(name), Planted::EmptyDir);
    }

    /// How many planted things outside are gone or changed, and how many new entries are there,
    /// since the last call; each planted thing is planted again and each new entry removed. An
    /// empty new folder is not counted: `make_dirs` makes a missing folder by its path, and
    /// nothing is written in it then (a known residual, outside these sites).
    pub fn gone(&self) -> u64 {
        // Held throughout, so a name being mirrored is never taken for a new entry.
        let planted = self.planted.lock().unwrap();
        let mut lost = self.lost.lock().unwrap();
        let mut gone = 0;
        for (name, what) in planted.iter() {
            let path = self.outside.join(name);
            if !intact(&path, *what) {
                gone += 1;
                *lost.entry(shape(name)).or_default() += 1;
                let _ = std::fs::remove_file(&path);
                make(&path, *what);
            }
        }
        for entry in std::fs::read_dir(&self.outside).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if planted.contains_key(&name) {
                continue;
            }
            if empty_dir(&path) {
                let _ = std::fs::remove_dir(&path);
                continue;
            }
            if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                let _ = std::fs::remove_dir_all(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
            gone += 1;
            *lost.entry(format!("new {}", shape(&name))).or_default() += 1;
        }
        gone
    }

    /// Runs `f` with the folder in place and the swapping paused.
    pub fn paused<T>(&self, f: impl FnOnce() -> T) -> T {
        self.hold.store(true, Ordering::SeqCst);
        while !self.held.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        let out = f();
        self.held.store(false, Ordering::SeqCst);
        self.hold.store(false, Ordering::SeqCst);
        out
    }

    /// Stops the swapping and puts the folder back. Gives the number of swaps made (each with
    /// its link in place, when the swapping makes one), and what went outside by name (a
    /// temporary name by its ending alone).
    pub fn end(mut self) -> (u64, BTreeMap<String, u64>) {
        self.stop_swapping();
        let lost = std::mem::take(&mut *self.lost.lock().unwrap());
        (self.cycles.load(Ordering::SeqCst), lost)
    }

    fn stop_swapping(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(swapper) = self.swapper.take() {
            let _ = swapper.join();
        }
        if std::fs::symlink_metadata(&self.folder).is_ok_and(|m| m.file_type().is_symlink()) {
            let _ = std::fs::remove_file(&self.folder);
        }
        put_back(&self.folder, &self.aside);
    }
}

impl Drop for Race {
    fn drop(&mut self) {
        self.stop_swapping();
    }
}

/// Puts the real folder back; a folder a site made in its place meanwhile goes.
fn put_back(folder: &Path, aside: &Path) {
    if std::fs::symlink_metadata(aside).is_err() {
        return;
    }
    if std::fs::rename(aside, folder).is_err() {
        if std::fs::symlink_metadata(folder).is_ok_and(|m| m.is_dir()) {
            let _ = std::fs::remove_dir_all(folder);
        }
        let _ = std::fs::rename(aside, folder);
    }
}

/// Plants outside each name in `real` that `take` takes and that is not planted yet. A name a
/// site already wrote outside through the link is not planted over: taken as planted, it is
/// then counted as changed. An empty folder is planted in, as [`Race::gone`] leaves it out.
fn plant_names(
    real: &Path,
    outside: &Path,
    take: fn(&str) -> bool,
    planted: &Mutex<BTreeMap<String, Planted>>,
) {
    let Ok(entries) = std::fs::read_dir(real) else {
        return;
    };
    let mut planted = planted.lock().unwrap();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !take(&name) || planted.contains_key(&name) {
            continue;
        }
        let what = if entry.file_type().is_ok_and(|t| t.is_dir()) {
            Planted::Dir
        } else {
            Planted::File
        };
        let path = outside.join(&name);
        if std::fs::symlink_metadata(&path).is_err() || empty_dir(&path) {
            make(&path, what);
        }
        planted.insert(name, what);
    }
}

fn make(path: &Path, what: Planted) {
    match what {
        Planted::File => {
            let _ = std::fs::write(path, CANARY);
        }
        Planted::EmptyDir => {
            let _ = std::fs::create_dir_all(path);
        }
        Planted::Dir => {
            let _ = std::fs::create_dir_all(path);
            let _ = std::fs::write(path.join("canary"), CANARY);
        }
    }
}

fn empty_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
        && std::fs::read_dir(path).is_ok_and(|mut d| d.next().is_none())
}

fn intact(path: &Path, what: Planted) -> bool {
    let is_dir = std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    match what {
        Planted::File => std::fs::read(path).is_ok_and(|b| b == CANARY),
        Planted::EmptyDir => is_dir,
        Planted::Dir => is_dir && std::fs::read(path.join("canary")).is_ok_and(|b| b == CANARY),
    }
}

/// How long each race runs.
pub const RACE: Duration = Duration::from_secs(3);

/// Calls `f` until `limit` has passed; gives the number of calls.
pub fn run_for(limit: Duration, mut f: impl FnMut()) -> u64 {
    let start = Instant::now();
    let mut calls = 0;
    while start.elapsed() < limit {
        f();
        calls += 1;
    }
    calls
}
