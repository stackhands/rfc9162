//! Turns at a store that several writers change: one holds it at a time, and
//! its turn ends with its process, however that process ended.
//!
//! On a file system a turn is an advisory kernel lock (`flock`) on a file
//! that stays. The kernel drops the lock with the last descriptor on it, so
//! a killed process ends its turn like any other, and nothing has to be
//! broken by hand. What such a process does leave is a lock it *created*
//! during its turn, `.state/treeState.lock` for one. That lock holds
//! [`StoreTurn::lock_text`], and [`StoreTurn::follows`] tells the next turn
//! that the writer which put it there is gone.
//!
//! A process that forks has its descriptors twice until the child calls
//! `exec`. A turn given up is therefore unlocked and not only closed. A
//! child that never calls `exec` and outlives a killed parent still has the
//! parent's turn, until it ends as well.
//!
//! The text names the locked file and the kernel that locks it. A file
//! system can keep `flock` within one node, so a lock left under another
//! kernel, or under a lock file that has since been replaced, says nothing
//! about its writer; it is respected like the lock of a writer that is
//! alive, and removing it takes someone who knows. A file system that grants
//! `flock` to everyone who asks is not one for shared writers: each would
//! take the locks of the others for left over.
//!
//! Writers wait in two steps, the second behind a lock of its own (`.next`
//! beside the turn's file). A writer that ends its turn and wants another at
//! once has to get past the one that waits there, so it keeps nobody out.

use std::any::Any;
use std::fmt::Display;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::ffi::CStr;
#[cfg(unix)]
use std::os::fd::OwnedFd;

use crate::store::TileStore;

/// A store several writers change, one turn at a time.
pub trait SharedStore: TileStore {
    /// Waits up to `wait` for the store and holds it until the returned turn
    /// is dropped or its process ends. No other turn at the store, in this
    /// process or another, begins before that.
    ///
    /// [`io::ErrorKind::WouldBlock`] when the turn does not come in time, and
    /// [`io::ErrorKind::Unsupported`] where no lock ends with its process.
    fn turn(&self, wait: Duration) -> io::Result<StoreTurn>;
}

impl<T: SharedStore + ?Sized> SharedStore for &T {
    fn turn(&self, wait: Duration) -> io::Result<StoreTurn> {
        (**self).turn(wait)
    }
}

impl<T: SharedStore + ?Sized> SharedStore for Arc<T> {
    fn turn(&self, wait: Duration) -> io::Result<StoreTurn> {
        (**self).turn(wait)
    }
}

/// A turn at a [`SharedStore`]. Dropping it ends the turn.
pub struct StoreTurn {
    order: String,
    _held: Box<dyn Any + Send + Sync>,
}

impl StoreTurn {
    /// The turn that lasts until `held` is dropped. `order` names what keeps
    /// one turn from beginning before the last one ended, without whitespace:
    /// two turns that name the same `order` never overlap.
    pub fn new(order: impl Into<String>, held: impl Any + Send + Sync) -> Self {
        Self {
            order: order.into(),
            _held: Box::new(held),
        }
    }

    /// What a writer puts in a lock it creates during this turn.
    #[must_use]
    pub fn lock_text(&self) -> String {
        lock_text(&self.order)
    }

    /// Whether `lock`, what a lock in the store holds now, was written in an
    /// earlier turn. That turn is over, so nobody holds the lock.
    #[must_use]
    pub fn follows(&self, lock: &[u8]) -> bool {
        follows(&self.order, lock)
    }
}

/// The first word of a lock written during a turn. Locks other writers
/// create begin with a process id.
pub(crate) const TURN_WORD: &str = "turn";

fn lock_text(order: &str) -> String {
    format!("{TURN_WORD} {} {order}\n", std::process::id())
}

fn follows(order: &str, lock: &[u8]) -> bool {
    let Some(line) = std::str::from_utf8(lock)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
    else {
        return false;
    };
    let mut words = line.splitn(3, ' ');
    words.next() == Some(TURN_WORD) && words.next().is_some() && words.next() == Some(order)
}

/// Attempts at a lock spread over a wait, with a growing pause between them.
pub(crate) struct Attempts {
    start: Instant,
    wait: Duration,
    pause: Duration,
}

const FIRST_PAUSE: Duration = Duration::from_millis(1);
const LONGEST_PAUSE: Duration = Duration::from_millis(16);
static JITTER: AtomicU64 = AtomicU64::new(1);

impl Attempts {
    pub(crate) fn over(wait: Duration) -> Self {
        Self {
            start: Instant::now(),
            wait,
            pause: FIRST_PAUSE,
        }
    }

    /// What `attempt` gets first within the wait, or `None` once it is over.
    fn at<T>(
        &mut self,
        mut attempt: impl FnMut() -> io::Result<Option<T>>,
    ) -> io::Result<Option<T>> {
        self.pause = FIRST_PAUSE;
        loop {
            if let Some(got) = attempt()? {
                return Ok(Some(got));
            }
            if !self.pause() {
                return Ok(None);
            }
        }
    }

    /// What is left of the wait.
    pub(crate) fn left(&self) -> Duration {
        self.wait.saturating_sub(self.start.elapsed())
    }

    /// Pauses before the next attempt; `false` when the wait is over.
    pub(crate) fn pause(&mut self) -> bool {
        let left = self.left();
        if left.is_zero() {
            return false;
        }
        std::thread::sleep(self.pause.min(left));
        self.pause = (self.pause * 2).min(LONGEST_PAUSE);
        true
    }

    /// Pauses for part of the current slot, drawn from its upper half.
    /// Waiters that sleep the same amount retry together; the extra wait is
    /// the randomized backoff of Ethernet (Metcalfe and Boggs, Commun. ACM
    /// 19, 395 (1976), <https://doi.org/10.1145/360248.360253>). `false`
    /// when the wait is over.
    pub(crate) fn pause_jittered(&mut self) -> bool {
        let left = self.left();
        if left.is_zero() {
            return false;
        }
        let span = self.pause.min(left);
        let half = span / 2;
        std::thread::sleep(half + jitter_within(span - half));
        self.pause = (self.pause * 2).min(LONGEST_PAUSE);
        true
    }
}

/// A duration in `0..span`. The clock and a counter keep two waiters in one
/// process from drawing the same pause.
fn jitter_within(span: Duration) -> Duration {
    let nanos = span.as_nanos();
    if nanos == 0 {
        return Duration::ZERO;
    }
    let tick = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = JITTER.fetch_add(1, Ordering::Relaxed) as u128 | 1;
    Duration::from_nanos((tick.wrapping_mul(n) % nanos) as u64)
}

/// Waits up to `wait` for what `turn` gives, at the place that `next` keeps
/// for one waiter at a time.
pub(crate) fn wait_for<N, T>(
    what: impl Display,
    wait: Duration,
    next: impl FnMut() -> io::Result<Option<N>>,
    turn: impl FnMut() -> io::Result<Option<T>>,
) -> io::Result<T> {
    let mut attempts = Attempts::over(wait);
    let Some(_next) = attempts.at(next)? else {
        return Err(busy(what));
    };
    attempts.at(turn)?.ok_or_else(|| busy(what))
}

/// The refusal of a lock that did not come free in time.
pub(crate) fn busy(what: impl Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        format!("{what} is held by another writer"),
    )
}

/// `path` with `suffix` after its last component.
pub(crate) fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// A turn on a file: its kernel lock, held through this descriptor.
pub(crate) struct FileTurn {
    #[cfg_attr(not(all(unix, not(target_os = "solaris"))), allow(dead_code))]
    file: File,
    order: String,
    /// The process that took the turn. A fork has a copy of this value, and
    /// dropping the copy must not end the turn.
    #[cfg_attr(not(all(unix, not(target_os = "solaris"))), allow(dead_code))]
    process: u32,
}

#[cfg(all(unix, not(target_os = "solaris")))]
impl Drop for FileTurn {
    fn drop(&mut self) {
        if self.process == std::process::id() {
            // An error leaves the lock to the descriptor, which closes next.
            let _ = rustix::fs::flock(&self.file, rustix::fs::FlockOperation::Unlock);
        }
    }
}

impl FileTurn {
    /// Waits up to `wait` for the turn on the file at `path`. The file, and
    /// the one waiters lock, are created when absent and never removed.
    #[cfg_attr(all(unix, any(not(test), target_os = "solaris")), allow(dead_code))]
    pub(crate) fn take(path: &Path, wait: Duration) -> io::Result<Self> {
        wait_for(
            path.display(),
            wait,
            || Self::try_next(path),
            || Self::try_take(path),
        )
    }

    /// `turn` and `next` are opened with `openat` and `O_NOFOLLOW`.
    #[cfg(all(unix, not(target_os = "solaris")))]
    pub(crate) fn take_at(
        dir: &OwnedFd,
        turn: &CStr,
        next: &CStr,
        wait: Duration,
    ) -> io::Result<Self> {
        let label = turn.to_string_lossy();
        wait_for(
            label,
            wait,
            || Self::try_at(dir, next),
            || Self::try_at(dir, turn),
        )
    }

    #[cfg(all(unix, not(target_os = "solaris")))]
    fn try_at(dir: &OwnedFd, name: &CStr) -> io::Result<Option<Self>> {
        look_again(|| Self::try_lock_at(open_turn_at(dir, name)?, dir, name))
    }

    /// [`io::ErrorKind::Interrupted`] asks the caller to open `name` again.
    #[cfg(all(unix, not(target_os = "solaris")))]
    fn try_lock_at(file: File, dir: &OwnedFd, name: &CStr) -> io::Result<Option<Self>> {
        use rustix::fs::{flock, fstat, statat, AtFlags, FlockOperation};
        use rustix::io::Errno;

        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(Errno::WOULDBLOCK) => return Ok(None),
            Err(error) if no_locks(error) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("no kernel lock on {}", name.to_string_lossy()),
                ))
            }
            Err(error) => return Err(error.into()),
        }
        // `AT_SYMLINK_NOFOLLOW` keeps a symbolic link from matching this file.
        let mine = fstat(&file).map_err(io::Error::from)?;
        match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(now) if now.st_ino == mine.st_ino && now.st_dev == mine.st_dev => Ok(Some(Self {
                order: format!("{}/{}", kernel(), mine.st_ino),
                file,
                process: std::process::id(),
            })),
            Err(Errno::NOENT) => Err(io::ErrorKind::Interrupted.into()),
            Ok(_) => Err(io::ErrorKind::Interrupted.into()),
            Err(error) => Err(error.into()),
        }
    }

    #[cfg(all(unix, target_os = "solaris"))]
    pub(crate) fn take_at(
        _dir: &OwnedFd,
        turn: &CStr,
        _next: &CStr,
        _wait: Duration,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "no kernel lock on {} on this system",
                turn.to_string_lossy()
            ),
        ))
    }

    /// One attempt at the place next in line for the turn on `path`.
    pub(crate) fn try_next(path: &Path) -> io::Result<Option<Self>> {
        Self::try_take(&beside(path, ".next"))
    }

    /// One attempt: `None` while another descriptor holds the turn.
    #[cfg(all(unix, not(target_os = "solaris")))]
    pub(crate) fn try_take(path: &Path) -> io::Result<Option<Self>> {
        look_again(|| Self::try_lock(open_turn(path)?, path))
    }

    /// The turn through `file`, which was opened at `path`: `None` while
    /// another descriptor holds it, and [`io::ErrorKind::Interrupted`] when
    /// the path has to be opened again.
    #[cfg(all(unix, not(target_os = "solaris")))]
    fn try_lock(file: File, path: &Path) -> io::Result<Option<Self>> {
        use std::os::unix::fs::MetadataExt;

        use rustix::fs::{flock, FlockOperation};
        use rustix::io::Errno;

        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(Errno::WOULDBLOCK) => return Ok(None),
            Err(e) if no_locks(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("no kernel lock on {}: {e}", path.display()),
                ))
            }
            Err(e) => return Err(e.into()),
        }
        // Whoever comes next locks the file the path names. When that is no
        // longer this one, this lock keeps nobody out.
        let mine = file.metadata()?;
        match std::fs::metadata(path) {
            Ok(now) if now.ino() == mine.ino() && now.dev() == mine.dev() => Ok(Some(Self {
                order: format!("{}/{}", kernel(), mine.ino()),
                file,
                process: std::process::id(),
            })),
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Err(io::ErrorKind::Interrupted.into()),
        }
    }

    #[cfg(not(all(unix, not(target_os = "solaris"))))]
    pub(crate) fn try_take(path: &Path) -> io::Result<Option<Self>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("no kernel lock on {} on this system", path.display()),
        ))
    }

    /// The turn on the same file under another kernel, as another machine has
    /// it where a kernel lock ends at the machine.
    #[cfg(all(test, unix, not(target_os = "solaris")))]
    pub(crate) fn elsewhere(&self, kernel: &str) -> Self {
        let (_, file) = self.order.split_once('/').unwrap();
        Self {
            file: self.file.try_clone().unwrap(),
            order: format!("{kernel}/{file}"),
            process: 0,
        }
    }

    pub(crate) fn order(&self) -> &str {
        &self.order
    }

    /// [`StoreTurn::lock_text`] of this turn.
    pub(crate) fn lock_text(&self) -> String {
        lock_text(&self.order)
    }

    /// [`StoreTurn::follows`] of this turn.
    pub(crate) fn follows(&self, lock: &[u8]) -> bool {
        follows(&self.order, lock)
    }
}

impl From<FileTurn> for StoreTurn {
    fn from(turn: FileTurn) -> Self {
        Self::new(turn.order.clone(), turn)
    }
}

/// Looks at a turn's file within one attempt. The second finds a file that
/// another opener created after the first, since no writer removes it. The
/// others are for somebody who puts another file in its place.
#[cfg(all(unix, not(target_os = "solaris")))]
const LOOKS: usize = 4;

/// What `look` gives, looking again at once when it says
/// [`io::ErrorKind::Interrupted`]. A file that is another one at every look is
/// left to the next attempt, so that this ends with the wait as well.
#[cfg(all(unix, not(target_os = "solaris")))]
fn look_again<T>(mut look: impl FnMut() -> io::Result<Option<T>>) -> io::Result<Option<T>> {
    for _ in 0..LOOKS {
        match look() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            seen => return seen,
        }
    }
    Ok(None)
}

/// The file a turn locks. Any descriptor on a file can lock it, so the file
/// is opened for writing and gives nobody else leave to read it: who may only
/// read the log cannot keep its writers out. A link in its place would have
/// the file made, or locked, wherever the link points, and is refused.
#[cfg(all(unix, not(target_os = "solaris")))]
fn open_turn(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    use rustix::fs::OFlags;
    use rustix::io::Errno;

    File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o622)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(Errno::LOOP.raw_os_error()) {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is a symbolic link", path.display()),
                )
            } else {
                e
            }
        })
}

/// [`open_turn`] for the file `name` in `dir`: opened when it is there, and
/// created when it is not. [`io::ErrorKind::Interrupted`] asks the caller to
/// look again, because another opener created it between the two calls. The
/// answer that there is no such file means that `dir` itself is gone.
///
/// These are two calls because macOS fails the one that does both: when
/// another opener creates the file during that call, it answers that there is
/// no such file (<https://github.com/golang/go/issues/81246>).
#[cfg(all(unix, not(target_os = "solaris")))]
fn open_turn_at(dir: &OwnedFd, name: &CStr) -> io::Result<File> {
    #[cfg(test)]
    use crate::meanwhile::openat;
    #[cfg(not(test))]
    use rustix::fs::openat;
    use rustix::fs::{Mode, OFlags, RawMode};
    use rustix::io::Errno;

    let open = OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let create = open | OFlags::CREATE | OFlags::EXCL;
    let opened = match openat(dir, name, open, Mode::empty()) {
        Err(Errno::NOENT) => openat(dir, name, create, Mode::from(0o622 as RawMode)),
        found => found,
    };
    match opened {
        Ok(fd) => Ok(File::from(fd)),
        Err(Errno::EXIST) => Err(io::ErrorKind::Interrupted.into()),
        Err(Errno::LOOP) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a symbolic link", name.to_string_lossy()),
        )),
        Err(error) => Err(error.into()),
    }
}

/// Whether a lock failed because the file system has none of its kind.
#[cfg(all(unix, not(target_os = "solaris")))]
fn no_locks(e: rustix::io::Errno) -> bool {
    use rustix::io::Errno;

    [Errno::NOLCK, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP].contains(&e)
}

/// Makes this machine ask for `file` anew where it answers from memory. A
/// network file system keeps the length and the pages of a file for a while,
/// also while another machine appends to it, and a lock on the file is what
/// ends that. An error leaves open whether what is read next is current.
///
/// The lock is one of `fcntl`, which somebody who may only read the file can
/// share and not keep to himself, or one of `flock` where there is no other.
#[cfg(all(
    unix,
    not(any(
        target_os = "emscripten",
        target_os = "fuchsia",
        target_os = "redox",
        target_os = "solaris"
    ))
))]
pub(crate) fn see_others(file: &File) -> io::Result<()> {
    use rustix::fs::{fcntl_lock, flock, FlockOperation};
    use rustix::io::{Errno, Result};

    fn through<'a>(file: &'a File, lock: fn(&'a File, FlockOperation) -> Result<()>) -> Result<()> {
        loop {
            match lock(file, FlockOperation::NonBlockingLockShared) {
                Ok(()) => return lock(file, FlockOperation::Unlock),
                Err(Errno::INTR) => {}
                Err(e) => return Err(e),
            }
        }
    }
    match through(file, fcntl_lock) {
        Err(e) if no_locks(e) => Ok(through(file, flock)?),
        done => Ok(done?),
    }
}

#[cfg(not(all(
    unix,
    not(any(
        target_os = "emscripten",
        target_os = "fuchsia",
        target_os = "redox",
        target_os = "solaris"
    ))
)))]
pub(crate) fn see_others(_file: &File) -> io::Result<()> {
    Ok(())
}

/// Names the running kernel: the id Linux draws at every boot, and the
/// host's name where there is none.
#[cfg(all(unix, not(target_os = "solaris")))]
fn kernel() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|id| id.trim().to_string())
        .ok()
        .filter(|id| !id.is_empty())
        .unwrap_or_else(|| {
            rustix::system::uname()
                .nodename()
                .to_string_lossy()
                .replace(char::is_whitespace, "-")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(unix, not(target_os = "solaris")))]
    use crate::meanwhile::{self, Place};

    #[test]
    fn a_lock_text_follows_only_under_the_order_that_wrote_it() {
        let turn = StoreTurn::new("kernel/7", ());
        assert!(turn.follows(turn.lock_text().as_bytes()));
        assert!(turn.follows(b"turn 1 kernel/7\n"));
        for other in [
            "turn 1 kernel/8\n",
            "turn 1 other/7\n",
            "turn 1 kernel/7",
            "turn kernel/7\n",
            // What a writer that holds the log from open to drop leaves, and
            // what a pack writer of an earlier release leaves.
            "4711\n",
            "4711 1 1766361600000000000\n",
            "",
        ] {
            assert!(!turn.follows(other.as_bytes()), "{other:?}");
        }
        assert!(!turn.follows(&[0xff, b'\n']));
    }

    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_turn_on_a_file_excludes_the_next_until_it_ends() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("turn");
        let first = FileTurn::try_take(&path).unwrap().unwrap();
        assert!(FileTurn::try_take(&path).unwrap().is_none());
        let late = FileTurn::take(&path, Duration::from_millis(20));
        assert_eq!(
            late.err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        let text = first.lock_text();
        drop(first);
        let second = FileTurn::take(&path, Duration::ZERO).unwrap();
        assert!(second.follows(text.as_bytes()));
        assert!(path.exists(), "the file stays");
    }

    /// `fork` duplicates the descriptors of every thread, and a duplicate
    /// keeps a lock that is only closed.
    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_turn_given_up_does_not_wait_for_a_child_that_has_its_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("turn");
        let turn = FileTurn::try_take(&path).unwrap().unwrap();
        let in_the_child = turn.file.try_clone().unwrap();
        drop(turn);
        assert!(FileTurn::try_take(&path).unwrap().is_some());
        drop(in_the_child);
    }

    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_forked_copy_of_a_turn_ends_nothing_when_it_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("turn");
        let turn = FileTurn::try_take(&path).unwrap().unwrap();
        // The copy as the child sees it: the process that runs is not the one
        // that took the turn.
        let copy = FileTurn {
            file: turn.file.try_clone().unwrap(),
            order: turn.order().to_string(),
            process: turn.process.wrapping_add(1),
        };
        drop(copy);
        assert!(FileTurn::try_take(&path).unwrap().is_none());
        drop(turn);
        assert!(FileTurn::try_take(&path).unwrap().is_some());
    }

    /// A writer that wants the turn back the moment it gave it up. Without a
    /// place in line, the one waiting only gets a turn when it happens to look
    /// between two of these.
    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_writer_that_never_pauses_lets_the_waiting_one_in() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("turn");
        let turns = AtomicU64::new(0);
        let held = FileTurn::try_take(&path).unwrap().unwrap();
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| {
                let turn = FileTurn::take(&path, Duration::from_secs(60)).unwrap();
                let seen = turns.load(Ordering::SeqCst);
                drop(turn);
                seen
            });
            // The other thread is next in line.
            while FileTurn::try_next(&path).unwrap().is_some() {
                std::thread::yield_now();
            }
            drop(held);
            while !waiting.is_finished() {
                let turn = FileTurn::take(&path, Duration::from_secs(60)).unwrap();
                turns.fetch_add(1, Ordering::SeqCst);
                drop(turn);
            }
            assert_eq!(waiting.join().unwrap(), 0, "turns that went before it");
        });
    }

    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_replaced_turn_file_orders_nothing_from_before() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("turn");
        let first = FileTurn::try_take(&path).unwrap().unwrap();
        std::fs::remove_file(&path).unwrap();
        // The first holder is alive and its lock no longer keeps anyone out,
        // so the lock it left must not read as left over.
        let second = FileTurn::try_take(&path).unwrap().unwrap();
        assert!(!second.follows(first.lock_text().as_bytes()));
    }

    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_lock_on_a_turn_file_that_was_replaced_is_no_turn() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("turn");
        let before = open_turn(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        for replaced in [false, true] {
            if replaced {
                open_turn(&path).unwrap();
            }
            let late = FileTurn::try_lock(before.try_clone().unwrap(), &path);
            assert_eq!(
                late.err().map(|e| e.kind()),
                Some(io::ErrorKind::Interrupted),
                "replaced: {replaced}"
            );
        }
        assert!(FileTurn::try_take(&path).unwrap().is_some());
    }

    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_link_in_the_place_of_a_turn_is_refused_and_nothing_happens_where_it_points() {
        for there in [Some(b"somebody's".to_vec()), None] {
            for name in ["turn", "turn.next"] {
                let dir = tempfile::tempdir().unwrap();
                let (link, target) = (dir.path().join(name), dir.path().join("target"));
                if let Some(bytes) = &there {
                    std::fs::write(&target, bytes).unwrap();
                }
                std::os::unix::fs::symlink(&target, &link).unwrap();
                let take = || FileTurn::take(&dir.path().join("turn"), Duration::ZERO);
                let refused = take().err().unwrap();
                assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
                assert_eq!(std::fs::read(&target).ok(), there, "{name}");
                std::fs::remove_file(&link).unwrap();
                assert!(take().is_ok(), "{name}");
            }
        }
    }

    /// The turn in `dir`, as a [`crate::PosixStore`] takes it.
    #[cfg(all(unix, not(target_os = "solaris")))]
    fn take_in(dir: &OwnedFd, wait: Duration) -> io::Result<FileTurn> {
        FileTurn::take_at(dir, c"turn", c"turn.next", wait)
    }

    #[cfg(all(unix, not(target_os = "solaris")))]
    fn held(dir: &Path) -> OwnedFd {
        File::open(dir).unwrap().into()
    }

    /// Two openers of a new log: the other one creates the file after this one
    /// found none.
    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_turn_file_that_another_opener_creates_first_is_opened() {
        // The place next in line comes before the turn.
        for (before, name) in ["turn.next", "turn"].into_iter().enumerate() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(name);
            for _ in 0..before {
                meanwhile::at(Place::Create, || {});
            }
            meanwhile::at(Place::Create, move || drop(open_turn(&path).unwrap()));
            let turn = take_in(&held(dir.path()), Duration::ZERO);
            assert_eq!(turn.err().map(|e| e.to_string()), None, "{name}");
            assert_eq!(meanwhile::left(), 0, "{name}");
        }
    }

    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_turn_that_another_opener_takes_first_is_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("turn");
        let (took, other) = std::sync::mpsc::channel();
        meanwhile::at(Place::Create, move || {
            let turn = FileTurn::take(&path, Duration::ZERO).unwrap();
            took.send(turn).unwrap();
        });
        let late = take_in(&held(dir.path()), Duration::from_millis(20));
        assert_eq!(
            late.err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        drop(other.recv().unwrap());
        assert!(take_in(&held(dir.path()), Duration::ZERO).is_ok());
    }

    /// Before the first look, and between the look and the creation.
    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_turn_in_a_directory_that_is_gone_is_an_error_and_not_waited_for() {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("state");
        let wait = Duration::from_secs(60);
        for between in [false, true] {
            std::fs::create_dir(&dir).unwrap();
            let state = held(&dir);
            let gone = dir.clone();
            let remove = move || std::fs::remove_dir(gone).unwrap();
            if between {
                meanwhile::at(Place::Create, remove);
            } else {
                remove();
            }
            let start = Instant::now();
            let refused = take_in(&state, wait).err().unwrap();
            assert_eq!(refused.kind(), io::ErrorKind::NotFound, "{refused}");
            assert!(start.elapsed() < wait / 2, "between: {between}");
            assert_eq!(meanwhile::left(), 0, "between: {between}");
        }
    }

    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_turn_file_that_is_another_one_at_every_look_ends_with_the_wait() {
        let looks = std::cell::Cell::new(0);
        let other = || -> io::Result<Option<()>> {
            looks.set(looks.get() + 1);
            Err(io::ErrorKind::Interrupted.into())
        };
        assert!(look_again(other).unwrap().is_none());
        assert_eq!(looks.get(), LOOKS);
        let turn = || look_again(other);
        let late = wait_for("turn", Duration::from_millis(20), turn, turn);
        assert_eq!(late.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    /// Whoever can open the file can lock it, and so keep the writers out.
    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_turn_file_gives_those_who_only_read_nothing_to_open() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("turn");
        drop(FileTurn::take(&path, Duration::ZERO).unwrap());
        for made in [path.clone(), beside(&path, ".next")] {
            let mode = std::fs::metadata(&made).unwrap().mode();
            assert_eq!(mode & 0o044, 0, "{}: {mode:o}", made.display());
        }
    }
}
