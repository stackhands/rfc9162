//! What another writer does between two calls of this thread to the file
//! system. A test names the place and the step, so the order of the calls is
//! the same on every run.

use std::cell::RefCell;
use std::collections::VecDeque;

#[cfg(all(unix, not(target_os = "solaris")))]
use {
    rustix::fs::{statat, AtFlags, Mode, OFlags},
    rustix::io::{Errno, Result},
    std::ffi::CStr,
    std::os::fd::OwnedFd,
};

/// A place between two calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// The kernel found no file at the name, and creates one next.
    #[cfg(all(unix, not(target_os = "solaris")))]
    Create,
    /// The names in a directory were read, and each is looked up next.
    Names,
    /// The records of a pack were read, and its path is looked up next.
    Pack,
}

type Step = Box<dyn FnOnce()>;

thread_local! {
    static STEPS: RefCell<VecDeque<(Place, Step)>> = const { RefCell::new(VecDeque::new()) };
}

/// Another writer takes `step` when this thread next comes to `place`.
pub(crate) fn at(place: Place, step: impl FnOnce() + 'static) {
    STEPS.with_borrow_mut(|steps| steps.push_back((place, Box::new(step))));
}

/// This thread has come to `place`.
pub(crate) fn reached(place: Place) {
    let step = STEPS.with_borrow_mut(|steps| {
        let next = steps.iter().position(|(at, _)| *at == place)?;
        steps.remove(next)
    });
    if let Some((_, step)) = step {
        step();
    }
}

/// The steps this thread did not come to.
pub(crate) fn left() -> usize {
    STEPS.with_borrow(VecDeque::len)
}

/// `openat` as macOS has it. The kernel looks the name up and creates the file
/// after that. When another opener created it in between, it begins again
/// without the directory it was given and answers that there is no such file
/// (<https://github.com/golang/go/issues/81246>). Linux keeps the two together
/// and opens the file. With `O_EXCL` both answer that the file exists.
#[cfg(all(unix, not(target_os = "solaris")))]
pub(crate) fn openat(dir: &OwnedFd, name: &CStr, flags: OFlags, mode: Mode) -> Result<OwnedFd> {
    if flags.contains(OFlags::CREATE) {
        let absent = || statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).err() == Some(Errno::NOENT);
        let found_none = absent();
        reached(Place::Create);
        if found_none && !absent() && !flags.contains(OFlags::EXCL) {
            return Err(Errno::NOENT);
        }
    }
    rustix::fs::openat(dir, name, flags, mode)
}
