//! What the test binaries of this crate share.

use std::path::Path;

/// Makes `link` a symbolic link to `target`, a path seen from the directory
/// the link is in.
///
/// Windows keeps in a link whether it names a directory, and lets only an
/// administrator or a machine in developer mode make one.
pub fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) {
    let (target, link) = (target.as_ref(), link.as_ref());
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(target, link);
    #[cfg(windows)]
    let made = if link.parent().unwrap().join(target).is_dir() {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    };
    if let Err(e) = made {
        panic!("link {} to {}: {e}", link.display(), target.display());
    }
}
