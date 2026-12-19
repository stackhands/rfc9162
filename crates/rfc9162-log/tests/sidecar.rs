//! A sidecar beside a project tree over one pack: puts and deletes read
//! back by path, by directory and by log range, blobs are stored once per
//! content, a snapshot signs the log, and the whole thing is two inodes.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use rfc9162::{hex, leaf_hash, verify_inclusion};
use rfc9162_log::{AuthenticatedLog, Op, Sidecar};
use rfc9162_tiles::{Checkpoint, Note, PackStore, Signer, TileStore, Verifier};

fn meta(actor: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("actor".to_string(), actor.to_string())])
}

#[test]
fn changes_read_back_by_path_directory_and_range_with_proofs() {
    let dir = tempfile::tempdir().unwrap();
    let store = PackStore::open(dir.path().join("pack")).unwrap();
    let mut sidecar = Sidecar::open(&store).unwrap();
    let a1 = sidecar
        .put("software/A/1.0/bin/a", b"a version one", meta("eb"))
        .unwrap();
    let b1 = sidecar
        .put("software/B/2.0/lib/libb.so", b"libb", meta("eb"))
        .unwrap();
    let a2 = sidecar
        .put("software/A/1.0/bin/a", b"a version two", meta("eb"))
        .unwrap();
    let a_mod = sidecar
        .put("modules/A/1.0.lua", b"module a", meta("eb"))
        .unwrap();
    let gone = sidecar
        .delete("software/B/2.0/lib/libb.so", meta("gc"))
        .unwrap();
    assert_eq!((a1, b1, a2, a_mod, gone), (0, 1, 2, 3, 4));

    // Snapshot: seal the tail into a run, sign the log.
    let signer = Signer::new("example.org/site", SigningKey::from_bytes(&[9u8; 32])).unwrap();
    let note = sidecar.snapshot(&signer, "example.org/site").unwrap();
    let checkpoint = Checkpoint::parse(&Note::parse(&note.to_text()).unwrap().text).unwrap();
    assert_eq!(
        checkpoint.size,
        sidecar.size(),
        "the checkpoint signs the manifest too"
    );
    assert_eq!(checkpoint.root, sidecar.root());
    let root = hex(&sidecar.root());

    // A path's history, each change proven against the signed root.
    let history = sidecar.history("software/A/1.0/bin/a").unwrap();
    assert_eq!(
        history.iter().map(|f| f.index).collect::<Vec<_>>(),
        vec![0, 2]
    );
    for found in &history {
        let bytes = serde_json::to_vec(&found.change).unwrap();
        let entry = &found.located.entry;
        assert!(verify_inclusion(
            &leaf_hash(&bytes),
            entry.index as usize,
            entry.tree_size as usize,
            &entry.path,
            &root
        ));
        assert!(found.located.run.is_some(), "found through a logged run");
    }
    assert_eq!(history[1].change.op, Op::Put);
    assert_eq!(history[1].change.size, Some(13));

    // Everything under a directory, in key order.
    let under_a = sidecar.under("software/A").unwrap();
    assert_eq!(
        under_a.iter().map(|f| f.index).collect::<Vec<_>>(),
        vec![0, 2]
    );
    let under_software = sidecar.under("software").unwrap();
    assert_eq!(
        under_software.iter().map(|f| f.index).collect::<Vec<_>>(),
        vec![0, 2, 1, 4],
        "A's two changes, then B's put and delete"
    );
    assert!(sidecar.under("software/C").unwrap().is_empty());
    assert_eq!(sidecar.under("").unwrap().len(), 5);

    // The tree at a size, and the diff between two.
    let at_3 = sidecar.tree_at(3).unwrap();
    assert_eq!(
        at_3.keys().cloned().collect::<Vec<_>>(),
        vec!["software/A/1.0/bin/a", "software/B/2.0/lib/libb.so"]
    );
    assert_eq!(at_3["software/A/1.0/bin/a"].0, 2);
    let now = sidecar.tree_at(sidecar.size()).unwrap();
    assert_eq!(
        now.keys().cloned().collect::<Vec<_>>(),
        vec!["modules/A/1.0.lua", "software/A/1.0/bin/a"]
    );
    let diff = sidecar.diff(3, sidecar.size()).unwrap();
    assert_eq!(
        diff.iter().map(|(i, c)| (*i, c.op)).collect::<Vec<_>>(),
        vec![(3, Op::Put), (4, Op::Delete)]
    );

    // Blobs: content-addressed, read back and checked.
    let blob = history[1].change.blob.clone().unwrap();
    assert_eq!(
        sidecar.blob(&blob).unwrap().as_deref(),
        Some(&b"a version two"[..])
    );
    assert_eq!(sidecar.blob(&"0".repeat(64)).unwrap(), None);
}

#[test]
fn a_blob_is_stored_once_per_content_and_the_sidecar_is_two_inodes() {
    let dir = tempfile::tempdir().unwrap();
    let store = PackStore::open(dir.path().join("pack")).unwrap();
    {
        let mut sidecar = Sidecar::open(&store).unwrap();
        for i in 0..40 {
            let path = format!("etc/conf.d/{i:02}.conf");
            sidecar
                .put(&path, b"the same content in every file\n", BTreeMap::new())
                .unwrap();
        }
        sidecar
            .put("etc/motd", b"welcome", BTreeMap::new())
            .unwrap();
        assert_eq!(
            store.list("blob").unwrap().len(),
            2,
            "two contents, two blobs"
        );
    }
    let files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files.len(), 2, "pack and lock: {files:?}");
    // Reopened, the history is there and a bad path is refused.
    let mut sidecar = Sidecar::open(&store).unwrap();
    assert_eq!(sidecar.size(), 41);
    assert_eq!(sidecar.tree_at(41).unwrap().len(), 41);
    assert!(sidecar.put("../escape", b"x", BTreeMap::new()).is_err());
    assert!(sidecar.put("/abs", b"x", BTreeMap::new()).is_err());
    assert!(sidecar.put("a//b", b"x", BTreeMap::new()).is_err());
}

#[test]
fn a_tampered_blob_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = PackStore::open(dir.path().join("pack")).unwrap();
    let mut sidecar = Sidecar::open(&store).unwrap();
    sidecar.put("f", b"original", BTreeMap::new()).unwrap();
    let blob = sidecar.change(0).unwrap().unwrap().blob.unwrap();
    store.put(&format!("blob/{blob}"), b"replaced").unwrap();
    assert!(matches!(
        sidecar.blob(&blob),
        Err(rfc9162_log::Error::Tampered { what: "blob" })
    ));
}

#[test]
fn syncing_a_directory_records_what_changed_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let write = |rel: &str, bytes: &[u8]| {
        let path = project.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    };
    write("etc/hosts", b"127.0.0.1 localhost\n");
    write("etc/ssh/sshd_config", b"Port 22\n");
    write("etc/motd", b"welcome\n");
    write(".sidecar/notes", b"not the project's");
    std::os::unix::fs::symlink("hosts", project.join("etc/hosts.link")).unwrap();
    let store = PackStore::open(project.join(".sidecar/pack")).unwrap();
    let mut sidecar = Sidecar::open(&store).unwrap();
    let first = sidecar
        .sync_dir(&project, &[".sidecar"], &meta("sync"))
        .unwrap();
    assert_eq!(
        first.added,
        vec!["etc/hosts", "etc/motd", "etc/ssh/sshd_config"]
    );
    assert!(first.changed.is_empty() && first.deleted.is_empty());
    assert_eq!((first.unchanged, first.entries.clone()), (0, 0..3));

    // Nothing changed: nothing appended.
    let again = sidecar
        .sync_dir(&project, &[".sidecar"], &meta("sync"))
        .unwrap();
    assert_eq!(again.unchanged, 3);
    assert_eq!(again.entries, 3..3);
    assert_eq!(sidecar.size(), 3);

    write("etc/ssh/sshd_config", b"Port 2222\n");
    write("etc/ssh/banner", b"keep out\n");
    std::fs::remove_file(project.join("etc/motd")).unwrap();
    let third = sidecar
        .sync_dir(&project, &[".sidecar"], &meta("sync"))
        .unwrap();
    assert_eq!(third.added, vec!["etc/ssh/banner"]);
    assert_eq!(third.changed, vec!["etc/ssh/sshd_config"]);
    assert_eq!(third.deleted, vec!["etc/motd"]);
    assert_eq!((third.unchanged, third.entries.clone()), (1, 3..6));
    let tree = sidecar.tree_at(sidecar.size()).unwrap();
    assert_eq!(
        tree.keys().cloned().collect::<Vec<_>>(),
        vec!["etc/hosts", "etc/ssh/banner", "etc/ssh/sshd_config"]
    );
    let config = sidecar.history("etc/ssh/sshd_config").unwrap();
    assert_eq!(config.len(), 2);
    assert_eq!(
        sidecar
            .blob(config[1].change.blob.as_ref().unwrap())
            .unwrap()
            .as_deref(),
        Some(&b"Port 2222\n"[..])
    );
    assert_eq!(config[1].change.meta["actor"], "sync");
}

#[test]
fn a_parent_logs_its_children_s_checkpoints_and_refuses_an_equivocation() {
    let dir = tempfile::tempdir().unwrap();
    let child_store = PackStore::open(dir.path().join("stack/.sidecar/pack")).unwrap();
    let parent_store = PackStore::open(dir.path().join("site/.sidecar/pack")).unwrap();
    let mut child = Sidecar::open(&child_store).unwrap();
    let mut parent = Sidecar::open(&parent_store).unwrap();
    let child_signer =
        Signer::new("example.org/stack", SigningKey::from_bytes(&[1u8; 32])).unwrap();
    let stranger = Signer::new("example.org/stack", SigningKey::from_bytes(&[2u8; 32])).unwrap();
    let site_signer = Signer::new("example.org/site", SigningKey::from_bytes(&[3u8; 32])).unwrap();
    let trusted: Vec<Verifier> = vec![child_signer.verifier()];

    child.put("modules/A.lua", b"a", BTreeMap::new()).unwrap();
    let first = child.snapshot(&child_signer, "example.org/stack").unwrap();
    let at = parent
        .include_checkpoint("stacks/2026", &first, &trusted, &[], meta("site"))
        .unwrap();
    assert_eq!(at, 0);
    child.put("modules/B.lua", b"b", BTreeMap::new()).unwrap();
    let second = child.snapshot(&child_signer, "example.org/stack").unwrap();
    let first_size = Checkpoint::parse(&first.text).unwrap().size;
    let proof = child
        .log()
        .index()
        .unwrap()
        .reader()
        .consistency(first_size)
        .unwrap()
        .unwrap();
    parent
        .include_checkpoint("stacks/2026", &second, &trusted, &proof, meta("site"))
        .unwrap();

    // The same, older checkpoint again is not an extension; a note from a
    // key the parent does not trust is refused before anything is parsed.
    assert!(parent
        .include_checkpoint("stacks/2026", &first, &trusted, &[], meta("site"))
        .is_err());
    let forged = stranger.sign(&Checkpoint::new("example.org/stack", 99, [0u8; 32]));
    assert!(parent
        .include_checkpoint("stacks/2026", &forged, &trusted, &[], meta("site"))
        .is_err());

    let site = parent.snapshot(&site_signer, "example.org/site").unwrap();
    let signed = Checkpoint::parse(&Note::parse(&site.to_text()).unwrap().text).unwrap();
    assert_eq!(signed.size, parent.size());
    let logged = parent.checkpoints("stacks/2026").unwrap();
    assert_eq!(logged.len(), 2);
    assert_eq!(logged[1].1.size, child.size());
    assert_eq!(logged[1].1.root, child.root());
    assert_eq!(logged[1].1.origin, "example.org/stack");
    // The child's checkpoint entry is proven in the site's tree like any
    // other change; its path does not enter the file tree.
    let found = parent.history("stacks/2026").unwrap();
    assert_eq!(found.len(), 2);
    assert!(found[1].located.run.is_some());
    assert!(parent.tree_at(parent.size()).unwrap().is_empty());
    assert!(parent.under("stacks").unwrap().len() == 2);
    // Each is also found by the child's origin.
    let by_origin = parent.log().find(b"origin=example.org/stack").unwrap();
    assert_eq!(
        by_origin.iter().map(|l| l.entry.index).collect::<Vec<_>>(),
        found.iter().map(|f| f.index).collect::<Vec<_>>()
    );
}

/// sync_dir opens every name relative to the directory that lists it and
/// without following links, so a link planted in the tree, to a file or to
/// a directory, inside the project or out of it, puts none of its target's
/// bytes in the log. The root itself may be reached through a link.
#[test]
fn syncing_reads_nothing_through_a_planted_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(project.join("etc")).unwrap();
    std::fs::create_dir_all(outside.join("tree")).unwrap();
    std::fs::write(project.join("etc/hosts"), b"127.0.0.1 localhost\n").unwrap();
    std::fs::write(outside.join("secret"), b"do not log me\n").unwrap();
    std::fs::write(outside.join("tree/inner"), b"nor me\n").unwrap();
    std::os::unix::fs::symlink(outside.join("secret"), project.join("etc/shadow")).unwrap();
    std::os::unix::fs::symlink(outside.join("tree"), project.join("vendor")).unwrap();
    std::os::unix::fs::symlink("etc", project.join("alias")).unwrap();

    let store = PackStore::open(dir.path().join("pack")).unwrap();
    let mut sidecar = Sidecar::open(&store).unwrap();
    let first = sidecar.sync_dir(&project, &[], &meta("sync")).unwrap();
    assert_eq!(first.added, vec!["etc/hosts"]);
    assert!(first.changed.is_empty() && first.deleted.is_empty());
    assert_eq!(store.list("blob").unwrap().len(), 1);

    // The one regular file becomes a link to the secret: the path is gone
    // from the project, and the secret is still not read.
    std::fs::remove_file(project.join("etc/hosts")).unwrap();
    std::os::unix::fs::symlink(outside.join("secret"), project.join("etc/hosts")).unwrap();
    let second = sidecar.sync_dir(&project, &[], &meta("sync")).unwrap();
    assert_eq!(second.deleted, vec!["etc/hosts"]);
    assert!(second.added.is_empty() && second.changed.is_empty());
    assert_eq!(store.list("blob").unwrap().len(), 1);

    // A root given as a link is the caller's own path and is followed.
    std::fs::write(project.join("etc/motd"), b"welcome\n").unwrap();
    let link = dir.path().join("project-link");
    std::os::unix::fs::symlink(&project, &link).unwrap();
    let third = sidecar.sync_dir(&link, &[], &meta("sync")).unwrap();
    assert_eq!(third.added, vec!["etc/motd"]);
    assert!(third.changed.is_empty() && third.deleted.is_empty());
    assert_eq!(store.list("blob").unwrap().len(), 2);
}
