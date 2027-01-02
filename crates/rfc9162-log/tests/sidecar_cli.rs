//! The sidecar from the command line: init, sync, snapshot, history, tree,
//! diff, blob and verify over a project directory, with a PEM signing key.

use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::SigningKey;
use rfc9162_tiles::{Manifest, Note, PackStore, Signer, TileStore};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rfc9162-sidecar"))
        .args(args)
        .output()
        .expect("run rfc9162-sidecar")
}

fn ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "status {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn write(project: &Path, rel: &str, bytes: &[u8]) {
    let path = project.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A project holding `hosts`, synced and snapshotted under `origin` with the
/// key of `seed`: the scratch directory, the project, the key file and the
/// trusted line of that key under `origin`.
fn snapshotted(seed: u8, origin: &str) -> (tempfile::TempDir, PathBuf, PathBuf, String) {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("etc");
    std::fs::create_dir_all(&project).unwrap();
    write(&project, "hosts", b"127.0.0.1 localhost\n");
    let key = dir.path().join("sidecar.pem");
    std::fs::write(
        &key,
        SigningKey::from_bytes(&[seed; 32])
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let p = project.to_str().unwrap();
    ok(&cli(&["sync", "--dir", p]));
    ok(&cli(&[
        "snapshot",
        "--dir",
        p,
        "--key",
        key.to_str().unwrap(),
        "--origin",
        origin,
    ]));
    let trusted = Signer::new(origin, SigningKey::from_bytes(&[seed; 32]))
        .unwrap()
        .verifier()
        .to_text();
    (dir, project, key, trusted)
}

#[test]
fn a_project_is_synced_snapshotted_and_read_back_from_the_shell() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("etc");
    std::fs::create_dir_all(&project).unwrap();
    let p = project.to_str().unwrap();
    write(&project, "hosts", b"127.0.0.1 localhost\n");
    write(&project, "ssh/sshd_config", b"Port 22\n");
    let key = dir.path().join("sidecar.pem");
    std::fs::write(
        &key,
        SigningKey::from_bytes(&[7u8; 32])
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let k = key.to_str().unwrap();

    assert!(ok(&cli(&["init", "--dir", p])).contains("size 0"));
    let first = ok(&cli(&["sync", "--dir", p, "--meta", "actor=root"]));
    assert!(first.contains("added hosts\n"), "{first}");
    assert!(
        first.contains("synced: 2 added, 0 changed, 0 deleted, 0 unchanged; entries 0..2; size 2"),
        "{first}"
    );
    let snap = ok(&cli(&[
        "snapshot",
        "--dir",
        p,
        "--key",
        k,
        "--origin",
        "example.org/etc",
    ]));
    assert!(
        snap.starts_with("snapshot example.org/etc size 3 root "),
        "{snap}"
    );
    let trusted = Signer::new("example.org/etc", SigningKey::from_bytes(&[7u8; 32]))
        .unwrap()
        .verifier()
        .to_text();
    let verify = ok(&cli(&[
        "verify",
        "--dir",
        p,
        "--trusted",
        trusted.as_str(),
        "--path",
        "ssh/sshd_config",
    ]));
    assert!(verify.contains("verified checkpoint example.org/etc size 3 root "));
    assert!(verify.contains("verified inclusion ssh/sshd_config index 1 op put steps 2"));

    write(&project, "ssh/sshd_config", b"Port 2222\n");
    std::fs::remove_file(project.join("hosts")).unwrap();
    let second = ok(&cli(&["sync", "--dir", p]));
    assert!(
        second.contains("changed ssh/sshd_config\n") && second.contains("deleted hosts\n"),
        "{second}"
    );

    let history = ok(&cli(&["history", "--dir", p, "ssh/sshd_config"]));
    let lines: Vec<&str> = history.lines().collect();
    assert_eq!(lines.len(), 2, "{history}");
    assert!(lines[0].starts_with("1\tput\tssh/sshd_config\t"));
    assert!(lines[1].starts_with("3\tput\tssh/sshd_config\t"));
    let blob = lines[1].split('\t').nth(3).unwrap();
    assert_eq!(ok(&cli(&["blob", "--dir", p, blob])), "Port 2222\n");

    let tree = ok(&cli(&["tree", "--dir", p]));
    assert_eq!(tree.lines().count(), 1, "{tree}");
    assert!(tree.starts_with("ssh/sshd_config\t3\t"));
    let tree_at_two = ok(&cli(&["tree", "--dir", p, "2"]));
    assert_eq!(tree_at_two.lines().count(), 2, "{tree_at_two}");
    let diff = ok(&cli(&["diff", "--dir", p, "3", "5"]));
    assert!(
        diff.contains("3\tput\tssh/sshd_config") && diff.contains("4\tdelete\thosts"),
        "{diff}"
    );

    // Only the pack and its lock sit beside the project.
    let sidecar: Vec<_> = std::fs::read_dir(project.join(".sidecar"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(sidecar, vec!["pack".to_string()]);

    // A command line this binary does not take is status 2.
    assert_eq!(cli(&["tree"]).status.code(), Some(2));
    assert_eq!(cli(&["frobnicate", "--dir", p]).status.code(), Some(2));
    assert_eq!(
        cli(&["blob", "--dir", p, &"0".repeat(64)]).status.code(),
        Some(1)
    );
}

#[test]
fn verify_fails_on_a_tampered_checkpoint_note() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("etc");
    std::fs::create_dir_all(&project).unwrap();
    let p = project.to_str().unwrap();
    write(&project, "hosts", b"127.0.0.1 localhost\n");
    let key = dir.path().join("sidecar.pem");
    std::fs::write(
        &key,
        SigningKey::from_bytes(&[8u8; 32])
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let k = key.to_str().unwrap();
    ok(&cli(&["sync", "--dir", p]));
    ok(&cli(&[
        "snapshot",
        "--dir",
        p,
        "--key",
        k,
        "--origin",
        "example.org/etc",
    ]));
    let trusted = Signer::new("example.org/etc", SigningKey::from_bytes(&[8u8; 32]))
        .unwrap()
        .verifier()
        .to_text();

    {
        let store = PackStore::open(project.join(".sidecar/pack")).unwrap();
        let mut tampered = String::from_utf8(store.get("checkpoint").unwrap().unwrap()).unwrap();
        tampered = tampered.replacen("example.org/etc", "example.org/evil", 1);
        store.put("checkpoint", tampered.as_bytes()).unwrap();
    }

    let output = cli(&["verify", "--dir", p, "--trusted", trusted.as_str()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("signature does not verify"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn verify_fails_on_a_tampered_inclusion_source() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("etc");
    std::fs::create_dir_all(&project).unwrap();
    let p = project.to_str().unwrap();
    write(&project, "ssh/sshd_config", b"Port 22\n");
    let key = dir.path().join("sidecar.pem");
    std::fs::write(
        &key,
        SigningKey::from_bytes(&[9u8; 32])
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let k = key.to_str().unwrap();
    ok(&cli(&["sync", "--dir", p]));
    ok(&cli(&[
        "snapshot",
        "--dir",
        p,
        "--key",
        k,
        "--origin",
        "example.org/etc",
    ]));
    let trusted = Signer::new("example.org/etc", SigningKey::from_bytes(&[9u8; 32]))
        .unwrap()
        .verifier()
        .to_text();

    {
        let store = PackStore::open(project.join(".sidecar/pack")).unwrap();
        let entry_paths = store.list("tile/entries").unwrap();
        let entry_path = entry_paths.first().expect("one bundle path");
        store.put(entry_path, b"not a bundle").unwrap();
    }

    let output = cli(&[
        "verify",
        "--dir",
        p,
        "--trusted",
        trusted.as_str(),
        "--path",
        "ssh/sshd_config",
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("verify: read entry")
            || String::from_utf8_lossy(&output.stderr).contains("verify: find ssh/sshd_config"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_command_line_it_does_not_take_is_status_2_and_opens_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let p = project.to_str().unwrap();
    let note = dir.path().join("child.note");
    std::fs::write(&note, "not a note\n").unwrap();
    let n = note.to_str().unwrap();
    let mut wrong = Vec::new();
    for args in [
        vec!["frobnicate", "--dir", p],
        vec!["history", "--dir", p],
        vec!["tree", "--dir", p, "ten"],
        vec!["diff", "--dir", p, "0"],
        vec!["blob", "--dir", p],
        vec!["snapshot", "--dir", p, "--origin", "example.org/etc"],
        vec!["include", "--dir", p, "child", "--note", n],
        vec![
            "include",
            "--dir",
            p,
            "child",
            "--note",
            n,
            "--trusted",
            "nokey",
        ],
    ] {
        let status = cli(&args).status.code();
        let opened = project.join(".sidecar").exists();
        if status != Some(2) || opened {
            wrong.push(format!(
                "{args:?}: status {status:?}, sidecar opened {opened}"
            ));
        }
        let _ = std::fs::remove_dir_all(project.join(".sidecar"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn verify_and_prove_open_read_only_and_create_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("typo");
    let bare = dir.path().join("bare");
    std::fs::create_dir_all(&bare).unwrap();
    let trusted = Signer::new("example.org/etc", SigningKey::from_bytes(&[6u8; 32]))
        .unwrap()
        .verifier()
        .to_text();
    for target in [&missing, &bare] {
        let t = target.to_str().unwrap();
        for args in [
            vec!["verify", "--dir", t, "--trusted", trusted.as_str()],
            vec!["prove", "--dir", t, "--path", "hosts"],
        ] {
            let output = cli(&args);
            assert_eq!(output.status.code(), Some(1), "{args:?}");
            assert!(
                !target.join(".sidecar").exists(),
                "{args:?} created {t}/.sidecar"
            );
        }
    }
    assert!(!missing.exists(), "verify or prove created the directory");
}

#[test]
fn a_build_statement_names_the_run_that_made_the_output() {
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    let (dir, project, key, _) = snapshotted(12, "example.org/builds");
    let file = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    std::fs::write(file("source.json"), b"input index").unwrap();
    std::fs::write(file("run.bin"), b"build record").unwrap();
    let (source, receipt, summary) = (file("source.json"), file("run.bin"), file("run.json"));
    let build = [
        "provenance-slsa",
        "--dir",
        project.to_str().unwrap(),
        "--path",
        "hosts",
        "--origin",
        "example.org/builds",
        "--key",
        key.to_str().unwrap(),
        "--builder-id",
        "https://example.org/builder",
        "--run-summary",
        &summary,
    ];
    let pair = ["--source-file", &source, "--build-receipt", &receipt];
    let provenance = |run: &Value| {
        std::fs::write(&summary, run.to_string()).unwrap();
        cli(&[&build[..], &pair].concat())
    };
    // `bless verify run.bin --json` prints these fields and more.
    let run = json!({
        "summary_version": 1,
        "receipt_sha256": rfc9162::hex(&Sha256::digest(b"build record")),
        "run_uuid": "28655c71-b782-4a67-9a96-f135397b3692",
        "label": "build",
        "started_at": "2027-01-01T10:00:00.5Z",
        "finished_at": "2027-01-01T10:20:00.25Z",
        "exit_code": 0,
        "signal": null,
    });
    let bundle: Value = serde_json::from_str(&ok(&provenance(&run))).unwrap();
    let statement: Value = serde_json::from_str(bundle["statementJcs"].as_str().unwrap()).unwrap();
    let metadata = &statement["predicate"]["runDetails"]["metadata"];
    assert_eq!(metadata["invocationId"], run["run_uuid"]);
    assert_eq!(metadata["startedOn"], run["started_at"]);
    assert_eq!(metadata["finishedOn"], run["finished_at"]);

    for (field, value, reason) in [
        ("summary_version", json!(2), "summary_version 2 is not 1"),
        (
            "receipt_sha256",
            json!("00"),
            "is about another build receipt",
        ),
        ("exit_code", json!(3), "the build ended with exit code 3"),
    ] {
        let mut other = run.clone();
        other[field] = value;
        let refused = provenance(&other);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(reason), "{stderr}");
        assert!(refused.stdout.is_empty());
    }
    assert_eq!(cli(&build).status.code(), Some(2));
}

#[test]
fn a_cache_admission_and_a_build_bind_the_same_three_files() {
    use sha2::{Digest, Sha256};

    fn sha(bytes: &[u8]) -> String {
        rfc9162::hex(&Sha256::digest(bytes))
    }

    let origin = "example.org/builds";
    let (dir, project, key, trusted) = snapshotted(11, origin);
    let source = dir.path().join("source-index.json");
    let receipt = dir.path().join("receipt.bin");
    let artifact = project.join("package");
    let bundle = dir.path().join("statement.json");
    let files = [
        (&source, b"input index".as_slice()),
        (&receipt, b"build record"),
        (&artifact, b"built bytes"),
    ];
    for (file, content) in files {
        std::fs::write(file, content).unwrap();
    }
    let args = [
        "--dir",
        project.to_str().unwrap(),
        "--origin",
        origin,
        "--key",
        key.to_str().unwrap(),
        "--builder-id",
        "https://example.org/builder",
        "--out",
        bundle.to_str().unwrap(),
    ];
    let evidence = [
        "--source-file",
        source.to_str().unwrap(),
        "--build-receipt",
        receipt.to_str().unwrap(),
    ];
    let output = ["--artifact", artifact.to_str().unwrap()];
    let admit = [
        "cache-admit",
        "--cache-kind",
        "easybuild",
        "--cache-key",
        "package",
    ];
    let build = ["provenance-slsa", "--path", "package"];
    let verify = || {
        let check = [
            "verify-scitt",
            "--receipt",
            bundle.to_str().unwrap(),
            "--trusted",
            &trusted,
        ];
        cli(&[&check[..], &evidence, &output].concat())
    };
    let partial = cli(&[&admit[..], &args, &output, &evidence[..2]].concat());
    assert_eq!(partial.status.code(), Some(2));
    assert!(!project.join("admissions").exists());

    let admission = [&admit[..], &args, &output, &evidence].concat();
    let provenance = [&build[..], &args, &evidence].concat();
    for command in [&admission, &provenance] {
        ok(&cli(command));
        ok(&verify());
        let outer: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&bundle).unwrap()).unwrap();
        // Verify RFC 9943 Transparent Statement wire headers (alg=-19, receipts=394)
        // and nested RFC 9942 receipt (alg=-19, vds=1, vdp=396).
        {
            use rfc9162_log::provenance::{
                cbor_decode, CborValue, COSE_ALG_ED25519, COSE_HEADER_ALG, COSE_HEADER_RECEIPTS,
                COSE_HEADER_VDP, COSE_HEADER_VDS, VDP_INCLUSION_PROOF, VDS_RFC9162_SHA256,
            };
            let raw_cbor =
                rfc9162_tiles::base64::decode(outer["scittReceiptCborB64"].as_str().unwrap())
                    .unwrap();
            let CborValue::Tag(18, body) = cbor_decode(&raw_cbor).unwrap() else {
                panic!("expected outer COSE_Sign1 tag 18");
            };
            let fields = body.as_array().unwrap();
            let prot = cbor_decode(fields[0].as_bytes().unwrap()).unwrap();
            assert_eq!(
                prot.map_get_int(COSE_HEADER_ALG).unwrap().as_i64(),
                Some(COSE_ALG_ED25519)
            );
            assert!(prot.map_get_int(COSE_HEADER_VDS).is_none());
            assert!(fields[1].map_get_int(COSE_HEADER_VDP).is_none());
            let inner_raw = fields[1]
                .map_get_int(COSE_HEADER_RECEIPTS)
                .unwrap()
                .as_array()
                .unwrap()[0]
                .as_bytes()
                .unwrap();
            let CborValue::Tag(18, inner_body) = cbor_decode(inner_raw).unwrap() else {
                panic!("expected nested RFC 9942 COSE_Sign1 tag 18");
            };
            let inner_fields = inner_body.as_array().unwrap();
            let inner_prot = cbor_decode(inner_fields[0].as_bytes().unwrap()).unwrap();
            assert_eq!(
                inner_prot.map_get_int(COSE_HEADER_ALG).unwrap().as_i64(),
                Some(COSE_ALG_ED25519)
            );
            assert_eq!(
                inner_prot.map_get_int(COSE_HEADER_VDS).unwrap().as_i64(),
                Some(VDS_RFC9162_SHA256)
            );
            assert_eq!(inner_fields[2], CborValue::Null);
            let proof_bstr = inner_fields[1]
                .map_get_int(COSE_HEADER_VDP)
                .unwrap()
                .map_get_int(VDP_INCLUSION_PROOF)
                .unwrap()
                .as_array()
                .unwrap()[0]
                .as_bytes()
                .unwrap();
            let triple = cbor_decode(proof_bstr).unwrap();
            assert_eq!(triple.as_array().unwrap().len(), 3);
        }
        // Tampering with bundle rootHex must fail inner RFC 9942 root signature verification.
        {
            let mut bad_bundle = outer.clone();
            bad_bundle["rootHex"] = serde_json::json!("0".repeat(64));
            let bad_path = dir.path().join("bad-root-bundle.json");
            std::fs::write(&bad_path, serde_json::to_string(&bad_bundle).unwrap()).unwrap();
            let bad_out = cli(&[
                "verify-scitt",
                "--receipt",
                bad_path.to_str().unwrap(),
                "--trusted",
                &trusted,
            ]);
            assert_eq!(bad_out.status.code(), Some(1));
        }
        let statement: serde_json::Value =
            serde_json::from_str(outer["statementJcs"].as_str().unwrap()).unwrap();
        assert_eq!(statement["subject"][0]["digest"]["sha256"], sha(files[2].1));
        let predicate = &statement["predicate"];
        if command == &admission {
            assert_eq!(predicate["sourceDigest"], sha(files[0].1));
            assert_eq!(predicate["receiptSha256"], sha(files[1].1));
        } else {
            let inputs = &predicate["buildDefinition"]["resolvedDependencies"];
            let records = &predicate["runDetails"]["byproducts"];
            assert_eq!(inputs[0]["digest"]["sha256"], sha(files[0].1));
            assert_eq!(records[0]["digest"]["sha256"], sha(files[1].1));
        }
        // Both entries have a valid proof at the same checkpoint. The
        // admission logs a statement and the provenance names the output.
        let proof = dir.path().join("proof.json");
        let linked = || {
            let check = [
                "verify-scitt",
                "--receipt",
                bundle.to_str().unwrap(),
                "--trusted",
                &trusted,
                "--proof",
                proof.to_str().unwrap(),
            ];
            cli(&[&check[..], &evidence, &output].concat())
        };
        let mut paths = ["admissions/package.intoto.json", "package"];
        if command == &provenance {
            paths.reverse();
        }
        for (i, path) in paths.iter().enumerate() {
            let bytes = ok(&cli(&[
                "prove",
                "--dir",
                project.to_str().unwrap(),
                "--path",
                path,
            ]));
            std::fs::write(&proof, bytes).unwrap();
            ok(&cli(&[
                "verify-proof",
                "--proof",
                proof.to_str().unwrap(),
                "--trusted",
                &trusted,
            ]));
            if i == 0 {
                ok(&linked());
            } else {
                assert_eq!(linked().status.code(), Some(1));
            }
        }
        for (file, content) in files {
            std::fs::write(file, b"another run").unwrap();
            assert_eq!(verify().status.code(), Some(1));
            std::fs::write(file, content).unwrap();
        }
        ok(&verify());
    }
}

#[test]
fn a_receipt_travels_with_the_verified_proof_and_the_saved_input() {
    use rfc9162_log::provenance::{cbor_decode, CborValue};

    let origin = "example.org/sources";
    let (dir, project, key, trusted) = snapshotted(12, origin);
    let work = project.to_str().unwrap();
    let key = key.to_str().unwrap();
    let input = project.join("source.tar");
    write(&project, "source.tar", b"saved input");
    ok(&cli(&["sync", "--dir", work]));
    ok(&cli(&[
        "snapshot", "--dir", work, "--key", key, "--origin", origin,
    ]));
    let proof = ok(&cli(&["prove", "--dir", work, "--path", "source.tar"]));
    let entry: serde_json::Value = serde_json::from_str(&proof).unwrap();
    let file = dir.path().join("proof.json");
    std::fs::write(&file, proof).unwrap();
    let receipt = dir.path().join("receipt.cbor");
    let base = [
        "--proof",
        file.to_str().unwrap(),
        "--trusted",
        &trusted,
        "--blob-file",
        input.to_str().unwrap(),
        "--receipt",
        receipt.to_str().unwrap(),
    ];
    let issue = |pem| cli(&[&["issue-receipt", "--key", pem][..], &base].concat());
    let verify = || cli(&[&["verify-proof"][..], &base].concat());
    assert_eq!(verify().status.code(), Some(1));
    let (_scratch, _, other, _) = snapshotted(13, origin);
    assert_eq!(issue(other.to_str().unwrap()).status.code(), Some(1));
    assert!(!receipt.exists());
    ok(&issue(key));
    ok(&verify());

    let encoded = std::fs::read(&receipt).unwrap();
    let CborValue::Tag(18, body) = cbor_decode(&encoded).unwrap() else {
        panic!("expected tagged COSE Sign1");
    };
    let fields = body.as_array().unwrap();
    assert_eq!(fields.len(), 4);
    assert_eq!(fields[2], CborValue::Null);
    let headers = cbor_decode(fields[0].as_bytes().unwrap()).unwrap();
    assert_eq!(headers.map_get_int(1).unwrap().as_i64(), Some(-19));
    assert_eq!(headers.map_get_int(395).unwrap().as_u64(), Some(1));
    let proofs = fields[1].map_get_int(396).unwrap().map_get_int(-1).unwrap();
    let encoded_path = proofs.as_array().unwrap()[0].as_bytes().unwrap();
    let path = cbor_decode(encoded_path).unwrap();
    let triple = path.as_array().unwrap();
    assert_eq!(triple.len(), 3);
    assert_eq!(triple[0].as_u64(), entry["size"].as_u64());
    assert_eq!(triple[1].as_u64(), entry["index"].as_u64());
    let hashes: Vec<_> = triple[2]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| rfc9162::hex(v.as_bytes().unwrap()))
        .collect();
    assert_eq!(serde_json::json!(hashes), entry["inclusion"]);

    assert_eq!(issue(key).status.code(), Some(1));
    assert_eq!(std::fs::read(&receipt).unwrap(), encoded);
    std::fs::write(&receipt, &encoded[..encoded.len() - 1]).unwrap();
    assert_eq!(verify().status.code(), Some(1));
    std::fs::write(&receipt, encoded).unwrap();
    std::fs::write(&input, b"different input").unwrap();
    assert_eq!(verify().status.code(), Some(1));
}

#[test]
fn prove_writes_a_proof_that_survives_a_later_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("etc");
    std::fs::create_dir_all(&project).unwrap();
    let p = project.to_str().unwrap();
    write(&project, "hosts", b"127.0.0.1 localhost\n");
    let key = dir.path().join("sidecar.pem");
    std::fs::write(
        &key,
        SigningKey::from_bytes(&[4u8; 32])
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let k = key.to_str().unwrap();
    ok(&cli(&["sync", "--dir", p]));
    ok(&cli(&[
        "snapshot",
        "--dir",
        p,
        "--key",
        k,
        "--origin",
        "example.org/etc",
    ]));
    let trusted = Signer::new("example.org/etc", SigningKey::from_bytes(&[4u8; 32]))
        .unwrap()
        .verifier()
        .to_text();
    let proof_text = ok(&cli(&["prove", "--dir", p, "--path", "hosts"]));
    let proof: serde_json::Value = serde_json::from_str(&proof_text).unwrap();
    assert_eq!(proof["path"], "hosts");
    assert_eq!(proof["op"], "put");
    assert!(proof["inclusion"].as_array().is_some());
    assert!(proof["checkpoint"]
        .as_str()
        .unwrap()
        .contains("example.org/etc"));
    let proof_path = dir.path().join("proof.json");
    std::fs::write(&proof_path, &proof_text).unwrap();
    let hosts = project.join("hosts");
    let checked = ok(&cli(&[
        "verify-proof",
        "--proof",
        proof_path.to_str().unwrap(),
        "--trusted",
        trusted.as_str(),
        "--blob-file",
        hosts.to_str().unwrap(),
    ]));
    assert!(checked.contains("verified proof hosts index "), "{checked}");

    write(&project, "issue", b"later\n");
    ok(&cli(&["sync", "--dir", p]));
    ok(&cli(&[
        "snapshot",
        "--dir",
        p,
        "--key",
        k,
        "--origin",
        "example.org/etc",
    ]));
    let again = ok(&cli(&[
        "verify-proof",
        "--proof",
        proof_path.to_str().unwrap(),
        "--trusted",
        trusted.as_str(),
        "--blob-file",
        hosts.to_str().unwrap(),
    ]));
    assert!(again.contains("verified proof hosts"), "{again}");

    let root = proof["root"].as_str().unwrap();
    let tampered = proof_text.replacen(root, &"0".repeat(root.len()), 1);
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, tampered).unwrap();
    let output = cli(&[
        "verify-proof",
        "--proof",
        bad.to_str().unwrap(),
        "--trusted",
        trusted.as_str(),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");

    let other = dir.path().join("other");
    std::fs::write(&other, b"not the hosts file\n").unwrap();
    let mismatch = cli(&[
        "verify-proof",
        "--proof",
        proof_path.to_str().unwrap(),
        "--trusted",
        trusted.as_str(),
        "--blob-file",
        other.to_str().unwrap(),
    ]);
    assert_eq!(mismatch.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("does not match blob"),
        "{}",
        String::from_utf8_lossy(&mismatch.stderr)
    );

    assert_eq!(cli(&["prove", "--path", "hosts"]).status.code(), Some(2));
    assert_eq!(
        cli(&["verify-proof", "--trusted", trusted.as_str()])
            .status
            .code(),
        Some(2)
    );
}

/// A blob is named by its hash. Bytes the pack holds under that name that do
/// not hash to it are refused, on stdout and with `--out` alike.
#[test]
fn blob_refuses_bytes_that_do_not_hash_to_the_name() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("etc");
    std::fs::create_dir_all(&project).unwrap();
    let p = project.to_str().unwrap();
    write(&project, "hosts", b"127.0.0.1 localhost\n");
    ok(&cli(&["sync", "--dir", p]));
    let history = ok(&cli(&["history", "--dir", p, "hosts"]));
    let blob = history
        .lines()
        .next()
        .and_then(|line| line.split('\t').nth(3))
        .expect("a put line with a blob");
    assert_eq!(
        ok(&cli(&["blob", "--dir", p, blob])),
        "127.0.0.1 localhost\n"
    );

    {
        let store = PackStore::open(project.join(".sidecar/pack")).unwrap();
        store
            .put(&format!("blob/{blob}"), b"10.0.0.1 localhost\n")
            .unwrap();
    }

    let output = cli(&["blob", "--dir", p, blob]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("hash to"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let out = dir.path().join("hosts.out");
    let output = cli(&["blob", "--dir", p, blob, "--out", out.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(!out.exists(), "a blob that failed its hash was written");
}

/// A verify that fails prints no "verified" line: the checkpoint line is
/// held back until the path check has passed too.
#[test]
fn verify_prints_nothing_when_a_check_fails() {
    let (_dir, project, _key, trusted) = snapshotted(11, "example.org/etc");
    let p = project.to_str().unwrap();
    let whole = ok(&cli(&[
        "verify",
        "--dir",
        p,
        "--trusted",
        trusted.as_str(),
        "--path",
        "hosts",
    ]));
    let lines: Vec<&str> = whole.lines().collect();
    assert_eq!(lines.len(), 2, "{whole}");
    assert!(lines[0].starts_with("verified checkpoint example.org/etc size 2 root "));
    assert!(lines[1].starts_with("verified inclusion hosts index 0 op put"));

    let output = cli(&[
        "verify",
        "--dir",
        p,
        "--trusted",
        trusted.as_str(),
        "--path",
        "no/such/file",
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        output.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no entry for no/such/file"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The tile sidecars and their manifest are not in the tree a checkpoint
/// signs. A manifest row whose bounds are not the sidecar's key range is
/// refused, so verify and prove do not answer with any entry, older or not.
#[test]
fn verify_and_prove_find_the_latest_entry_whatever_the_tile_manifest_says() {
    let (_dir, project, key, trusted) = snapshotted(12, "example.org/etc");
    let p = project.to_str().unwrap();
    // `a-target` sorts first, so it is the first entry of each batch: 2 and
    // then 303. Each batch is over 256 entries, so the tiles seal two
    // bundles, the earlier `a-target` in the first and the later in the
    // second.
    write(&project, "a-target", b"first\n");
    for i in 0..300 {
        write(&project, &format!("f{i:03}"), format!("f{i}\n").as_bytes());
    }
    let first = ok(&cli(&["sync", "--dir", p]));
    assert!(first.contains("entries 2..303; size 303"), "{first}");
    write(&project, "a-target", b"second\n");
    for i in 0..300 {
        write(&project, &format!("g{i:03}"), format!("g{i}\n").as_bytes());
    }
    let second = ok(&cli(&["sync", "--dir", p]));
    assert!(second.contains("entries 303..604; size 604"), "{second}");
    ok(&cli(&[
        "snapshot",
        "--dir",
        p,
        "--key",
        key.to_str().unwrap(),
        "--origin",
        "example.org/etc",
    ]));

    let verify = |p: &str| {
        ok(&cli(&[
            "verify",
            "--dir",
            p,
            "--trusted",
            trusted.as_str(),
            "--path",
            "a-target",
        ]))
    };
    let honest = verify(p);
    assert!(
        honest.contains("verified inclusion a-target index 303 op put"),
        "{honest}"
    );

    {
        let store = PackStore::open(project.join(".sidecar/pack")).unwrap();
        let mut manifest = Manifest::read(&store).unwrap();
        assert!(manifest.bundles.len() >= 2, "{}", manifest.bundles.len());
        // No hex key sorts at or after "g": the second bundle is never a
        // candidate again.
        manifest.bundles[1].min = "g".to_string();
        manifest.write(&store).unwrap();
    }

    let after = cli(&[
        "verify",
        "--dir",
        p,
        "--trusted",
        trusted.as_str(),
        "--path",
        "a-target",
    ]);
    assert_ne!(after.status.code(), Some(0), "{after:?}");
    assert!(
        !String::from_utf8_lossy(&after.stdout).contains("verified inclusion"),
        "{}",
        String::from_utf8_lossy(&after.stdout)
    );
    let prove = cli(&["prove", "--dir", p, "--path", "a-target"]);
    assert_ne!(prove.status.code(), Some(0), "{prove:?}");
}

/// One key signs two logs. The checkpoint of `example.org/other`, with its
/// signature line renamed to the key the verifier trusts as
/// `example.org/etc`, is still a valid signature over the text; the origin
/// line is what tells the logs apart, and verify holds it to the key name.
#[test]
fn verify_refuses_a_checkpoint_for_another_origin_under_a_shared_key() {
    let (dir, project, _key, _) = snapshotted(13, "example.org/other");
    let p = project.to_str().unwrap();
    let etc = Signer::new("example.org/etc", SigningKey::from_bytes(&[13u8; 32]))
        .unwrap()
        .verifier();
    let trusted = etc.to_text();
    {
        let store = PackStore::open(project.join(".sidecar/pack")).unwrap();
        let text = String::from_utf8(store.get("checkpoint").unwrap().unwrap()).unwrap();
        let mut note = Note::parse(&text).unwrap();
        note.signatures[0].name = "example.org/etc".to_string();
        note.signatures[0].key_id = etc.key_id();
        store.put("checkpoint", note.to_text().as_bytes()).unwrap();
    }

    let output = cli(&["verify", "--dir", p, "--trusted", trusted.as_str()]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("checkpoint is for example.org/other"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let proof = ok(&cli(&["prove", "--dir", p, "--path", "hosts"]));
    let proof_path = dir.path().join("proof.json");
    std::fs::write(&proof_path, proof).unwrap();
    let output = cli(&[
        "verify-proof",
        "--proof",
        proof_path.to_str().unwrap(),
        "--trusted",
        trusted.as_str(),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
}

/// An older checkpoint is as validly signed as the newest. A pack rolled
/// back to it passes a signature check; `--since` with a checkpoint the
/// caller saw before is what refuses it, and a fork of the same log too.
#[test]
fn verify_since_refuses_a_rollback_and_a_fork() {
    let (dir, project, key, trusted) = snapshotted(14, "example.org/etc");
    let p = project.to_str().unwrap();
    let k = key.to_str().unwrap();
    let pack = project.join(".sidecar/pack");
    let save = |pack: &Path, name: &str| -> PathBuf {
        let store = PackStore::open_read(pack).unwrap();
        let file = dir.path().join(name);
        std::fs::write(&file, store.get("checkpoint").unwrap().unwrap()).unwrap();
        file
    };
    let grow = |project: &Path, name: &str, bytes: &[u8]| {
        let p = project.to_str().unwrap();
        write(project, name, bytes);
        ok(&cli(&["sync", "--dir", p]));
        ok(&cli(&[
            "snapshot",
            "--dir",
            p,
            "--key",
            k,
            "--origin",
            "example.org/etc",
        ]));
    };
    let verify_since = |note: &Path| {
        cli(&[
            "verify",
            "--dir",
            p,
            "--trusted",
            trusted.as_str(),
            "--since",
            note.to_str().unwrap(),
        ])
    };

    let older = save(&pack, "older.note");
    grow(&project, "issue", b"welcome\n");
    let newer = save(&pack, "newer.note");
    let grown = ok(&verify_since(&older));
    assert!(
        grown.contains("verified extension of size 2 root "),
        "{grown}"
    );
    assert!(ok(&verify_since(&newer)).contains("verified extension of size "));

    // The same log with another second file: its checkpoint has the size of
    // `newer` and another root, and after one more snapshot here it is a
    // smaller tree this log does not extend.
    let (_fork_dir, fork, _fork_key, _) = snapshotted(14, "example.org/etc");
    grow(&fork, "issue", b"go away\n");
    let forked = save(&fork.join(".sidecar/pack"), "forked.note");
    let output = verify_since(&forked);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("two roots at one size"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    grow(&project, "motd", b"hello\n");
    let output = verify_since(&forked);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("consistency proof does not verify"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(ok(&verify_since(&newer)).contains("verified extension of size "));

    // The pack serves the older checkpoint again.
    {
        let store = PackStore::open(&pack).unwrap();
        store
            .put("checkpoint", &std::fs::read(&older).unwrap())
            .unwrap();
    }
    let plain = ok(&cli(&["verify", "--dir", p, "--trusted", trusted.as_str()]));
    assert!(plain.contains("verified checkpoint example.org/etc size 2 root "));
    let output = verify_since(&newer);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("shorter than a checkpoint already seen"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// include holds a child checkpoint to the rule verify applies: its origin
/// is the name of a trusted key that signed it. A child signed under its own
/// origin is included; the checkpoint of another log under the same key,
/// with its signature line renamed, is not.
#[test]
fn include_refuses_a_child_checkpoint_for_another_origin_under_a_shared_key() {
    let (dir, child, _key, stack_line) = snapshotted(15, "example.org/stack");
    let note_of = |project: &Path, name: &str, rename: Option<&rfc9162_tiles::Verifier>| {
        let store = PackStore::open_read(project.join(".sidecar/pack")).unwrap();
        let text = String::from_utf8(store.get("checkpoint").unwrap().unwrap()).unwrap();
        let mut note = Note::parse(&text).unwrap();
        if let Some(key) = rename {
            note.signatures[0].name = key.name().to_string();
            note.signatures[0].key_id = key.key_id();
        }
        let file = dir.path().join(name);
        std::fs::write(&file, note.to_text()).unwrap();
        file
    };
    let site = dir.path().join("site");
    std::fs::create_dir_all(&site).unwrap();
    let s = site.to_str().unwrap();
    ok(&cli(&["init", "--dir", s]));

    let honest = note_of(&child, "stack.note", None);
    let included = ok(&cli(&[
        "include",
        "--dir",
        s,
        "stacks/2026",
        "--note",
        honest.to_str().unwrap(),
        "--trusted",
        stack_line.as_str(),
    ]));
    assert!(
        included.starts_with("included stacks/2026 at "),
        "{included}"
    );

    let (_other_dir, other, _other_key, _) = snapshotted(15, "example.org/other");
    let stack_key = Signer::new("example.org/stack", SigningKey::from_bytes(&[15u8; 32]))
        .unwrap()
        .verifier();
    let renamed = note_of(&other, "renamed.note", Some(&stack_key));
    let output = cli(&[
        "include",
        "--dir",
        s,
        "stacks/other",
        "--note",
        renamed.to_str().unwrap(),
        "--trusted",
        stack_line.as_str(),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("checkpoint is for example.org/other"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(ok(&cli(&["history", "--dir", s, "stacks/other"])).is_empty());
}

/// `--last N` prints the newest N changes of one path, oldest of those first.
/// The pack is opened read-only. Omitting `--last` prints the whole history.
#[test]
fn history_last_prints_the_newest_changes_oldest_first() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("etc");
    std::fs::create_dir_all(project.join("ssh")).unwrap();
    let p = project.to_str().unwrap();
    write(&project, "hosts", b"one\n");
    write(&project, "ssh/sshd_config", b"Port 22\n");
    ok(&cli(&["sync", "--dir", p]));
    write(&project, "ssh/sshd_config", b"Port 2222\n");
    ok(&cli(&["sync", "--dir", p]));
    write(&project, "hosts", b"two\n");
    ok(&cli(&["sync", "--dir", p]));
    write(&project, "ssh/sshd_config", b"Port 443\n");
    ok(&cli(&["sync", "--dir", p]));
    std::fs::remove_file(project.join("ssh/sshd_config")).unwrap();
    ok(&cli(&["sync", "--dir", p]));
    write(&project, "ssh/sshd_config", b"Port 22\n");
    ok(&cli(&["sync", "--dir", p]));

    let full = ok(&cli(&["history", "--dir", p, "ssh/sshd_config"]));
    let lines: Vec<&str> = full.lines().collect();
    assert_eq!(lines.len(), 5, "{full}");
    let indexes: Vec<u64> = lines
        .iter()
        .map(|line| line.split('\t').next().unwrap().parse().unwrap())
        .collect();
    assert!(indexes.windows(2).all(|pair| pair[0] < pair[1]), "{full}");
    assert!(lines[3].contains("\tdelete\tssh/sshd_config"), "{full}");
    assert_eq!(lines[3].split('\t').count(), 3, "{full}");

    let newest = ok(&cli(&[
        "history",
        "--dir",
        p,
        "--last",
        "3",
        "ssh/sshd_config",
    ]));
    assert_eq!(newest.lines().collect::<Vec<_>>(), lines[2..]);
    assert!(!newest.contains("hosts"), "{newest}");

    let one = ok(&cli(&[
        "history",
        "--last",
        "1",
        "--dir",
        p,
        "ssh/sshd_config",
    ]));
    assert_eq!(one.lines().collect::<Vec<_>>(), vec![lines[4]]);

    let hosts = ok(&cli(&["history", "--dir", p, "hosts"]));
    let host_lines: Vec<&str> = hosts.lines().collect();
    assert_eq!(host_lines.len(), 2, "{hosts}");
    let host_last = ok(&cli(&["history", "--dir", p, "hosts", "--last", "1"]));
    assert_eq!(host_last.lines().collect::<Vec<_>>(), vec![host_lines[1]]);

    assert_eq!(
        ok(&cli(&[
            "history",
            "--dir",
            p,
            "--last",
            "0",
            "ssh/sshd_config"
        ])),
        ""
    );
    assert_eq!(
        ok(&cli(&[
            "history",
            "--dir",
            p,
            "--last",
            "9",
            "ssh/sshd_config"
        ])),
        full
    );
    assert_eq!(ok(&cli(&["history", "--dir", p, "ssh/sshd_config"])), full);
    assert!(ok(&cli(&["history", "--dir", p, "--last", "2", "missing"])).is_empty());

    let pack = std::fs::read(project.join(".sidecar/pack")).unwrap();
    let names = sidecar_names(&project);
    ok(&cli(&[
        "history",
        "--dir",
        p,
        "--last",
        "3",
        "ssh/sshd_config",
    ]));
    assert_eq!(std::fs::read(project.join(".sidecar/pack")).unwrap(), pack);
    assert_eq!(sidecar_names(&project), names);

    let absent = dir.path().join("absent");
    let missing_dir = cli(&[
        "history",
        "--dir",
        absent.to_str().unwrap(),
        "--last",
        "1",
        "hosts",
    ]);
    assert_eq!(missing_dir.status.code(), Some(1));
    assert!(missing_dir.stdout.is_empty());
    assert!(!absent.exists());

    let fresh = dir.path().join("fresh");
    let bad_number = cli(&[
        "history",
        "--dir",
        fresh.to_str().unwrap(),
        "--last",
        "nope",
        "hosts",
    ]);
    assert_eq!(bad_number.status.code(), Some(2));
    assert!(bad_number.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&bad_number.stderr).contains("is not a number"),
        "{}",
        String::from_utf8_lossy(&bad_number.stderr)
    );
    assert!(!fresh.exists());

    let bare = cli(&["history", "--dir", fresh.to_str().unwrap(), "--last"]);
    assert_eq!(bare.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bare.stderr).contains("--last needs a value"),
        "{}",
        String::from_utf8_lossy(&bare.stderr)
    );
    assert!(!fresh.exists());

    let needs_path = cli(&["history", "--dir", p, "--last", "1"]);
    assert_eq!(needs_path.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&needs_path.stderr).contains("history needs a PATH"),
        "{}",
        String::from_utf8_lossy(&needs_path.stderr)
    );

    let unknown = cli(&["sync", "--dir", p, "--last", "1"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&unknown.stderr).contains("unknown flag --last"),
        "{}",
        String::from_utf8_lossy(&unknown.stderr)
    );
    assert_eq!(std::fs::read(project.join(".sidecar/pack")).unwrap(), pack);

    let tree_flag = cli(&["tree", "--dir", p, "--last", "1"]);
    assert_eq!(tree_flag.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&tree_flag.stderr).contains("unknown flag --last"),
        "{}",
        String::from_utf8_lossy(&tree_flag.stderr)
    );
}

/// `--under DIRPATH` prints the live paths below DIRPATH, in the order of the tree.
/// The pack is opened read-only. Omitting `--under` prints the whole tree.
#[test]
fn tree_under_prints_the_live_paths_below_a_directory() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("etc");
    std::fs::create_dir_all(&project).unwrap();
    let p = project.to_str().unwrap();
    write(&project, "hosts", b"one\n");
    write(&project, "ssh/sshd_config", b"Port 22\n");
    write(&project, "ssh/keys/id", b"key\n");
    write(&project, "sshd/other", b"x\n");
    write(&project, "sshx", b"y\n");
    let synced = ok(&cli(&["sync", "--dir", p]));
    let first_size = synced
        .trim_end()
        .rsplit("size ")
        .next()
        .unwrap()
        .to_string();
    let first = ok(&cli(&["tree", "--dir", p]));
    assert_eq!(first.lines().count(), 5, "{first}");
    std::fs::remove_file(project.join("ssh/keys/id")).unwrap();
    write(&project, "ssh/sshd_config", b"Port 2222\n");
    ok(&cli(&["sync", "--dir", p]));

    let full = ok(&cli(&["tree", "--dir", p]));
    let full_lines: Vec<&str> = full.lines().collect();
    assert_eq!(full_lines.len(), 4, "{full}");
    let below: Vec<&str> = full_lines
        .iter()
        .copied()
        .filter(|line| line.starts_with("ssh/"))
        .collect();
    assert_eq!(below.len(), 1, "{full}");
    assert!(below[0].starts_with("ssh/sshd_config\t"), "{full}");
    assert_eq!(below[0].split('\t').count(), 4, "{full}");

    let under = ok(&cli(&["tree", "--dir", p, "--under", "ssh"]));
    assert_eq!(under.lines().collect::<Vec<_>>(), below);
    assert!(!under.contains("sshd/other"), "{under}");
    assert!(!under.contains("sshx"), "{under}");

    let first_below: Vec<&str> = first
        .lines()
        .filter(|line| line.starts_with("ssh/"))
        .collect();
    assert_eq!(first_below.len(), 2, "{first}");
    assert!(first_below[0].starts_with("ssh/keys/id\t"), "{first}");
    let at_first = ok(&cli(&["tree", "--dir", p, &first_size, "--under", "ssh"]));
    assert_eq!(at_first.lines().collect::<Vec<_>>(), first_below);
    let at_first_after = ok(&cli(&["tree", "--under", "ssh", "--dir", p, &first_size]));
    assert_eq!(at_first_after, at_first);
    let nested = ok(&cli(&[
        "tree",
        "--dir",
        p,
        "--under",
        "ssh/keys",
        &first_size,
    ]));
    assert_eq!(nested.lines().collect::<Vec<_>>(), vec![first_below[0]]);

    assert_eq!(ok(&cli(&["tree", "--dir", p, "--under", "hosts"])), "");
    assert_eq!(ok(&cli(&["tree", "--dir", p, "--under", "missing"])), "");
    assert_eq!(ok(&cli(&["tree", "--dir", p, "0", "--under", "ssh"])), "");
    let later = ok(&cli(&["tree", "--dir", p, "--under", "ssh"]));
    let earlier_config = first_below
        .iter()
        .copied()
        .find(|line| line.starts_with("ssh/sshd_config\t"))
        .unwrap();
    assert_ne!(later.trim_end(), earlier_config, "{later}");
    assert_eq!(ok(&cli(&["tree", "--dir", p])), full);

    let pack = std::fs::read(project.join(".sidecar/pack")).unwrap();
    let names = sidecar_names(&project);
    ok(&cli(&["tree", "--dir", p, "--under", "ssh"]));
    assert_eq!(std::fs::read(project.join(".sidecar/pack")).unwrap(), pack);
    assert_eq!(sidecar_names(&project), names);

    let absent = dir.path().join("absent");
    let missing_dir = cli(&["tree", "--dir", absent.to_str().unwrap(), "--under", "ssh"]);
    assert_eq!(missing_dir.status.code(), Some(1));
    assert!(missing_dir.stdout.is_empty());
    assert!(!absent.exists());

    let fresh = dir.path().join("fresh");
    let f = fresh.to_str().unwrap();
    for bad in [
        "",
        "/",
        "/ssh",
        "ssh/",
        "ssh//keys",
        ".",
        "..",
        "ssh/./keys",
        "ssh/../ssh",
    ] {
        let refused = cli(&["tree", "--dir", f, "--under", bad]);
        assert_eq!(refused.status.code(), Some(2), "{bad:?}");
        assert!(refused.stdout.is_empty(), "{bad:?}");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("is not a sidecar path"),
            "{bad:?}: {}",
            String::from_utf8_lossy(&refused.stderr)
        );
        let refused_err = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused_err.contains("open "), "{bad:?}: {refused_err}");
        assert!(!fresh.exists(), "{bad:?}");
        let sized = cli(&["tree", "--dir", f, "4", "--under", bad]);
        assert_eq!(sized.status.code(), Some(2), "{bad:?}");
        assert!(sized.stdout.is_empty(), "{bad:?}");
        assert!(!fresh.exists(), "{bad:?}");
    }

    let bad_size = cli(&["tree", "--dir", f, "nope", "--under", "ssh"]);
    assert_eq!(bad_size.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_size.stderr).contains("is not a number"),
        "{}",
        String::from_utf8_lossy(&bad_size.stderr)
    );
    let extra = cli(&["tree", "--dir", f, "--under", "ssh", "1", "2"]);
    assert_eq!(extra.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&extra.stderr).contains("at most one SIZE"),
        "{}",
        String::from_utf8_lossy(&extra.stderr)
    );
    assert!(!fresh.exists());

    let bare = cli(&["tree", "--dir", f, "--under"]);
    assert_eq!(bare.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bare.stderr).contains("--under needs a value"),
        "{}",
        String::from_utf8_lossy(&bare.stderr)
    );
    assert!(!fresh.exists());

    for other in [
        vec!["history", "--dir", p, "hosts", "--under", "ssh"],
        vec!["sync", "--dir", p, "--under", "ssh"],
        vec!["diff", "--dir", p, "0", "1", "--under", "ssh"],
        vec!["blob", "--dir", p, "--under", "ssh"],
        vec!["init", "--dir", f, "--under", "ssh"],
        vec!["snapshot", "--dir", p, "--under", "ssh"],
    ] {
        let unknown = cli(&other);
        assert_eq!(unknown.status.code(), Some(2), "{other:?}");
        assert!(
            String::from_utf8_lossy(&unknown.stderr).contains("unknown flag --under"),
            "{}",
            String::from_utf8_lossy(&unknown.stderr)
        );
    }
    assert!(!fresh.exists());
    assert_eq!(std::fs::read(project.join(".sidecar/pack")).unwrap(), pack);
}

fn sidecar_names(project: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(project.join(".sidecar"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}
