"""Exchange detached inclusion receipts with the sidecar using independent codecs."""

import argparse
from base64 import b64decode, b64encode
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from cbor2 import CBORTag, dumps, loads
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


ORIGIN = "example.org/inputs"


def verifier(key):
    raw = b"\x01" + key.public_key().public_bytes_raw()
    identifier = sha256(ORIGIN.encode() + b"\n" + raw).hexdigest()[:8]
    return f"{ORIGIN}+{identifier}+{b64encode(raw).decode()}"


def root_hash(entry, size, index, path):
    """Rebuild the tree head from the original leaf and RFC 9162 siblings."""
    if not 0 <= index < size:
        raise ValueError("entry outside tree")
    current = sha256(b"\x00" + entry).digest()
    last = size - 1
    for other in path:
        if last == 0 or len(other) != 32:
            raise ValueError("extra or malformed hash")
        if index & 1 or index == last:
            current = sha256(b"\x01" + other + current).digest()
            while index and not index & 1:
                index >>= 1
                last >>= 1
        else:
            current = sha256(b"\x01" + current + other).digest()
        index >>= 1
        last >>= 1
    if last:
        raise ValueError("incomplete path")
    return current


def exchange(tool, key, pem, base, project, file):
    def run(*args):
        return subprocess.check_output([tool, *args], timeout=30)

    raw = run("prove", "--dir", project, "--path", file.name)
    statement = json.loads(raw)
    proof = base / f"{file.name}.json"
    proof.write_bytes(raw)
    check = ["--proof", proof, "--trusted", verifier(key), "--blob-file", file]
    receipt = base / f"{file.name}.cbor"
    run("issue-receipt", "--key", pem, "--receipt", receipt, *check)

    # Read what the Rust signer produced. The detached payload is the
    # root computed from the saved change, including its original bytes.
    message = loads(receipt.read_bytes())
    assert message.tag == 18
    protected, unprotected, payload, signature = message.value
    headers = {1: -19, 15: {1: ORIGIN}, 395: 1}
    assert payload is None and loads(protected) == headers
    [encoded] = unprotected[396][-1]
    size, index, path = loads(encoded)
    assert (size, index) == (statement["size"], statement["index"])
    assert [item.hex() for item in path] == statement["inclusion"]
    assert sha256(file.read_bytes()).hexdigest() == statement["blob"]
    entry = statement["entry"].encode()
    assert json.loads(entry)["blob"] == statement["blob"]
    root = root_hash(entry, size, index, path)
    assert root.hex() == statement["root"]
    assert statement["checkpoint"].splitlines()[:3] == [
        ORIGIN,
        str(size),
        b64encode(root).decode(),
    ]
    key.public_key().verify(signature, dumps(["Signature1", protected, b"", root]))

    # Construct a fresh receipt from the proof fields with the other
    # encoder. The Rust verifier must accept it with the same input file.
    header = dumps(headers, canonical=True)
    siblings = [bytes.fromhex(h) for h in statement["inclusion"]]
    proof_bytes = dumps([statement["size"], statement["index"], siblings])
    proofs = {396: {-1: [proof_bytes]}}
    signed = key.sign(dumps(["Signature1", header, b"", root]))
    other = base / f"{file.name}.other.cbor"
    other.write_bytes(
        dumps(CBORTag(18, [header, proofs, None, signed]), canonical=True)
    )
    run("verify-proof", "--receipt", other, *check)
    assert other.read_bytes() == receipt.read_bytes()

    # Exchange an RFC 9943 SCITT Transparent Statement (alg=-19, receipts=394)
    # wrapping the exact same RFC 9942 inclusion receipt in both directions.
    bundle_path = base / f"{file.name}.scitt.json"
    run(
        "provenance-slsa",
        "--dir",
        project,
        "--path",
        file.name,
        "--key",
        pem,
        "--origin",
        ORIGIN,
        "--builder-id",
        "https://example.org/builder",
        "--out",
        bundle_path,
    )
    bundle = json.loads(bundle_path.read_text())
    scitt_raw = b64decode(bundle["scittReceiptCborB64"])
    outer = loads(scitt_raw)
    assert outer.tag == 18
    o_prot, o_unprot, o_payload, o_sig = outer.value
    kid = sha256(
        ORIGIN.encode() + b"\n" + key.public_key().public_bytes_raw()
    ).digest()[:8]
    expected_o_headers = {
        1: -19,
        3: "application/vnd.in-toto+json",
        4: kid,
        15: {1: ORIGIN, 2: f"{ORIGIN}#{index}"},
    }
    assert loads(o_prot) == expected_o_headers
    assert 395 not in loads(o_prot) and 396 not in o_unprot
    assert o_payload == bundle["statementJcs"].encode()
    key.public_key().verify(o_sig, dumps(["Signature1", o_prot, b"", o_payload]))
    [nested_receipt] = o_unprot[394]
    assert nested_receipt == receipt.read_bytes()

    # Build an RFC 9943 Transparent Statement with Python cbor2 + cryptography
    # and verify it with rfc9162-sidecar verify-scitt.
    py_o_prot = dumps(expected_o_headers, canonical=True)
    py_o_unprot = {394: [other.read_bytes()]}
    py_o_sig = key.sign(dumps(["Signature1", py_o_prot, b"", o_payload]))
    py_scitt = base / f"{file.name}.other.scitt.cbor"
    py_scitt.write_bytes(
        dumps(
            CBORTag(18, [py_o_prot, py_o_unprot, o_payload, py_o_sig]),
            canonical=True,
        )
    )
    run(
        "verify-scitt",
        "--receipt",
        py_scitt,
        "--trusted",
        verifier(key),
        "--root",
        root.hex(),
    )
    assert py_scitt.read_bytes() == scitt_raw
    return size


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sidecar", type=Path)
    args = parser.parse_args()
    tool = args.sidecar.resolve(strict=True)
    if not __debug__:
        raise RuntimeError("the receipt checks require Python assertions")
    with TemporaryDirectory() as folder:
        base = Path(folder)
        key = Ed25519PrivateKey.generate()
        pem = base / "test-key.pem"
        pem.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        sizes = set()
        for count in (2, 3, 4):
            project = base / f"tree-{count}"
            project.mkdir()
            files = [project / f"input-{count}-{n}" for n in range(count)]
            for file in files:
                file.write_text(file.name)
            subprocess.run([tool, "sync", "--dir", project], check=True, timeout=30)
            subprocess.run(
                [tool, "snapshot", "--dir", project, "--origin", ORIGIN, "--key", pem],
                check=True,
                timeout=30,
            )
            for file in files:
                sizes.add(exchange(tool, key, pem, base, project, file))
        assert any(s & (s - 1) for s in sizes)
        print("Checked nine receipts in both directions at sizes", sorted(sizes))


if __name__ == "__main__":
    main()
