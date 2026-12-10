import pytest
import _adapter as A

pytest.importorskip("fastapi")
pytest.importorskip("httpx")


@pytest.fixture
def client(tmp_path, keys):
    return A.make_client(tmp_path, keys[0], keys[1])


DOC = b"Transcript of Alice, GPA 3.9"


def submit(c, doc=DOC, doc_id="alice-2026"):
    return c.post("/submit", files={"file": ("t.pdf", doc)}, data={"doc_id": doc_id})


def verify(c, doc, doc_id="alice-2026"):
    return c.post(f"/verify/{doc_id}", files={"file": ("t.pdf", doc)})


def test_submit_propose_verify_ok(client):
    assert submit(client).status_code in (200, 201, 202)
    assert client.post("/propose").status_code == 200
    r = verify(client, DOC)
    assert r.status_code == 200
    assert "verified" in r.text.lower() and "tampered" not in r.text.lower()


def test_verify_altered_document_reports_tampered(client):
    submit(client); client.post("/propose")
    r = verify(client, DOC + b"!")
    assert "verified" not in r.text.lower().replace("unverified", "") or "tamper" in r.text.lower()
    assert "tamper" in r.text.lower() or "not" in r.text.lower()


def test_verify_one_bit_flip_detected(client):
    submit(client); client.post("/propose")
    flipped = bytes([DOC[0] ^ 1]) + DOC[1:]
    assert "tamper" in verify(client, flipped).text.lower()


def test_verify_unknown_id_not_found(client):
    r = verify(client, DOC, "ghost")
    assert r.status_code in (200, 404)
    assert "not found" in r.text.lower() or r.status_code == 404


def test_verify_before_propose_not_found_or_pending(client):
    submit(client)
    r = verify(client, DOC)
    assert "verified, unaltered" not in r.text.lower()  # still only in mempool, not on chain


def test_duplicate_submit_rejected(client):
    assert submit(client).status_code < 300
    assert submit(client, b"other").status_code >= 400


def test_propose_with_empty_mempool_is_clean(client):
    assert client.post("/propose").status_code < 500


def test_get_chain_lists_blocks(client):
    submit(client); client.post("/propose")
    r = client.get("/chain")
    assert r.status_code == 200
    assert len(r.json()["chain"] if isinstance(r.json(), dict) else r.json()) == 2


def test_receive_block_rejects_garbage(client):
    assert client.post("/receive_block", json={"junk": 1}).status_code in (400, 422)


def test_receive_block_rejects_tampered_block(client):
    submit(client); client.post("/propose")
    blk = client.get("/chain").json()
    blk = blk["chain"] if isinstance(blk, dict) else blk
    forged = dict(blk[-1]); forged["merkle_root"] = "00" * 32
    r = client.post("/receive_block", json=forged)
    assert r.status_code >= 400


def test_verify_fails_after_ledger_corruption(client, tmp_path):
    """Spec E: 'containing block's signature + chain link still validate' must be re-checked at query time."""
    import sqlite3
    submit(client); client.post("/propose")
    con = sqlite3.connect(tmp_path / "ledger.db")
    tabs = [t for (t,) in con.execute("select name from sqlite_master where type='table'")]
    con.close()
    assert tabs
    # in-memory chain is the node's truth; corrupt it via the API surface is impossible, so
    # this test only documents the expectation. See REVIEW: verify must re-run chain validation.
    pytest.skip("needs node internals; covered by test_chain_validation + test_mempool_store")
