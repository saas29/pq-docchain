import sqlite3
import pytest
import _adapter as A


def test_mempool_fifo_and_limit():
    m = A.new_mempool()
    for i in range(5):
        m.add_transaction(A.sha(f"c{i}".encode()), f"d{i}", {})
    got = m.get_pending(3)
    assert [t["doc_id"] if isinstance(t, dict) else t.doc_id for t in got] == ["d0", "d1", "d2"]


def test_mempool_rejects_duplicate_doc_id():
    m = A.new_mempool()
    m.add_transaction(A.sha(b"a"), "d", {})
    with pytest.raises(Exception):
        m.add_transaction(A.sha(b"b"), "d", {})


def test_mempool_empty_get_pending():
    assert list(A.new_mempool().get_pending(10)) == []


def test_store_reload_keeps_chain_valid(tmp_path, keys):
    pk, sk = keys
    db = tmp_path / "l.db"
    c = A.store_open(db, [pk])
    A.grow(c, 5, sk, pk)
    del c
    c2 = A.store_open(db, [pk])  # "restart"
    assert len(A.blocks_of(c2)) == 6
    assert A.is_valid(c2)
    assert A.find(c2, "doc-3") == A.sha(b"content-3")


def test_store_can_continue_after_reload(tmp_path, keys):
    pk, sk = keys
    db = tmp_path / "l.db"
    c = A.store_open(db, [pk]); A.grow(c, 2, sk, pk); del c
    c2 = A.store_open(db, [pk]); A.grow(c2, 2, sk, pk, start=2)
    assert A.is_valid(c2)


def _db_tables_text_columns(db):
    con = sqlite3.connect(db)
    out = []
    for (t,) in con.execute("select name from sqlite_master where type='table'"):
        for r in con.execute(f"pragma table_info({t})"):
            out.append((t, r[1], r[2]))
    con.close()
    return out


def test_direct_sqlite_edit_detected_on_reload(tmp_path, keys):
    """Spec/step 12: editing the DB file behind the node's back must be caught by chain validation."""
    pk, sk = keys
    db = tmp_path / "l.db"
    c = A.store_open(db, [pk]); A.grow(c, 5, sk, pk); del c
    con = sqlite3.connect(db)
    changed = False
    for t, col, _ in _db_tables_text_columns(db):
        if "hash" in col.lower() and "prev" not in col.lower() and "block" not in col.lower():
            con.execute(f"update {t} set {col}=? where rowid=3", (A.sha(b"forged"),)); changed = True
    con.commit(); con.close()
    if not changed:  # tx stored as JSON blob in the block row
        con = sqlite3.connect(db)
        for t, col, typ in _db_tables_text_columns(db):
            if col.lower() in ("data", "block", "json", "body", "transactions", "txs"):
                con.execute(f"update {t} set {col}=replace({col}, '{A.sha(b'content-2')}', '{A.sha(b'forged')}') where rowid=3"); changed = True
        con.commit(); con.close()
    assert changed, "could not locate stored tx hash column; reconcile this test with store schema"
    try:
        c2 = A.store_open(db, [pk])
    except Exception:
        return  # refusing to load a tampered ledger is acceptable
    assert not A.is_valid(c2)


def test_store_is_append_only_no_update_api(tmp_path, keys):
    from pqchain import store as st
    names = " ".join(dir(st)).lower()
    assert "update" not in names and "delete" not in names, "store exposes mutation API (append-only violated)"
