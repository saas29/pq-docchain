"""Step 7 review findings as executable repros. xfail(strict) = known open bug; remove marker when fixed.
See docs/REVIEW-mvp.md (F1..F3). Plus a gap-filler for the timestamp-order rule found by the mutation check."""
import json
from datetime import datetime, timedelta, timezone
import pytest
import _adapter as A

pytest.importorskip("fastapi")


def test_timestamp_before_prev_rejected_even_without_clock_check(chain, keys):
    """Mutation check showed rule 'ts >= previous' survived: clock-skew check masked it. Isolate it."""
    A.grow(chain, 1, keys[1], keys[0])
    old = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    b = A.build_block(chain, [A.make_tx("late")], keys[1], keys[0], timestamp=old)
    with pytest.raises(A.bc.InvalidBlockError):
        chain.add_block(b, check_clock=False)


@pytest.fixture
def client(tmp_path, keys):
    from fastapi.testclient import TestClient
    return TestClient(A.make_client(tmp_path, keys[0], keys[1]).app, raise_server_exceptions=False)


@pytest.mark.xfail(strict=True, reason="F1: NaN in metadata passes /submit, is committed, then /chain and /propose return 500 forever")
def test_f1_nan_metadata_does_not_brick_node(client):
    r = client.post("/submit", files={"file": ("a", b"q")}, data={"doc_id": "n", "metadata": '{"a":NaN}'})
    client.post("/propose")
    assert r.status_code == 400 or client.get("/chain").status_code == 200


@pytest.mark.xfail(strict=True, reason="F2: /receive_tx accepts any tx timestamp (any JSON type) and it is later reported as 'unaltered since T'")
@pytest.mark.parametrize("ts", ["not a date", {"a": 1}, "1999-01-01T00:00:00+00:00"])
def test_f2_receive_tx_rejects_bogus_timestamp(client, ts):
    r = client.post("/receive_tx", json={"doc_id": "x", "hash": "a" * 64, "metadata": {}, "timestamp": ts})
    assert r.status_code >= 400
