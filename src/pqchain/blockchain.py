"""Blockchain: genesis, block acceptance (spec section D), chain validation, lookup.

Validation of a block (all must pass, otherwise ``InvalidBlockError`` and nothing is appended):
  1. ``block_hash`` equals the hash recomputed from the header.
  2. ML-DSA (or configured scheme) signature over ``bytes.fromhex(block_hash)`` verifies
     under ``proposer_pubkey``.
  3. ``prev_hash`` equals the hash of the local tip (and ``index`` is tip + 1).
  4. ``merkle_root`` equals the root recomputed from the included transactions.
  5. PoA: ``proposer_pubkey`` is in the authorised set (and, with ``round_robin=True``, equals
     ``authorized[index % n]``).
  6. Any failure rejects and discards; any success appends.
Extra rules from PLAN section 4: transaction shape, at most ``max_tx_per_block`` txs, no
duplicate ``doc_id`` (within a block or across the chain), timestamp must be valid ISO-8601,
not before the previous block, and (when a block is newly received) within the clock skew
(5 minutes) of the validator's clock.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from . import crypto_utils
from .block import Block, canonical_json, merkle_root

GENESIS_TIMESTAMP = "1970-01-01T00:00:00+00:00"
ZERO_HASH = "00" * 32
TX_FIELDS = {"doc_id", "hash", "timestamp", "metadata"}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class InvalidBlockError(ValueError):
    """A block failed validation."""


def parse_ts(ts: str) -> datetime:
    """Parse an ISO-8601 timestamp; naive values are taken as UTC."""
    if not isinstance(ts, str):
        raise InvalidBlockError("timestamp is not a string")
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError as e:
        raise InvalidBlockError(f"bad timestamp {ts!r}") from e
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def make_genesis() -> Block:
    g = Block(index=0, timestamp=GENESIS_TIMESTAMP, prev_hash=ZERO_HASH,
              merkle_root=merkle_root([]), transactions=[], proposer_pubkey=b"")
    g.block_hash = g.compute_hash()
    return g


class Blockchain:
    def __init__(self, authorized=(), scheme: str = crypto_utils.DEFAULT_SCHEME,
                 max_tx_per_block: int = 10, clock_skew: timedelta = timedelta(minutes=5),
                 store=None, clock: Optional[Callable[[], datetime]] = None,
                 blocks: Optional[list] = None, round_robin: bool = False):
        self.authorized: list[bytes] = [bytes(k) for k in authorized]
        self.scheme = scheme
        self.round_robin = round_robin
        self.max_tx_per_block = max_tx_per_block
        self.clock_skew = clock_skew
        self.store = store
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        if blocks is not None:
            self.chain: list[Block] = blocks
        elif store is not None and store.count() > 0:
            self.chain = store.load_blocks()
        else:
            self.chain = [make_genesis()]
            if store is not None:
                store.append_block(self.chain[0])

    # ---- queries ----
    @property
    def tip(self) -> Block:
        return self.chain[-1]

    def locate(self, doc_id: str):
        """Return ``(block, tx)`` for the document, or ``None``. Scans the live chain."""
        for b in self.chain:
            for t in b.transactions:
                if isinstance(t, dict) and t.get("doc_id") == doc_id:
                    return b, t
        return None

    def find_document(self, doc_id: str) -> Optional[str]:
        hit = self.locate(doc_id)
        return hit[1]["hash"] if hit else None

    def expected_proposer(self, index: int) -> Optional[bytes]:
        """Round-robin proposer for the block at ``index``: ``authorized[index % n]``."""
        return self.authorized[index % len(self.authorized)] if self.authorized else None

    # ---- validation ----
    def _check_txs(self, b: Block) -> None:
        if len(b.transactions) > self.max_tx_per_block:
            raise InvalidBlockError(f"more than {self.max_tx_per_block} transactions")
        seen = set()
        for t in b.transactions:
            if not (isinstance(t, dict) and set(t) == TX_FIELDS):
                raise InvalidBlockError("malformed transaction")
            if not (isinstance(t["doc_id"], str) and t["doc_id"] and t["doc_id"] == t["doc_id"].strip()):
                raise InvalidBlockError("bad doc_id (empty or surrounding whitespace)")
            if not (isinstance(t["hash"], str) and _HEX64.match(t["hash"])):
                raise InvalidBlockError("bad document hash")
            if not isinstance(t["metadata"], dict):
                raise InvalidBlockError("bad metadata")
            try:
                canonical_json(t)  # rejects NaN/Infinity and non-JSON values
            except (ValueError, TypeError) as e:
                raise InvalidBlockError(f"transaction is not canonical JSON: {e}") from e
            parse_ts(t["timestamp"])  # must be valid ISO-8601; the trusted time is the block timestamp
            if t["doc_id"] in seen:
                raise InvalidBlockError(f"duplicate doc_id {t['doc_id']!r} in block")
            seen.add(t["doc_id"])

    def _check_block(self, b: Block, prev: Block, known_ids: set, *, check_clock: bool) -> None:
        """Run all checks for ``b`` as the successor of ``prev``. Raises InvalidBlockError."""
        if not isinstance(b, Block):
            raise InvalidBlockError("not a block")
        if b.index != prev.index + 1:
            raise InvalidBlockError(f"index {b.index} != {prev.index + 1}")
        # rule 1: header hash
        if b.block_hash != b.compute_hash():
            raise InvalidBlockError("rule 1: block_hash does not match header")
        # rule 2: signature over the block hash
        try:
            msg = bytes.fromhex(b.block_hash)
        except ValueError as e:
            raise InvalidBlockError("rule 2: block_hash is not hex") from e
        if not crypto_utils.verify(b.proposer_pubkey, msg, b.signature, self.scheme):
            raise InvalidBlockError("rule 2: bad signature")
        # rule 3: chain link
        if b.prev_hash != prev.block_hash:
            raise InvalidBlockError("rule 3: prev_hash does not match tip")
        # rule 4: merkle root (transactions must be canonical-serialisable first)
        self._check_txs(b)
        if b.merkle_root != merkle_root(b.transactions):
            raise InvalidBlockError("rule 4: merkle_root mismatch")
        # rule 5: PoA authorised proposer
        if bytes(b.proposer_pubkey) not in self.authorized:
            raise InvalidBlockError("rule 5: proposer not authorised")
        if self.round_robin and bytes(b.proposer_pubkey) != self.expected_proposer(b.index):
            raise InvalidBlockError("rule 5: not this proposer's turn (round-robin)")
        # extra rules
        self._check_txs(b)
        for t in b.transactions:
            if t["doc_id"] in known_ids:
                raise InvalidBlockError(f"duplicate doc_id {t['doc_id']!r}")
        ts, prev_ts = parse_ts(b.timestamp), parse_ts(prev.timestamp)
        if ts < prev_ts:
            raise InvalidBlockError("timestamp earlier than previous block")
        now = self._clock()
        if check_clock and abs(ts - now) > self.clock_skew:
            raise InvalidBlockError("timestamp outside allowed clock skew")
        if not check_clock and ts - now > self.clock_skew:  # sync path: old blocks fine, future ones not
            raise InvalidBlockError("timestamp too far in the future")

    def add_block(self, block: Block, check_clock: bool = True) -> bool:
        """Validate and append. Returns True; raises InvalidBlockError (chain untouched) on failure.

        Pass ``check_clock=False`` when syncing old blocks from a peer.
        """
        known = {t["doc_id"] for b in self.chain for t in b.transactions}
        self._check_block(block, self.tip, known, check_clock=check_clock)
        if self.store is not None:
            self.store.append_block(block)
        self.chain.append(block)
        return True

    def validate_block_at(self, i: int) -> bool:
        """Checks 1-4 for one stored block against its predecessor (signature included)."""
        try:
            b, prev = self.chain[i], self.chain[i - 1]
            if i <= 0 or b.index != i:
                return False
            ids = {t["doc_id"] for x in self.chain[:i] for t in x.transactions}
            self._check_block(b, prev, ids, check_clock=False)
            return True
        except (InvalidBlockError, IndexError, KeyError, TypeError):
            return False

    def links_intact(self) -> bool:
        """Cheap whole-chain check: every header hash recomputes and every prev_hash links."""
        if not self.chain or self.chain[0] != make_genesis():
            return False
        for i in range(1, len(self.chain)):
            b, prev = self.chain[i], self.chain[i - 1]
            if b.index != i or b.prev_hash != prev.block_hash or b.block_hash != b.compute_hash():
                return False
        return True

    def validate_chain(self) -> bool:
        """Full end-to-end validation (genesis, every block, every signature)."""
        try:
            if not self.chain or self.chain[0] != make_genesis():
                return False
            known: set = set()
            for i in range(1, len(self.chain)):
                self._check_block(self.chain[i], self.chain[i - 1], known, check_clock=False)
                known.update(t["doc_id"] for t in self.chain[i].transactions)
            return True
        except (InvalidBlockError, KeyError, TypeError, AttributeError):
            return False
