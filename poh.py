"""
Proof of History (PoH) -- a Solana-style verifiable clock.

Core idea
---------
PoH is a *pre-consensus* clock. A single leader runs a long, unbroken chain of
sequential SHA-256 hashes:

        h_{i+1} = sha256(h_i)

Because SHA-256 is (believed to be) not invertible and cannot be parallelised,
producing N hashes takes N sequential steps -- it costs real wall-clock time and
real work. The chain is therefore a *verifiable delay sequence*: the index of a
hash is a proof that a certain amount of computation happened before it.

To *timestamp an event*, the leader mixes the event's data into the chain at the
current position:

        h_{i+1} = sha256(h_i || sha256(event_data))

After that point every future hash depends on the event, so the event is
cryptographically pinned to that index (that "tick"). You cannot move it earlier
(you'd need to know a past hash's pre-image) or later (you'd need to predict a
future hash), and you cannot reorder two events without recomputing the entire
tail of the chain.

Verification
------------
A verifier who is given the genesis hash and the recorded checkpoints (entries)
just recomputes the hashes and checks they match. Crucially, generation is
strictly sequential but verification is *embarrassingly parallel*: each entry can
be checked independently from the previous entry's recorded hash, so many CPU
cores can verify different segments at once.

SIMPLIFICATIONS (see README): parameters are tiny so the demo runs in well under
a second. Real Solana runs on the order of ~800k hashes per 400ms slot. PoH also
uses NO secret keys -- its security comes purely from the sequential hardness of
hashing, so this module never needs the `random`/`secrets` modules for key
material (there is none).

Educational / reference implementation. NOT audited. NOT for production.
"""

from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import List, Optional, Tuple


def sha256(data: bytes) -> bytes:
    """One SHA-256 compression over `data`, returning the 32-byte digest."""
    return hashlib.sha256(data).digest()


@dataclass
class Entry:
    """
    A recorded checkpoint in the PoH stream (mirrors Solana's `Entry`).

    num_hashes : how many sequential hashes were performed since the *previous*
                 entry to arrive at this entry's `hash`. When `mixin` is set the
                 final one of those hashes is the data-mixing hash.
    hash       : the PoH state (32 bytes) at this checkpoint.
    mixin      : sha256(event_data) that was folded in at the final hash, or None
                 for a pure "tick" checkpoint that only advances the clock.
    count      : absolute hash index since genesis (for human-readable ordering).
    label      : optional human label for the event (demo convenience only; it is
                 NOT part of what gets hashed -- only `mixin` is).
    """

    num_hashes: int
    hash: bytes
    mixin: Optional[bytes]
    count: int
    label: Optional[str] = None


class PohRecorder:
    """The leader side: runs the hash chain and emits entries."""

    def __init__(self, seed: bytes = b"proof-of-history"):
        # The genesis hash is public; there is nothing secret in PoH.
        self.genesis: bytes = sha256(b"PoH-genesis:" + seed)
        self.hash: bytes = self.genesis
        self.count: int = 0        # absolute hashes since genesis
        self.num_hashes: int = 0   # hashes since the last emitted entry
        self.entries: List[Entry] = []

    def _hash_once(self) -> None:
        self.hash = sha256(self.hash)
        self.count += 1
        self.num_hashes += 1

    def hash_ticks(self, n: int) -> None:
        """Advance the clock by `n` pure hashes (no checkpoint emitted)."""
        for _ in range(n):
            self._hash_once()

    def tick(self) -> Entry:
        """Emit a pure tick entry: one hash, no data, then checkpoint."""
        self._hash_once()
        entry = Entry(self.num_hashes, self.hash, None, self.count)
        self.entries.append(entry)
        self.num_hashes = 0
        return entry

    def record(self, event_data: bytes, label: Optional[str] = None) -> Entry:
        """
        Timestamp `event_data` at the current position by mixing it in:

            hash = sha256(prev_hash || sha256(event_data))

        Returns the emitted entry.
        """
        mixin = sha256(event_data)
        self.hash = sha256(self.hash + mixin)
        self.count += 1
        self.num_hashes += 1
        entry = Entry(self.num_hashes, self.hash, mixin, self.count, label)
        self.entries.append(entry)
        self.num_hashes = 0
        return entry


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #

def replay_entry(prev_hash: bytes, entry: Entry) -> bytes:
    """
    Recompute the PoH hash for `entry` starting from `prev_hash`.

    Performs `entry.num_hashes` sequential hashes; if the entry carries a mixin,
    the LAST of those hashes folds the mixin in (matching PohRecorder.record).
    """
    cur = prev_hash
    if entry.mixin is None:
        for _ in range(entry.num_hashes):
            cur = sha256(cur)
    else:
        for _ in range(entry.num_hashes - 1):
            cur = sha256(cur)
        cur = sha256(cur + entry.mixin)
    return cur


def verify(genesis: bytes, entries: List[Entry]) -> Tuple[bool, Optional[int]]:
    """
    Sequentially verify the whole chain.

    Returns (ok, bad_index). If ok is False, bad_index is the position of the
    first entry whose recomputed hash did not match.
    """
    prev = genesis
    for i, entry in enumerate(entries):
        if replay_entry(prev, entry) != entry.hash:
            return False, i
        prev = entry.hash
    return True, None


def verify_parallel(genesis: bytes, entries: List[Entry], workers: int = 4) -> bool:
    """
    The same check, but exploiting PoH's key property: each entry can be
    verified INDEPENDENTLY from the previous entry's recorded hash. Generation
    is strictly sequential; verification is embarrassingly parallel.

    (We use threads here purely to demonstrate independence -- CPython's GIL
    means this is not a real speed-up; production verifiers split the stream
    across processes/cores.)
    """
    if not entries:
        return True
    prev_hashes = [genesis] + [e.hash for e in entries[:-1]]

    def _check(pair: Tuple[bytes, Entry]) -> bool:
        prev, entry = pair
        return replay_entry(prev, entry) == entry.hash

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(_check, zip(prev_hashes, entries))
    return all(results)


def event_order(entries: List[Entry]) -> List[Tuple[int, str]]:
    """Return (count, label) for every data-carrying entry, in chain order."""
    return [(e.count, e.label or "<event>") for e in entries if e.mixin is not None]


# --------------------------------------------------------------------------- #
# Demo
# --------------------------------------------------------------------------- #

def _hx(b: bytes, n: int = 12) -> str:
    """Short hex preview of a hash for console output."""
    return b.hex()[:n]


def build_sample_ledger(seed: bytes = b"blockchain-lab") -> PohRecorder:
    """
    Build a small PoH stream with three events separated by verifiable delays.
    The gaps (hash_ticks) are the 'time' that provably elapsed between events.
    """
    poh = PohRecorder(seed)
    poh.hash_ticks(200)                       # ~time passes before first event
    poh.record(b"alice_pays_bob:5", "alice->bob")
    poh.hash_ticks(150)                       # more time passes
    poh.record(b"carol_pays_dave:2", "carol->dave")
    poh.hash_ticks(300)                       # more time passes
    poh.record(b"eve_pays_frank:9", "eve->frank")
    poh.tick()                                # closing checkpoint
    return poh


def run_demo() -> None:
    print("=" * 66)
    print(" Proof of History -- a verifiable SHA-256 clock (educational)")
    print("=" * 66)

    poh = build_sample_ledger()
    print("\n[1] Generated a PoH stream (strictly sequential hashing)")
    print("    genesis hash : %s..." % _hx(poh.genesis))
    print("    total hashes : %d" % poh.count)
    print("    entries      : %d (3 events + 1 closing tick)" % len(poh.entries))

    print("\n    entry  count  kind    num_hashes  hash          event")
    print("    -----  -----  ------  ----------  ------------  -----------")
    for i, e in enumerate(poh.entries):
        kind = "EVENT" if e.mixin is not None else "tick"
        print("    %5d  %5d  %-6s  %10d  %s  %s"
              % (i, e.count, kind, e.num_hashes, _hx(e.hash),
                 e.label or ""))

    print("\n[2] Event ordering proven by the clock (count = tick index):")
    for count, label in event_order(poh.entries):
        print("    tick %-5d : %s" % (count, label))

    ok, bad = verify(poh.genesis, poh.entries)
    okp = verify_parallel(poh.genesis, poh.entries)
    print("\n[3] Verification")
    print("    sequential verify : %s" % ("PASS" if ok else "FAIL @%d" % bad))
    print("    parallel   verify : %s" % ("PASS" if okp else "FAIL"))

    print("\n[4] Tamper tests (every one MUST be detected)")

    # (a) Alter an event's data -> its recorded hash no longer matches.
    t = build_sample_ledger()
    victim = t.entries[1]                      # the 'carol->dave' event
    t.entries[1] = Entry(victim.num_hashes,
                         victim.hash,           # keep old hash
                         sha256(b"carol_pays_dave:2000000"),  # swap the data
                         victim.count, "carol->dave(FORGED)")
    ok_a, bad_a = verify(t.genesis, t.entries)
    print("    (a) forged event amount  -> %s (broke at entry %s)"
          % ("DETECTED" if not ok_a else "MISSED!", bad_a))

    # (b) Reorder two events -> the chain no longer replays.
    t = build_sample_ledger()
    t.entries[0], t.entries[1] = t.entries[1], t.entries[0]
    ok_b, bad_b = verify(t.genesis, t.entries)
    print("    (b) reordered events      -> %s (broke at entry %s)"
          % ("DETECTED" if not ok_b else "MISSED!", bad_b))

    # (c) Shorten a delay (claim less time passed) -> hash count mismatch.
    t = build_sample_ledger()
    e2 = t.entries[2]                           # 'eve->frank', reached after 300 ticks
    t.entries[2] = Entry(e2.num_hashes - 250,   # pretend the delay was tiny
                         e2.hash, e2.mixin, e2.count, e2.label)
    ok_c, bad_c = verify(t.genesis, t.entries)
    print("    (c) shortened delay       -> %s (broke at entry %s)"
          % ("DETECTED" if not ok_c else "MISSED!", bad_c))

    # (d) Flip one byte of a recorded hash.
    t = build_sample_ledger()
    e0 = t.entries[0]
    flipped = bytes([e0.hash[0] ^ 0x01]) + e0.hash[1:]
    t.entries[0] = Entry(e0.num_hashes, flipped, e0.mixin, e0.count, e0.label)
    ok_d, bad_d = verify(t.genesis, t.entries)
    print("    (d) flipped 1 hash byte   -> %s (broke at entry %s)"
          % ("DETECTED" if not ok_d else "MISSED!", bad_d))

    all_caught = not (ok_a or ok_b or ok_c or ok_d)
    print("\n[5] Result: honest stream verifies, all 4 tampers caught -> %s"
          % ("OK" if (ok and all_caught) else "FAILURE"))
    print("=" * 66)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Solana-style Proof of History clock (educational).")
    parser.add_argument("--demo", action="store_true",
                        help="run the end-to-end demonstration")
    args = parser.parse_args()

    if args.demo:
        run_demo()
    else:
        parser.print_help()
