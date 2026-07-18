"""
Correctness tests for the Proof of History clock.

Run:  python -m unittest -v test_poh
      python test_poh.py
"""

import unittest

from poh import (
    Entry,
    PohRecorder,
    build_sample_ledger,
    event_order,
    replay_entry,
    sha256,
    verify,
    verify_parallel,
)


class TestHashChain(unittest.TestCase):
    def test_chain_relation(self):
        """Pure ticks must satisfy h_{i+1} = sha256(h_i)."""
        poh = PohRecorder(b"seed")
        h0 = poh.hash
        poh.tick()
        self.assertEqual(poh.entries[0].hash, sha256(h0))
        h1 = poh.hash
        poh.tick()
        self.assertEqual(poh.entries[1].hash, sha256(h1))

    def test_record_mixes_data(self):
        """record() must fold sha256(data) into the final hash."""
        poh = PohRecorder(b"seed")
        prev = poh.hash
        e = poh.record(b"hello", "greeting")
        self.assertEqual(e.hash, sha256(prev + sha256(b"hello")))
        self.assertEqual(e.mixin, sha256(b"hello"))
        self.assertEqual(e.num_hashes, 1)

    def test_count_advances(self):
        poh = PohRecorder()
        poh.hash_ticks(37)
        poh.record(b"x")
        self.assertEqual(poh.count, 38)


class TestRoundTrip(unittest.TestCase):
    def test_honest_stream_verifies(self):
        poh = build_sample_ledger()
        ok, bad = verify(poh.genesis, poh.entries)
        self.assertTrue(ok)
        self.assertIsNone(bad)

    def test_parallel_matches_sequential(self):
        poh = build_sample_ledger()
        self.assertTrue(verify_parallel(poh.genesis, poh.entries))

    def test_empty_stream_verifies(self):
        self.assertEqual(verify(sha256(b"g"), []), (True, None))
        self.assertTrue(verify_parallel(sha256(b"g"), []))

    def test_replay_entry_matches_recorder(self):
        # replay_entry starts from the PREVIOUS entry's hash (here: genesis,
        # since no entry has been emitted yet) and replays all num_hashes.
        poh = PohRecorder(b"abc")
        prev = poh.hash            # genesis
        poh.hash_ticks(10)
        e = poh.record(b"data")
        self.assertEqual(e.num_hashes, 11)   # 10 ticks + 1 mixing hash
        self.assertEqual(replay_entry(prev, e), e.hash)

    def test_event_order_is_chain_order(self):
        poh = build_sample_ledger()
        labels = [lbl for _, lbl in event_order(poh.entries)]
        self.assertEqual(labels, ["alice->bob", "carol->dave", "eve->frank"])


class TestTamperDetection(unittest.TestCase):
    def setUp(self):
        self.poh = build_sample_ledger()

    def test_forged_event_data_detected(self):
        v = self.poh.entries[1]
        self.poh.entries[1] = Entry(v.num_hashes, v.hash,
                                    sha256(b"carol_pays_dave:9999"),
                                    v.count, "forged")
        ok, bad = verify(self.poh.genesis, self.poh.entries)
        self.assertFalse(ok)
        self.assertEqual(bad, 1)

    def test_reordered_events_detected(self):
        self.poh.entries[0], self.poh.entries[1] = \
            self.poh.entries[1], self.poh.entries[0]
        ok, _ = verify(self.poh.genesis, self.poh.entries)
        self.assertFalse(ok)

    def test_shortened_delay_detected(self):
        e = self.poh.entries[2]
        self.poh.entries[2] = Entry(e.num_hashes - 100, e.hash,
                                    e.mixin, e.count, e.label)
        ok, _ = verify(self.poh.genesis, self.poh.entries)
        self.assertFalse(ok)

    def test_extended_delay_detected(self):
        e = self.poh.entries[2]
        self.poh.entries[2] = Entry(e.num_hashes + 100, e.hash,
                                    e.mixin, e.count, e.label)
        ok, _ = verify(self.poh.genesis, self.poh.entries)
        self.assertFalse(ok)

    def test_flipped_hash_byte_detected(self):
        e = self.poh.entries[0]
        flipped = bytes([e.hash[0] ^ 0x01]) + e.hash[1:]
        self.poh.entries[0] = Entry(e.num_hashes, flipped,
                                    e.mixin, e.count, e.label)
        ok, bad = verify(self.poh.genesis, self.poh.entries)
        self.assertFalse(ok)
        self.assertEqual(bad, 0)

    def test_injected_event_detected(self):
        """Splicing a brand-new event into the middle breaks the chain."""
        forged = Entry(1, sha256(b"anything"),
                       sha256(b"mallory_pays_self:1000000"), 999, "injected")
        self.poh.entries.insert(1, forged)
        ok, _ = verify(self.poh.genesis, self.poh.entries)
        self.assertFalse(ok)

    def test_wrong_genesis_detected(self):
        ok, bad = verify(sha256(b"wrong-genesis"), self.poh.entries)
        self.assertFalse(ok)
        self.assertEqual(bad, 0)

    def test_tamper_also_caught_by_parallel_verifier(self):
        e = self.poh.entries[0]
        flipped = bytes([e.hash[0] ^ 0xFF]) + e.hash[1:]
        self.poh.entries[0] = Entry(e.num_hashes, flipped,
                                    e.mixin, e.count, e.label)
        self.assertFalse(verify_parallel(self.poh.genesis, self.poh.entries))


if __name__ == "__main__":
    unittest.main(verbosity=2)
