# Proof of History Clock

**A Solana-style verifiable clock: one unbroken chain of SHA-256 hashes that timestamps events and proves the order they happened in.**

## What this is

Proof of History (PoH) is the *pre-consensus clock* that Solana runs underneath its actual consensus (Tower BFT). It is **not** a way to agree on state -- it is a way to agree on **time and order** cheaply, before anyone votes. A single leader hashes SHA-256 over and over in a tight loop, `h_{i+1} = sha256(h_i)`. Because that loop is inherently sequential and SHA-256 has no known shortcut, the position of a hash in the chain is a proof that a measurable amount of computation (and therefore wall-clock time) elapsed. Events are "stamped" into the stream by mixing their data into the running hash, which locks each event to a specific tick and makes reordering detectable. This is the same family of construction as a **Verifiable Delay Function (VDF)** -- see the disclaimer for the caveat on that label.

This repo is a compact, correct, dependency-free implementation of that idea so you can watch a stream get built, verified, and then broken by tampering.

## How it works

The clock is a sequence of SHA-256 hashes. There are two operations:

1. **Tick (advance time).** Perform a plain hash:

   ```
   h_{i+1} = sha256(h_i)
   ```

   Doing this N times costs N sequential steps. Nobody can precompute a future hash, and nobody can produce the sequence faster by adding cores -- it is a serial bottleneck. That serial cost is what makes the tick index a trustworthy timestamp.

2. **Record (stamp an event).** Fold the event into the chain at the current position:

   ```
   h_{i+1} = sha256( h_i || sha256(event_data) )
   ```

   From this hash onward, every future hash depends on the event. So the event is cryptographically pinned to tick `i+1`. You can't move it earlier (that needs a hash pre-image), you can't move it later (that needs a future hash), and you can't swap two events without recomputing the entire tail.

The leader periodically emits an **Entry** (a checkpoint), exactly like Solana's `Entry` type. Each entry stores `num_hashes` (how many hashes since the previous entry) and the resulting `hash`, plus the `mixin` = `sha256(event_data)` if the entry carried an event.

**Verification** replays the recorded entries from the genesis hash and checks every hash matches:

```
prev = genesis
for entry in entries:
    cur = prev
    repeat (num_hashes - 1) times:  cur = sha256(cur)
    if entry has a mixin:           cur = sha256(cur || mixin)
    else:                           cur = sha256(cur)   # one more plain hash
    assert cur == entry.hash
    prev = entry.hash
```

The crucial asymmetry: **generation is strictly sequential, but verification is embarrassingly parallel.** Each entry can be checked independently starting from the previous entry's recorded hash, so many cores can verify different segments of the stream simultaneously. `verify_parallel()` demonstrates that independence.

Note that PoH uses **no secret keys at all** -- its security comes purely from the sequential hardness of hashing, so this module never touches `random` or `secrets` (there is no key or nonce material to generate).

## Features

- `PohRecorder` -- the leader: `tick()`, `hash_ticks(n)`, and `record(event_data)`.
- Solana-style `Entry` checkpoints (`num_hashes`, `hash`, `mixin`, `count`).
- `verify()` -- sequential full-chain verification that returns the first bad index.
- `verify_parallel()` -- shows PoH's parallel-verification property (each entry checked independently).
- `event_order()` -- reads the proven ordering of events straight off the clock.
- `--demo` -- builds a stream with 3 events separated by verifiable delays, verifies it, then runs **4 tamper attacks** (forged event data, reordered events, shortened delay, flipped hash byte) and shows each one is detected.
- 16 unit tests covering the hash relation, round-trip, ordering, and 8 tamper/forgery cases.
- Pure Python standard library -- no third-party packages.

## Tech stack

- **Python 3.8+** (tested on 3.13)
- `hashlib` (SHA-256), `dataclasses`, `concurrent.futures` -- all standard library
- `unittest` for the test suite

## Installation

```bash
git clone https://github.com/arpitgupta369/proof-of-history-clock.git
cd proof-of-history-clock
# No dependencies to install -- pure standard library.
python --version   # 3.8 or newer
```

## Usage

Run the end-to-end demonstration:

```bash
python poh.py --demo
```

Expected output:

```
==================================================================
 Proof of History -- a verifiable SHA-256 clock (educational)
==================================================================

[1] Generated a PoH stream (strictly sequential hashing)
    genesis hash : bf3f20450275...
    total hashes : 654
    entries      : 4 (3 events + 1 closing tick)

    entry  count  kind    num_hashes  hash          event
    -----  -----  ------  ----------  ------------  -----------
        0    201  EVENT          201  6e786d0eeff4  alice->bob
        1    352  EVENT          151  1f3321be5c8c  carol->dave
        2    653  EVENT          301  e4576e9de400  eve->frank
        3    654  tick             1  835d55303828

[2] Event ordering proven by the clock (count = tick index):
    tick 201   : alice->bob
    tick 352   : carol->dave
    tick 653   : eve->frank

[3] Verification
    sequential verify : PASS
    parallel   verify : PASS

[4] Tamper tests (every one MUST be detected)
    (a) forged event amount  -> DETECTED (broke at entry 1)
    (b) reordered events      -> DETECTED (broke at entry 0)
    (c) shortened delay       -> DETECTED (broke at entry 2)
    (d) flipped 1 hash byte   -> DETECTED (broke at entry 0)

[5] Result: honest stream verifies, all 4 tampers caught -> OK
==================================================================
```

Run the test suite:

```bash
python -m unittest -v test_poh
```

Expected tail:

```
Ran 16 tests in 0.009s

OK
```

## Project structure

```
proof-of-history-clock/
├── poh.py           # Core: PohRecorder, Entry, verify(), verify_parallel(), --demo
├── test_poh.py      # 16 unit tests: hash relation, round-trip, ordering, tampering
├── README.md
├── LICENSE          # MIT
└── .gitignore
```

## Security / Educational disclaimer

**This is an educational / reference implementation. It is NOT audited, NOT constant-time, and NOT suitable for production or any system handling real funds.**

Specific simplifications and caveats (correctness of the demonstrated pipeline is the goal, not production parameters):

- **Tiny parameters.** The demo uses a few hundred hashes so it runs in milliseconds. Real Solana performs on the order of ~800,000 sequential hashes per 400 ms slot to make the delay meaningful.
- **"VDF" is a loose label.** PoH is frequently called a Verifiable Delay Function, but strictly it is not one: a true VDF verifies *exponentially faster* than it generates, whereas verifying a PoH stream costs the same number of hashes as producing it (it just parallelizes across cores). It is more precisely a *sequential verifiable delay chain*.
- **No consensus here.** PoH only provides a verifiable clock/ordering. It does not by itself prevent a malicious leader from withholding or censoring events, or from forking; that is the job of the surrounding consensus protocol.
- **Not constant-time and not side-channel hardened.** Do not treat any timing behavior here as safe.

For any use, keep it to learning, prototyping, and demonstration only.

---

Built by **Arpit Gupta** - [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
