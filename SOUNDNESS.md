# Formal verification in quic-rattle: scope, assumptions, risks

This page says what the proofs are about, what they take for granted, and where they could
mislead you. It follows the one of
[libp2p-rattle](https://github.com/jiayaoqijia/libp2p-rattle/blob/main/SOUNDNESS.md).

What you would like to know is: *this code speaks QUIC and libp2p over it, and nobody can
fool or stop it.* What is proved is less: *no input makes it panic, run forever or have
undefined behavior.*

## What is proved

| Code | Claim | Where it is made |
|---|---|---|
| All 4 crates in `crates/` | No function panics, and each one ends, whatever its input: datagrams, times and randomness | `#![total]` in `src/total.rt` |

There are no unproved modules, no axioms, no foreign code and no `unsafe`. You can check
that, and that no crate is left out. All of these print nothing:

```bash
grep -rnE "proved|axioms|cc_deps" --include=BUILD.bazel crates
grep -rnE "\b(unsafe|extern)\b" --include='*.rs' --include='*.rt' crates
grep -L '^#!\[total\]' crates/*/src/total.rt
```

`tools/break_proofs.py` breaks the code in 12 places and shows that the build refuses each, and
makes 2 harmless changes that it accepts. The proofs are checked by `bazel build //...`, which
fails if one doesn't hold. The crates
below these, in tls-rattle, libp2p-rattle and Rattle's library, have their own proofs, which
the same build checks.

## What is not proved

| Property | What there is instead |
|---|---|
| The protocols are right: QUIC's packets, its recovery and its streams, and libp2p's certificates | The vectors of RFCs 9000 and 9001, a simulated network with loss, reordering, duplicates and delays, damaged and made-up datagrams, and runs with other clients ([README.md](README.md#tests)) |
| Nobody can pose as another node, or read a connection | Tests with wrong certificates and keys and changed bytes. TLS's handshake has no proof here. |
| AES-GCM, ChaCha20-Poly1305 and HKDF compute the right thing | RFC 9001's vectors, and what tls-rattle and openssl-rattle say of them |
| What a peer can make a node keep | Limits in the code: the windows of `Config`, at most 1024 gaps in what came, memory for what waits behind a gap only where something came (in blocks of 4 KiB), 4096 packets in flight, 4096 events that wait for the handshake, 8192 routes in an endpoint. Tests flood a connection with Initials, gaps and PINGs. Nothing proves a bound, and a program that runs out of memory stops. |
| How long a call takes | Each one ends. Nothing is proved about how soon. Tests check that small frames cost little whatever waits: STREAM frames with a window of data behind a gap, and ACK frames with thousands of packets in flight. |
| Secrets don't leak through time or memory | Nothing is wiped from memory, and nothing claims constant time here. |
| What Cargo builds | Nothing. Those programs rely on `rustc`. Use Cargo for tests and Bazel for the rest. |

## What the caller has to do right

- **Randomness.** The connection ids, the keys of the endpoint and the `Entropy` of TLS have
  to be new and unpredictable. Nothing can check that.
- **Time.** The times that are given have to go forward. A time that goes back makes
  timers late, but can't make a call panic.
- **Addresses.** The endpoint lets a connection's datagrams in by its connection id. It is up
  to the caller to drop those from another address, as connections here don't move.
