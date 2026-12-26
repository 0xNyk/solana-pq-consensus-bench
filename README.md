# Solana 200 ms Post-Quantum Consensus Benchmark (SIMD-0772 vs Aerie vs Quantumglow Ax)

I built this reproducible Rust and Lean 4 benchmark suite to stress-test all three post-quantum finality paths for Solana's 200 ms Alpenglow slots (SIMD-0525) against live Solana mainnet-beta validator stake weights (Epoch 1121, Dec 21, 2026: **641 active validators**, **413.48M SOL** stake, **432,000 slots/epoch**).

Every timing, byte size, and memory figure below was compiled and executed natively in `--release` on an **8-core Intel Xeon (x86_64, full AVX-512, AVX2, SHA-NI, 15 GiB RAM)** using **Rust 1.100.1** and **Lean 4.36.0**. Multi-validator `Ax` cache totals above 15 GiB are explicitly labeled as exact linear scalings from the measured per-validator allocation (`128.54 MiB/validator`).

![Solana 200 ms PQ Consensus Benchmark Card](assets/simd0772-consensus-bench-card.png)

> **Update, December 23, 2026.** The SIMD-0772 results below and in the image are for the draft at `2d40958`. The version merged on December 23 changed three things they depend on:
>
> - The chunk header is 44 bytes, not 76, so a vote is 2,552 bytes instead of 2,648.
> - Receivers must drop chunks from peers outside the epoch's validator set, so the flood of incomplete chunks below now needs an admitted validator. The proposal says verifiers should bound the resources spent on malformed or duplicate messages, but sets no limit.
> - Registration includes a proof of possession. The proposal puts the v1 transaction at 4,019 bytes when the withdrawer pays and 4,115 bytes with a separate payer, which is 19 bytes over the 4,096-byte limit. Our 4,009 and 4,105 below were slightly low, but the conclusion is the same.
>
> The key reuse forgery needs a validator that already signed two conflicting votes for one slot, which is misbehaviour under any signature scheme.

## Key Findings

1. **Aerie Falcon-512 (`a16z/aerie@49b6c21`) fits inside a 200 ms Solana slot up to `N = 128` signatures on 8 cores, and AVX2 beat AVX-512 on Xeon.**
   - Live Solana mainnet reaches SIMD-0772's 60% quorum with the **top 58 validators** (60.22% stake) and Alpenglow's 80% fast finality with the **top 131 validators** (80.13% stake).
   - At `N = 64` (covering the real 58-validator 60% quorum), Aerie proves in **130.5 ms** (per-record salt) / **117.8 ms** (common salt), verifies in **11.6 ms** (8T) / **31.1 ms** (1T), and produces a **61.85 KiB** proof (**59.35 KiB** common-salt).
   - At `N = 128`, Aerie still fits at **142.5 ms** / **134.8 ms**. The 200 ms slot crossover occurs at `N = 256` (**205.9 ms**). At full mainnet (`N = 641`, padded to 1,024 rows), proving takes **270.6 ms** (**256.8 ms** common-salt); at the 1,500 VAT cap (padded to 2,048 rows), **363.1 ms**.
   - **Hardware surprise:** On this Xeon, `AERIE_SIMD_BACKEND=avx2` beat `avx512` at `N = 641` (**249.2 ms** vs **270.6 ms**) and `N = 1,024` (**264.4 ms** vs **288.7 ms**) due to AVX-512 turbo frequency downclocking while Akita PCS dominates prover time.
   - **100-epoch new-node bootstrap (answers PR #772 `t-nelson` #8):** Raw ML-DSA-44 proofs require **13.39 MiB** (58 validators), **147.94 MiB** (641 validators), or **346.18 MiB** (1,500 VAT). Aerie shrinks 100-epoch bootstrap to **6.04 MiB** (N=64), **8.48 MiB** (N=641, **17.4x smaller**), or **11.85 MiB** (N=1,500, **29.2x smaller**), and down to **5.80 to 6.14 MiB** in common-salt mode (up to **56.4x smaller**).

2. **SIMD-0772 (`2d40958`) has three concrete operational failure modes on its 3-chunk QUIC datagrams.**
   - **3-chunk packet-loss cliff:** Each 2,420 B ML-DSA-44 vote is split across 3 unreliable QUIC datagrams (`1,156 B + 1,156 B + 336 B = 2,648 B`) with no FEC and no retransmission. Under 80% online honest participation (Alpenglow's 20% offline/Byzantine resilience), single-slot 60% quorum hit rate drops from **99.36%** at 5% datagram loss (p99 stall 1 slot = 200 ms) to **49.16%** at 10% loss (p95 stall 5 slots, **p99 stall 7 slots = 1,400 ms**, max 10 slots = 2,000 ms).
   - **2-of-3 incomplete-chunk reassembly RAM bomb:** Because SIMD-0772 specifies no reassembly cap or VAT pre-filter, flooding 500,000 incomplete 2-of-3 chunks expands an unbounded reassembly table to **1,211.13 MiB (1.18 GiB) real VmRSS delta** (1,234.05 MiB estimated heap) in 911.07 ms. A VAT-filtered bounded table (`|VAT| = 641`, `W = 4` slots/validator) stays flat at **2,564 entries = 6.33 MiB** (**195x smaller**) and ingests the same 500k flood in **43.81 ms** (**20.8x faster**).
   - **ML-DSA-44 PoP overflows the 4,096 B v1 tx limit by 9 bytes with 2 signers (answers `t-nelson` #4 and `bw-solana` #20):** Adding a 2,420 B ML-DSA-44 Proof-of-Possession to `RegisterMlDsa44Pubkey` (`3,736 B` instruction data) serializes to **4,009 B** (+87 B headroom) with 1 Ed25519 signer (withdrawer = funder), but **4,105 B** (**-9 B overflow**) when withdrawer and funder are separate signers as allowed by SIMD-0772. Under v2 (8,192 B), 2 signers + PoP fits cleanly at **4,121 B** (+4,071 B headroom).

3. **Quantumglow `Ax` (Alpenglow v1.2 Section 5.2) verifies in 2.33 ms for 641 validators, but hits a 24x mainnet epoch-cache cliff and fails under failover key reuse.**
   - My open-source `Ax` prototype (192-bit truncated SHA-256 W-OTS+, `w = 32`, target-sum `781`, `952 B` full sig, `24 B` zero-bit reveal) verifies **641 signatures in 2.327 ms (8T)** / 16.829 ms (1T) and **1,000 signatures in 3.383 ms (8T)** / 26.299 ms (1T).
   - **24x epoch-cache cliff:** Alpenglow v1.2 Section 5.2 sized the pre-exchanged one-time pubkey cache at `18,000` slots/epoch (`5.36 MiB/validator` = `3.35 GiB` for 641 validators). Live mainnet and SIMD-0525 keep **`432,000` slots/epoch**, which measures **128.54 MiB per validator** and scales linearly to **80.46 GiB per node** across 641 mainnet validators and **188.29 GiB per node** across 1,500 VAT validators. Even 1-hour sub-epochs (18,000 slots at 200 ms) require `3.35 GiB/hr` to `7.85 GiB/hr` of reliable all-to-all pubkey broadcast.
   - **Working failover key-reuse forgery PoC:** Reusing a single slot's `Ax` W-OTS+ key across conflicting block IDs during a primary/backup failover loop leaks lower hash-chain nodes; my extractor forged a brand-new `FORGED_BLOCK_ID!` (target sum 781) with zero secret-key access, and `ax_verify()` returned `true`.

4. **Lean 4.36.0 Formal Proofs (8/8 Theorems, 0 `sorry`, 0 Custom Axioms).**
   - `lean/SolanaPQ/ConsensusBenchBounds.lean` proves: (1) arithmetic for the quorum and stall thresholds under packet loss, plus `q^3 <= q * P^2`, (2) that any two sets with 60% of one epoch's stake share an honest validator, and an `O(epochs)` size bound, (3) that if each VAT member holds at most `W` entries, the members hold at most `|VAT| * W` in total, and (4) that an attacker who has a lower node in every chain can compute the higher ones.
   - It doesn't model an Aerie certificate, whose soundness is assumed, or a reassembly table that receives chunks from outside the VAT.
   - A companion AnTT (`anthropics/rattle`) proof module is included at `antt/src/Lib.antt`.

## Reproducing Locally

```bash
# 1. Components A & C (SIMD-0772 + Quantumglow Ax)
cargo test --release
cargo run --release

# 2. Component B (Aerie Falcon-512 native AVX-512/AVX2/Scalar)
git clone https://github.com/a16z/aerie.git aerie-upstream && cd aerie-upstream && git checkout 49b6c21
cargo bench --locked -p aerie-bench --features "falcon-bench aerie-simd/backend-override" --bench falcon -- 64

# 3. Component D (Lean 4.36.0 formal proofs)
cd lean && lake build
```
