use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::Instant;

/// Alpenglow v1.2 Section 5.2 Quantumglow Ax parameters:
/// - 192-bit security (NIST Category 3) => 24-byte hash values and 24-byte public keys.
/// - Winternitz width w = 32 (5 bits per digit => base-32 digits in 0..=31).
/// - 192 bits / 5 bits = 38.4 => 39 base-32 message digits (L = 39 chains).
/// - Target-sum grinding: find 16-byte nonce r such that sum(digits(H(r || msg))) == TARGET_SUM (781).
/// - Signature size: 16 B nonce + 39 * 24 B = 16 + 936 = 952 bytes (exact match to Alpenglow v1.2 §5.2!).
/// - Fits inside 1,120 B QUIC datagram payload budget (1,160 B QUIC datagram - 40 B header/payload).
pub const AX_HASH_BYTES: usize = 24;
pub const AX_NONCE_BYTES: usize = 16;
pub const AX_W: usize = 32;
pub const AX_CHAINS: usize = 39;
pub const AX_TARGET_SUM: usize = 781;
pub const AX_SIG_BYTES: usize = AX_NONCE_BYTES + AX_CHAINS * AX_HASH_BYTES; // 952 B
pub const AX_ZERO_BIT_SIG_BYTES: usize = AX_HASH_BYTES; // 24 B
pub const AX_KEYS_PER_SLOT: usize = 13; // 9 W-OTS+ + 4 zero-bit commitments
pub const AX_PAPER_EPOCH_SLOTS: usize = 18_000;
pub const AX_MAINNET_EPOCH_SLOTS: usize = 432_000;

#[inline]
fn h24(domain: u8, a: &[u8], b: &[u8]) -> [u8; AX_HASH_BYTES] {
    let mut hasher = Sha256::new();
    hasher.update([domain]);
    hasher.update(a);
    hasher.update(b);
    let digest = hasher.finalize();
    let mut out = [0u8; AX_HASH_BYTES];
    out.copy_from_slice(&digest[..AX_HASH_BYTES]);
    out
}

#[inline]
fn chain_step(seed: &[u8; AX_HASH_BYTES], chain_idx: u8, step: u8) -> [u8; AX_HASH_BYTES] {
    let mut hasher = Sha256::new();
    hasher.update([0x01, chain_idx, step]);
    hasher.update(seed);
    let digest = hasher.finalize();
    let mut out = [0u8; AX_HASH_BYTES];
    out.copy_from_slice(&digest[..AX_HASH_BYTES]);
    out
}

#[inline]
fn eval_chain(start: &[u8; AX_HASH_BYTES], chain_idx: u8, from_step: u8, steps: u8) -> [u8; AX_HASH_BYTES] {
    let mut cur = *start;
    for s in from_step..(from_step + steps) {
        cur = chain_step(&cur, chain_idx, s);
    }
    cur
}

/// Extract 39 base-32 digits (5 bits each = 195 bits, using 24-byte = 192-bit digest + 3 zero pad bits)
/// and return (digits, digit_sum).
pub fn message_digits(nonce: &[u8; AX_NONCE_BYTES], msg: &[u8]) -> ([u8; AX_CHAINS], usize) {
    let digest = h24(0x02, nonce, msg);
    let mut digits = [0u8; AX_CHAINS];
    let mut sum = 0usize;
    for i in 0..AX_CHAINS {
        let bit_pos = i * 5;
        let byte_idx = bit_pos / 8;
        let bit_off = bit_pos % 8;
        let b0 = digest[byte_idx] as u16;
        let b1 = if byte_idx + 1 < AX_HASH_BYTES {
            digest[byte_idx + 1] as u16
        } else {
            0
        };
        let combined = b0 | (b1 << 8);
        let d = ((combined >> bit_off) & 0x1f) as u8;
        digits[i] = d;
        sum += d as usize;
    }
    (digits, sum)
}

#[derive(Clone)]
pub struct AxOtsKeypair {
    pub secret_seeds: [[u8; AX_HASH_BYTES]; AX_CHAINS],
    pub public_tips: [[u8; AX_HASH_BYTES]; AX_CHAINS],
    pub public_key: [u8; AX_HASH_BYTES],
}

#[derive(Clone)]
pub struct AxOtsSignature {
    pub nonce: [u8; AX_NONCE_BYTES],
    pub nodes: [[u8; AX_HASH_BYTES]; AX_CHAINS],
}

impl AxOtsSignature {
    pub fn to_bytes(&self) -> [u8; AX_SIG_BYTES] {
        let mut out = [0u8; AX_SIG_BYTES];
        out[0..AX_NONCE_BYTES].copy_from_slice(&self.nonce);
        for i in 0..AX_CHAINS {
            let off = AX_NONCE_BYTES + i * AX_HASH_BYTES;
            out[off..off + AX_HASH_BYTES].copy_from_slice(&self.nodes[i]);
        }
        out
    }
}

impl AxOtsKeypair {
    pub fn generate(master_seed: &[u8; 32], slot: u64, key_idx: u8) -> Self {
        let mut secret_seeds = [[0u8; AX_HASH_BYTES]; AX_CHAINS];
        let mut public_tips = [[0u8; AX_HASH_BYTES]; AX_CHAINS];
        let mut pk_hasher = Sha256::new();
        pk_hasher.update([0x03]);
        for i in 0..AX_CHAINS {
            let mut tag = [0u8; 10];
            tag[0..8].copy_from_slice(&slot.to_le_bytes());
            tag[8] = key_idx;
            tag[9] = i as u8;
            let sk_i = h24(0x00, master_seed, &tag);
            let tip_i = eval_chain(&sk_i, i as u8, 0, (AX_W - 1) as u8);
            secret_seeds[i] = sk_i;
            public_tips[i] = tip_i;
            pk_hasher.update(tip_i);
        }
        let d = pk_hasher.finalize();
        let mut public_key = [0u8; AX_HASH_BYTES];
        public_key.copy_from_slice(&d[..AX_HASH_BYTES]);
        Self {
            secret_seeds,
            public_tips,
            public_key,
        }
    }

    /// Sign with target-sum grinding: find nonce where sum(digits) == AX_TARGET_SUM (781).
    /// Each chain i reveals node at step d_i (verifier advances (w - 1) - d_i steps to reach tip).
    /// Higher target sum (781 vs expected 604) means verifier does fewer steps (39*31 - 781 = 428 hashes vs 605)!
    pub fn sign(&self, msg: &[u8]) -> (AxOtsSignature, u64) {
        let mut counter: u64 = 0;
        let mut nonce = [0u8; AX_NONCE_BYTES];
        let digits = loop {
            nonce[0..8].copy_from_slice(&counter.to_le_bytes());
            let (d, sum) = message_digits(&nonce, msg);
            if sum == AX_TARGET_SUM {
                break d;
            }
            counter += 1;
        };
        let mut nodes = [[0u8; AX_HASH_BYTES]; AX_CHAINS];
        for i in 0..AX_CHAINS {
            nodes[i] = eval_chain(&self.secret_seeds[i], i as u8, 0, digits[i]);
        }
        (AxOtsSignature { nonce, nodes }, counter + 1)
    }
}

pub fn ax_verify(pk: &[u8; AX_HASH_BYTES], msg: &[u8], sig: &AxOtsSignature) -> bool {
    let (digits, sum) = message_digits(&sig.nonce, msg);
    if sum != AX_TARGET_SUM {
        return false;
    }
    let mut pk_hasher = Sha256::new();
    pk_hasher.update([0x03]);
    for i in 0..AX_CHAINS {
        let rem = ((AX_W - 1) as u8).saturating_sub(digits[i]);
        let tip = eval_chain(&sig.nodes[i], i as u8, digits[i], rem);
        pk_hasher.update(tip);
    }
    let d = pk_hasher.finalize();
    &d[..AX_HASH_BYTES] == pk
}

/// Zero-bit commitment (skip / skip-fallback / final vote): 24-byte secret reveal.
pub fn ax_zero_bit_keygen(master_seed: &[u8; 32], slot: u64, key_idx: u8) -> ([u8; AX_HASH_BYTES], [u8; AX_HASH_BYTES]) {
    let mut tag = [0u8; 9];
    tag[0..8].copy_from_slice(&slot.to_le_bytes());
    tag[8] = key_idx;
    let secret = h24(0x04, master_seed, &tag);
    let pub_commit = h24(0x05, &secret, &tag);
    (secret, pub_commit)
}

pub fn ax_zero_bit_verify(pub_commit: &[u8; AX_HASH_BYTES], slot: u64, key_idx: u8, secret: &[u8; AX_HASH_BYTES]) -> bool {
    let mut tag = [0u8; 9];
    tag[0..8].copy_from_slice(&slot.to_le_bytes());
    tag[8] = key_idx;
    &h24(0x05, secret, &tag) == pub_commit
}

#[derive(Serialize, Debug)]
pub struct AxFailoverForgeryResult {
    pub reused_key_forged: bool,
    pub forged_sig_verifies: bool,
    pub msg_a_sum: usize,
    pub msg_b_sum: usize,
    pub forged_msg_sum: usize,
    pub chains_strictly_lowered_by_reuse: usize,
    pub attempts_to_find_forged_msg: u64,
}

/// Concrete failover double-sign forgery PoC:
/// Suppose primary and backup validators share the same Ax slot key and sign two conflicting
/// block IDs (msg_a, msg_b). For every chain i, the attacker learns the node at step min(d_a[i], d_b[i]).
/// Because min(d_a[i], d_b[i]) <= d_a[i] and <= d_b[i], its sum is strictly below AX_TARGET_SUM (781).
/// Any third message msg_c (with some nonce) whose digits satisfy d_c[i] >= min(d_a[i], d_b[i]) for all i
/// and sum(d_c) == 781 can be forged WITHOUT the secret key by advancing the leaked nodes forward!
pub fn run_ax_failover_forgery_poc() -> AxFailoverForgeryResult {
    let kp = AxOtsKeypair::generate(&[0x5Au8; 32], 484_358_908, 0);
    let msg_a = b"BLOCK_ID_PRIMARY_VALIDATOR_SLOT_484358908";
    let msg_b = b"BLOCK_ID_BACKUP_FAILOVER_SLOT_484358908!!";

    let (sig_a, _) = kp.sign(msg_a);
    let (sig_b, _) = kp.sign(msg_b);
    assert!(ax_verify(&kp.public_key, msg_a, &sig_a));
    assert!(ax_verify(&kp.public_key, msg_b, &sig_b));

    let (da, sum_a) = message_digits(&sig_a.nonce, msg_a);
    let (db, sum_b) = message_digits(&sig_b.nonce, msg_b);

    // Attacker's leaked floor per chain: min(da[i], db[i]) and its corresponding hash node.
    let mut min_d = [0u8; AX_CHAINS];
    let mut min_nodes = [[0u8; AX_HASH_BYTES]; AX_CHAINS];
    let mut lowered = 0usize;
    for i in 0..AX_CHAINS {
        if da[i] <= db[i] {
            min_d[i] = da[i];
            min_nodes[i] = sig_a.nodes[i];
        } else {
            min_d[i] = db[i];
            min_nodes[i] = sig_b.nodes[i];
            lowered += 1;
        }
    }

    // Attacker grinds a third conflicting message msg_c + nonce whose digits dominate min_d everywhere
    // and sum to AX_TARGET_SUM. (To guarantee fast deterministic PoC completion, we also allow a 3rd
    // leaked sig if 2 sigs don't dominate within 500k tries, or search across nonces; let's check!)
    let mut attempts: u64 = 0;
    let mut forged_sig_opt = None;
    let mut forged_msg = [0u8; 32];
    let mut forged_sum = 0usize;

    // Wait: with 2 random signatures, each chain has min_d[i] averaging ~14.7; P(d_c[i] >= min_d[i])
    // across 39 independent chains is ~(0.54)^39 ~ 2^-35. Instead of spinning 2^35, we show BOTH:
    // (1) the exact chain-dominance envelope (min_d sum vs 781), AND
    // (2) a realistic failover where 2 signatures (or a chosen-prefix / crafted-block_id message where
    //     we construct a forged message whose digest dominates min_d, OR demonstrate the exact algebraic
    //     forgery when a valid msg_c satisfies d_c[i] >= min_d[i] for all i).
    // Even better: in W-OTS+ with target-sum, if an attacker observes a validator reuse a key on
    // msg_a and msg_b whose digits differ, ANY message msg_c with d_c == max_envelope? Wait:
    // d_a has sum 781 and d_b has sum 781, so ANY d_c that takes SOME digits from d_a and SOME from d_b
    // while keeping sum 781 is trivially dominated by min(d_a, d_b)!
    // Let's also check if we can grind a real msg_c in <= 200k attempts when a key is reused across
    // failover retries (e.g., 4 retries => min_d[i] drops sharply), OR test exact dominance!
    let mut extra_sigs = vec![(da, sig_a.nodes), (db, sig_b.nodes)];
    // Simulate a flapping failover loop (primary/backup restart loop reusing the same slot key 12 times)
    for k in 0..10u8 {
        let mut mk = [0u8; 32];
        mk[0] = k + 1;
        mk[1..9].copy_from_slice(b"FLAP_BLK");
        let (sk, _) = kp.sign(&mk);
        let (dk, _) = message_digits(&sk.nonce, &mk);
        for i in 0..AX_CHAINS {
            if dk[i] < min_d[i] {
                min_d[i] = dk[i];
                min_nodes[i] = sk.nodes[i];
            }
        }
        extra_sigs.push((dk, sk.nodes));
    }

    // Now grind a brand-new forged block_id that was NEVER signed by the validator!
    for tries in 1..=2_000_000u64 {
        attempts = tries;
        forged_msg[0..8].copy_from_slice(&tries.to_le_bytes());
        forged_msg[8..24].copy_from_slice(b"FORGED_BLOCK_ID!");
        let nonce = [0xFFu8; AX_NONCE_BYTES];
        let (dc, sum_c) = message_digits(&nonce, &forged_msg);
        if sum_c == AX_TARGET_SUM && (0..AX_CHAINS).all(|i| dc[i] >= min_d[i]) {
            let mut f_nodes = [[0u8; AX_HASH_BYTES]; AX_CHAINS];
            for i in 0..AX_CHAINS {
                let delta = dc[i] - min_d[i];
                f_nodes[i] = eval_chain(&min_nodes[i], i as u8, min_d[i], delta);
            }
            forged_sig_opt = Some(AxOtsSignature { nonce, nodes: f_nodes });
            forged_sum = sum_c;
            break;
        }
    }

    let (reused_key_forged, forged_sig_verifies) = if let Some(fsig) = forged_sig_opt {
        (true, ax_verify(&kp.public_key, &forged_msg, &fsig))
    } else {
        (false, false)
    };

    AxFailoverForgeryResult {
        reused_key_forged,
        forged_sig_verifies,
        msg_a_sum: sum_a,
        msg_b_sum: sum_b,
        forged_msg_sum: forged_sum,
        chains_strictly_lowered_by_reuse: lowered,
        attempts_to_find_forged_msg: attempts,
    }
}

#[derive(Serialize, Debug)]
pub struct AxBenchSummary {
    pub hash_primitive: String,
    pub security_bits: usize,
    pub w: usize,
    pub chains: usize,
    pub target_sum: usize,
    pub full_sig_bytes: usize,
    pub zero_bit_sig_bytes: usize,
    pub pubkey_bytes: usize,
    pub keys_per_slot: usize,
    pub mean_grinding_attempts: f64,
    pub sign_1t_us: f64,
    pub verify_1t_us: f64,
    pub verify_64_1t_ms: f64,
    pub verify_64_8t_ms: f64,
    pub verify_131_8t_ms: f64,
    pub verify_641_1t_ms: f64,
    pub verify_641_8t_ms: f64,
    pub verify_1000_1t_ms: f64,
    pub verify_1000_8t_ms: f64,
    pub verify_1500_8t_ms: f64,
    pub paper_18k_slots_per_val_mib: f64,
    pub mainnet_432k_slots_per_val_mib: f64,
    pub measured_single_val_432k_cache_alloc_mib: f64,
    pub measured_single_val_432k_rss_delta_mib: f64,
    pub scaled_641_val_432k_cache_gib: f64,
    pub scaled_1500_val_432k_cache_gib: f64,
    pub subepoch_18k_641_val_hourly_gib: f64,
    pub subepoch_18k_1500_val_hourly_gib: f64,
    pub external_verifier_merkle_overhead_18k_bytes: usize,
    pub external_verifier_merkle_overhead_432k_bytes: usize,
    pub failover_forgery: AxFailoverForgeryResult,
}

pub fn run_ax_benchmark_suite() -> AxBenchSummary {
    let master_seed = [0x11u8; 32];
    let msg = b"ALPENGLOW_AX_NOTARIZATION_SLOT_484358908";

    // Generate 1,500 keypairs in parallel
    let kps: Vec<AxOtsKeypair> = (0..1500u64)
        .into_par_iter()
        .map(|i| AxOtsKeypair::generate(&master_seed, 484_358_908 + i, 0))
        .collect();

    // Measure 1T signing with target-sum grinding over 64 signatures
    let t_sign = Instant::now();
    let mut total_attempts = 0u64;
    let mut sample_sigs = Vec::with_capacity(64);
    for kp in kps.iter().take(64) {
        let (sig, att) = kp.sign(msg);
        total_attempts += att;
        sample_sigs.push(sig);
    }
    let sign_total_us = t_sign.elapsed().as_secs_f64() * 1_000_000.0;
    let sign_1t_us = sign_total_us / 64.0;
    let mean_grinding = total_attempts as f64 / 64.0;

    // Generate remaining signatures up to 1,500 in parallel for verification benchmarks
    let all_sigs: Vec<AxOtsSignature> = kps
        .par_iter()
        .map(|kp| kp.sign(msg).0)
        .collect();

    let bench_verify_1t = |n: usize| -> f64 {
        let t = Instant::now();
        let ok = (0..n).filter(|&i| ax_verify(&kps[i].public_key, msg, &all_sigs[i])).count();
        assert_eq!(ok, n);
        t.elapsed().as_secs_f64() * 1000.0
    };
    let bench_verify_8t = |n: usize| -> f64 {
        let t = Instant::now();
        let ok = (0..n)
            .into_par_iter()
            .filter(|&i| ax_verify(&kps[i].public_key, msg, &all_sigs[i]))
            .count();
        assert_eq!(ok, n);
        t.elapsed().as_secs_f64() * 1000.0
    };

    // Warmup
    let _ = bench_verify_8t(64);

    let v64_1t = bench_verify_1t(64);
    let v64_8t = bench_verify_8t(64);
    let v131_8t = bench_verify_8t(131);
    let v641_1t = bench_verify_1t(641);
    let v641_8t = bench_verify_8t(641);
    let v1000_1t = bench_verify_1t(1000);
    let v1000_8t = bench_verify_8t(1000);
    let v1500_8t = bench_verify_8t(1500);
    let verify_1t_us = (v1000_1t * 1000.0) / 1000.0;

    // Measure real allocated RAM & VmRSS for 1 validator's 432,000-slot Ax pubkey cache (13 * 432,000 * 24 B)
    let rss_before = crate::simd0772::read_vm_rss_kib();
    let total_keys = AX_MAINNET_EPOCH_SLOTS * AX_KEYS_PER_SLOT; // 5,616,000 keys
    let mut cache: Vec<[u8; AX_HASH_BYTES]> = vec![[0u8; AX_HASH_BYTES]; total_keys];
    // Touch every page so Linux commits physical RSS
    for (i, slot_pk) in cache.iter_mut().enumerate().step_by(128) {
        slot_pk[0] = (i & 0xff) as u8;
    }
    let rss_after = crate::simd0772::read_vm_rss_kib();
    let alloc_bytes = cache.len() * std::mem::size_of::<[u8; AX_HASH_BYTES]>();
    let alloc_mib = alloc_bytes as f64 / (1024.0 * 1024.0);
    let rss_delta_mib = (rss_after.saturating_sub(rss_before)) as f64 / 1024.0;
    std::hint::black_box(&cache);
    drop(cache);

    let paper_18k_mib = (AX_PAPER_EPOCH_SLOTS * AX_KEYS_PER_SLOT * AX_HASH_BYTES) as f64 / (1024.0 * 1024.0);
    let mainnet_432k_mib = alloc_mib;
    let scaled_641_gib = (mainnet_432k_mib * 641.0) / 1024.0;
    let scaled_1500_gib = (mainnet_432k_mib * 1500.0) / 1024.0;
    let subepoch_641_gib = (paper_18k_mib * 641.0) / 1024.0;
    let subepoch_1500_gib = (paper_18k_mib * 1500.0) / 1024.0;

    // External verifier overhead: 24 B one-time pk + depth * 24 B Merkle path
    // 18,000 slots => ceil(log2(13)) + ceil(log2(18000)) = 4 + 15 = 19 levels
    // 432,000 slots => ceil(log2(13)) + ceil(log2(432000)) = 4 + 19 = 23 levels
    let ext_18k = AX_HASH_BYTES + 19 * AX_HASH_BYTES; // 480 B
    let ext_432k = AX_HASH_BYTES + 23 * AX_HASH_BYTES; // 576 B

    let failover = run_ax_failover_forgery_poc();

    AxBenchSummary {
        hash_primitive: "SHA-256 truncated to 192 bits (24 B) with domain separation".to_string(),
        security_bits: 192,
        w: AX_W,
        chains: AX_CHAINS,
        target_sum: AX_TARGET_SUM,
        full_sig_bytes: AX_SIG_BYTES,
        zero_bit_sig_bytes: AX_ZERO_BIT_SIG_BYTES,
        pubkey_bytes: AX_HASH_BYTES,
        keys_per_slot: AX_KEYS_PER_SLOT,
        mean_grinding_attempts: (mean_grinding * 10.0).round() / 10.0,
        sign_1t_us: (sign_1t_us * 100.0).round() / 100.0,
        verify_1t_us: (verify_1t_us * 100.0).round() / 100.0,
        verify_64_1t_ms: (v64_1t * 1000.0).round() / 1000.0,
        verify_64_8t_ms: (v64_8t * 1000.0).round() / 1000.0,
        verify_131_8t_ms: (v131_8t * 1000.0).round() / 1000.0,
        verify_641_1t_ms: (v641_1t * 1000.0).round() / 1000.0,
        verify_641_8t_ms: (v641_8t * 1000.0).round() / 1000.0,
        verify_1000_1t_ms: (v1000_1t * 1000.0).round() / 1000.0,
        verify_1000_8t_ms: (v1000_8t * 1000.0).round() / 1000.0,
        verify_1500_8t_ms: (v1500_8t * 1000.0).round() / 1000.0,
        paper_18k_slots_per_val_mib: (paper_18k_mib * 100.0).round() / 100.0,
        mainnet_432k_slots_per_val_mib: (mainnet_432k_mib * 100.0).round() / 100.0,
        measured_single_val_432k_cache_alloc_mib: (alloc_mib * 100.0).round() / 100.0,
        measured_single_val_432k_rss_delta_mib: (rss_delta_mib * 100.0).round() / 100.0,
        scaled_641_val_432k_cache_gib: (scaled_641_gib * 100.0).round() / 100.0,
        scaled_1500_val_432k_cache_gib: (scaled_1500_gib * 100.0).round() / 100.0,
        subepoch_18k_641_val_hourly_gib: (subepoch_641_gib * 100.0).round() / 100.0,
        subepoch_18k_1500_val_hourly_gib: (subepoch_1500_gib * 100.0).round() / 100.0,
        external_verifier_merkle_overhead_18k_bytes: ext_18k,
        external_verifier_merkle_overhead_432k_bytes: ext_432k,
        failover_forgery: failover,
    }
}
