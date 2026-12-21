use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer, Verifier};
use rand::Rng;
use rand_chacha::ChaCha20Rng;
use rand::SeedableRng;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

pub const WIRE_VERSION: u8 = 2;
pub const HEADER_BYTES: usize = 76;
pub const CHUNK0_SIG_BYTES: usize = 1080;
pub const CHUNK1_SIG_BYTES: usize = 1080;
pub const CHUNK2_SIG_BYTES: usize = 260;
pub const ML_DSA_44_PK_BYTES: usize = 1312;
pub const ML_DSA_44_SIG_BYTES: usize = 2420;
pub const CHUNK0_WIRE_BYTES: usize = HEADER_BYTES + CHUNK0_SIG_BYTES; // 1,156 B
pub const CHUNK1_WIRE_BYTES: usize = HEADER_BYTES + CHUNK1_SIG_BYTES; // 1,156 B
pub const CHUNK2_WIRE_BYTES: usize = HEADER_BYTES + CHUNK2_SIG_BYTES; // 336 B
pub const TOTAL_VOTE_WIRE_BYTES: usize =
    CHUNK0_WIRE_BYTES + CHUNK1_WIRE_BYTES + CHUNK2_WIRE_BYTES; // 2,648 B
pub const PQF_CONTEXT: &[u8] = b"ALPENGLOW_PQF";

/// Exact SIMD-0772 (commit 2d40958) packed 76-byte header + signature chunk.
#[derive(Clone, Debug)]
pub struct VoteChunk {
    pub version: u8,
    pub chunk_index: u8,
    pub shred_version: u16,
    pub slot: u64,
    pub block_id: [u8; 32],
    pub vote_account: [u8; 32],
    pub signature_chunk: Vec<u8>,
}

impl VoteChunk {
    pub fn expected_sig_len(chunk_index: u8) -> Option<usize> {
        match chunk_index {
            0 => Some(CHUNK0_SIG_BYTES),
            1 => Some(CHUNK1_SIG_BYTES),
            2 => Some(CHUNK2_SIG_BYTES),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_BYTES + self.signature_chunk.len());
        out.push(self.version);
        out.push(self.chunk_index);
        out.extend_from_slice(&self.shred_version.to_le_bytes());
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.block_id);
        out.extend_from_slice(&self.vote_account);
        out.extend_from_slice(&self.signature_chunk);
        out
    }

    pub fn decode(bytes: &[u8], expected_shred_version: u16) -> Option<Self> {
        if bytes.len() < HEADER_BYTES {
            return None;
        }
        let version = bytes[0];
        if version != WIRE_VERSION {
            return None;
        }
        let chunk_index = bytes[1];
        let expected_sig = Self::expected_sig_len(chunk_index)?;
        if bytes.len() != HEADER_BYTES + expected_sig {
            return None;
        }
        let shred_version = u16::from_le_bytes([bytes[2], bytes[3]]);
        if shred_version != expected_shred_version {
            return None;
        }
        let slot = u64::from_le_bytes(bytes[4..12].try_into().ok()?);
        let mut block_id = [0u8; 32];
        block_id.copy_from_slice(&bytes[12..44]);
        let mut vote_account = [0u8; 32];
        vote_account.copy_from_slice(&bytes[44..76]);
        let signature_chunk = bytes[76..].to_vec();
        Some(Self {
            version,
            chunk_index,
            shred_version,
            slot,
            block_id,
            vote_account,
            signature_chunk,
        })
    }
}

pub fn split_signature_into_chunks(
    shred_version: u16,
    slot: u64,
    block_id: [u8; 32],
    vote_account: [u8; 32],
    sig: &[u8; ML_DSA_44_SIG_BYTES],
) -> [VoteChunk; 3] {
    [
        VoteChunk {
            version: WIRE_VERSION,
            chunk_index: 0,
            shred_version,
            slot,
            block_id,
            vote_account,
            signature_chunk: sig[0..1080].to_vec(),
        },
        VoteChunk {
            version: WIRE_VERSION,
            chunk_index: 1,
            shred_version,
            slot,
            block_id,
            vote_account,
            signature_chunk: sig[1080..2160].to_vec(),
        },
        VoteChunk {
            version: WIRE_VERSION,
            chunk_index: 2,
            shred_version,
            slot,
            block_id,
            vote_account,
            signature_chunk: sig[2160..2420].to_vec(),
        },
    ]
}

pub fn signing_message(slot: u64, block_id: &[u8; 32]) -> [u8; 40] {
    let mut m = [0u8; 40];
    m[0..8].copy_from_slice(&slot.to_le_bytes());
    m[8..40].copy_from_slice(block_id);
    m
}

pub type ReassemblyKey = (u64, [u8; 32], [u8; 32]);

#[derive(Clone)]
pub struct ReassemblyEntry {
    pub mask: u8,
    pub sig_buf: Box<[u8; ML_DSA_44_SIG_BYTES]>,
}

impl ReassemblyEntry {
    fn new() -> Self {
        Self {
            mask: 0,
            sig_buf: Box::new([0u8; ML_DSA_44_SIG_BYTES]),
        }
    }

    fn insert(&mut self, chunk_index: u8, data: &[u8]) -> bool {
        match chunk_index {
            0 => self.sig_buf[0..1080].copy_from_slice(data),
            1 => self.sig_buf[1080..2160].copy_from_slice(data),
            2 => self.sig_buf[2160..2420].copy_from_slice(data),
            _ => return false,
        }
        self.mask |= 1 << chunk_index;
        self.mask == 0b111
    }
}

/// Unbounded SIMD-0772 reassembly table (as literally written in PR #772: no cap, no VAT gate).
pub struct UnboundedReassembler {
    pub map: HashMap<ReassemblyKey, ReassemblyEntry>,
}

impl UnboundedReassembler {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    pub fn push_chunk(&mut self, chunk: &VoteChunk) -> Option<Box<[u8; ML_DSA_44_SIG_BYTES]>> {
        let key = (chunk.slot, chunk.block_id, chunk.vote_account);
        let entry = self.map.entry(key).or_insert_with(ReassemblyEntry::new);
        if entry.insert(chunk.chunk_index, &chunk.signature_chunk) {
            let done = self.map.remove(&key)?;
            Some(done.sig_buf)
        } else {
            None
        }
    }

    pub fn estimated_heap_bytes(&self) -> usize {
        // Each entry holds a 2,420-byte boxed sig_buf + key (72 B) + map bucket overhead (~96 B).
        self.map.len() * (ML_DSA_44_SIG_BYTES + 72 + 96)
    }
}

/// Bounded, VAT-pre-filtered reassembly table: O(|VAT| * window_slots) worst-case memory.
pub struct BoundedVatReassembler {
    pub vat: HashSet<[u8; 32]>,
    pub per_validator_cap: usize,
    pub map: HashMap<ReassemblyKey, ReassemblyEntry>,
    pub per_validator_counts: HashMap<[u8; 32], usize>,
    pub rejected_non_vat: usize,
    pub rejected_cap: usize,
}

impl BoundedVatReassembler {
    pub fn new(vat: HashSet<[u8; 32]>, per_validator_cap: usize) -> Self {
        Self {
            vat,
            per_validator_cap,
            map: HashMap::new(),
            per_validator_counts: HashMap::new(),
            rejected_non_vat: 0,
            rejected_cap: 0,
        }
    }

    pub fn push_chunk(&mut self, chunk: &VoteChunk) -> Option<Box<[u8; ML_DSA_44_SIG_BYTES]>> {
        if !self.vat.contains(&chunk.vote_account) {
            self.rejected_non_vat += 1;
            return None;
        }
        let key = (chunk.slot, chunk.block_id, chunk.vote_account);
        if !self.map.contains_key(&key) {
            let cur = *self.per_validator_counts.get(&chunk.vote_account).unwrap_or(&0);
            if cur >= self.per_validator_cap {
                self.rejected_cap += 1;
                return None;
            }
            self.per_validator_counts.insert(chunk.vote_account, cur + 1);
            self.map.insert(key, ReassemblyEntry::new());
        }
        let complete = {
            let entry = self.map.get_mut(&key)?;
            entry.insert(chunk.chunk_index, &chunk.signature_chunk)
        };
        if complete {
            let done = self.map.remove(&key)?;
            if let Some(c) = self.per_validator_counts.get_mut(&chunk.vote_account) {
                *c = c.saturating_sub(1);
            }
            Some(done.sig_buf)
        } else {
            None
        }
    }

    pub fn estimated_heap_bytes(&self) -> usize {
        self.map.len() * (ML_DSA_44_SIG_BYTES + 72 + 96)
    }
}

#[derive(Deserialize)]
struct RpcVoteResp {
    result: RpcVoteResult,
}
#[derive(Deserialize)]
struct RpcVoteResult {
    current: Vec<RpcVoteAccount>,
}
#[derive(Deserialize)]
struct RpcVoteAccount {
    #[serde(rename = "activatedStake")]
    activated_stake: u64,
}

pub fn load_mainnet_stakes(path: &str) -> Vec<u64> {
    let raw = std::fs::read_to_string(path).expect("read mainnet_votes json");
    let parsed: RpcVoteResp = serde_json::from_str(&raw).expect("parse mainnet_votes json");
    let mut stakes: Vec<u64> = parsed
        .result
        .current
        .into_iter()
        .map(|v| v.activated_stake)
        .filter(|&s| s > 0)
        .collect();
    stakes.sort_unstable_by(|a, b| b.cmp(a));
    stakes
}

/// Extend real mainnet stake curve to target_n validators by repeating the tail distribution
/// (preserving the real top-heavy concentration while scaling to 1,000 or 1,500 VAT validators).
pub fn scale_stake_curve(base_stakes: &[u64], target_n: usize) -> Vec<u64> {
    if target_n <= base_stakes.len() {
        return base_stakes[..target_n].to_vec();
    }
    let mut out = base_stakes.to_vec();
    let tail_start = base_stakes.len() / 2;
    let tail = &base_stakes[tail_start..];
    let mut idx = 0;
    while out.len() < target_n {
        out.push(tail[idx % tail.len()]);
        idx += 1;
    }
    out.sort_unstable_by(|a, b| b.cmp(a));
    out
}

#[derive(Serialize, Debug)]
pub struct PacketLossRow {
    pub validator_count: usize,
    pub model: String,
    pub packet_loss_pct: f64,
    pub online_stake_pct: f64,
    pub analytical_vote_survival_pct: f64,
    pub measured_vote_survival_pct: f64,
    pub quorum_hit_rate_pct: f64,
    pub mean_stall_slots: f64,
    pub p95_stall_slots: u64,
    pub p99_stall_slots: u64,
    pub max_stall_slots: u64,
    pub p99_stall_ms_200ms_slot: u64,
}

/// Run seeded Monte Carlo simulation of SIMD-0772 3-chunk QUIC datagram loss.
/// Models 80% online honest participation (matching Alpenglow's 20+20 resilience model: 20% offline/Byzantine)
/// and 100% online participation, across both independent Bernoulli loss and Gilbert-Elliott bursty loss.
pub fn run_packet_loss_suite(stakes: &[u64], slots: usize, seed: u64) -> Vec<PacketLossRow> {
    let total_stake: u128 = stakes.iter().map(|&s| s as u128).sum();
    let quorum_threshold: u128 = (3 * total_stake + 4) / 5; // exact 5 * stake >= 3 * total
    let mut rows = Vec::new();

    // Test both 100% online (ideal) and 80% online (Alpenglow 20% offline/Byzantine stress)
    for &online_frac in &[1.0_f64, 0.80_f64] {
        // Choose online subset by dropping every 5th validator across the stake curve when 0.80
        let online_indices: Vec<usize> = (0..stakes.len())
            .filter(|&i| online_frac >= 0.99 || (i % 5 != 4))
            .collect();
        let online_stake: u128 = online_indices.iter().map(|&i| stakes[i] as u128).sum();
        let online_stake_pct = (online_stake as f64 / total_stake as f64) * 100.0;

        // 1. Independent Bernoulli packet loss per QUIC datagram
        for &p_pct in &[0.0, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0] {
            let p = p_pct / 100.0;
            let mut rng = ChaCha20Rng::seed_from_u64(seed ^ ((p_pct * 100.0) as u64) ^ (stakes.len() as u64));
            let mut survived_votes: u64 = 0;
            let mut total_votes: u64 = 0;
            let mut quorum_hits: u64 = 0;
            let mut cur_stall: u64 = 0;
            let mut stall_runs: Vec<u64> = Vec::with_capacity(slots);

            for _ in 0..slots {
                let mut slot_stake: u128 = 0;
                for &idx in &online_indices {
                    total_votes += 1;
                    let c0 = rng.gen::<f64>() >= p;
                    let c1 = rng.gen::<f64>() >= p;
                    let c2 = rng.gen::<f64>() >= p;
                    if c0 && c1 && c2 {
                        survived_votes += 1;
                        slot_stake += stakes[idx] as u128;
                    }
                }
                if slot_stake >= quorum_threshold {
                    quorum_hits += 1;
                    stall_runs.push(cur_stall);
                    cur_stall = 0;
                } else {
                    cur_stall += 1;
                    stall_runs.push(cur_stall);
                }
            }
            stall_runs.sort_unstable();
            let p95 = stall_runs[(stall_runs.len() * 95) / 100];
            let p99 = stall_runs[(stall_runs.len() * 99) / 100];
            let max_s = *stall_runs.last().unwrap_or(&0);
            let mean_s = stall_runs.iter().sum::<u64>() as f64 / stall_runs.len() as f64;
            rows.push(PacketLossRow {
                validator_count: stakes.len(),
                model: "bernoulli_independent".to_string(),
                packet_loss_pct: p_pct,
                online_stake_pct: (online_stake_pct * 100.0).round() / 100.0,
                analytical_vote_survival_pct: ((1.0 - p).powi(3) * 10000.0).round() / 100.0,
                measured_vote_survival_pct: ((survived_votes as f64 / total_votes as f64) * 10000.0).round() / 100.0,
                quorum_hit_rate_pct: ((quorum_hits as f64 / slots as f64) * 10000.0).round() / 100.0,
                mean_stall_slots: (mean_s * 1000.0).round() / 1000.0,
                p95_stall_slots: p95,
                p99_stall_slots: p99,
                max_stall_slots: max_s,
                p99_stall_ms_200ms_slot: p99 * 200,
            });
        }

        // 2. Gilbert-Elliott bursty loss (mean burst length = 3 datagrams, bad-state loss = 50%, target average loss = 2% and 5%)
        for &target_pct in &[2.0, 5.0] {
            let p_bad_loss = 0.50_f64;
            let pi_bad = (target_pct / 100.0) / p_bad_loss;
            let p_bg = 1.0 / 3.0; // mean bad burst = 3 packets
            let p_gb = p_bg * pi_bad / (1.0 - pi_bad);
            let mut rng = ChaCha20Rng::seed_from_u64(seed ^ 0xBEEF ^ ((target_pct * 100.0) as u64) ^ (stakes.len() as u64));
            let mut in_bad = false;
            let mut survived_votes: u64 = 0;
            let mut total_votes: u64 = 0;
            let mut quorum_hits: u64 = 0;
            let mut cur_stall: u64 = 0;
            let mut stall_runs: Vec<u64> = Vec::with_capacity(slots);

            for _ in 0..slots {
                let mut slot_stake: u128 = 0;
                for &idx in &online_indices {
                    total_votes += 1;
                    let mut ok = true;
                    for _c in 0..3 {
                        if in_bad {
                            if rng.gen::<f64>() < p_bad_loss {
                                ok = false;
                            }
                            if rng.gen::<f64>() < p_bg {
                                in_bad = false;
                            }
                        } else if rng.gen::<f64>() < p_gb {
                            in_bad = true;
                        }
                    }
                    if ok {
                        survived_votes += 1;
                        slot_stake += stakes[idx] as u128;
                    }
                }
                if slot_stake >= quorum_threshold {
                    quorum_hits += 1;
                    stall_runs.push(cur_stall);
                    cur_stall = 0;
                } else {
                    cur_stall += 1;
                    stall_runs.push(cur_stall);
                }
            }
            stall_runs.sort_unstable();
            let p95 = stall_runs[(stall_runs.len() * 95) / 100];
            let p99 = stall_runs[(stall_runs.len() * 99) / 100];
            let max_s = *stall_runs.last().unwrap_or(&0);
            let mean_s = stall_runs.iter().sum::<u64>() as f64 / stall_runs.len() as f64;
            rows.push(PacketLossRow {
                validator_count: stakes.len(),
                model: "gilbert_elliott_burst3".to_string(),
                packet_loss_pct: target_pct,
                online_stake_pct: (online_stake_pct * 100.0).round() / 100.0,
                analytical_vote_survival_pct: ((1.0 - target_pct / 100.0).powi(3) * 10000.0).round() / 100.0,
                measured_vote_survival_pct: ((survived_votes as f64 / total_votes as f64) * 10000.0).round() / 100.0,
                quorum_hit_rate_pct: ((quorum_hits as f64 / slots as f64) * 10000.0).round() / 100.0,
                mean_stall_slots: (mean_s * 1000.0).round() / 1000.0,
                p95_stall_slots: p95,
                p99_stall_slots: p99,
                max_stall_slots: max_s,
                p99_stall_ms_200ms_slot: p99 * 200,
            });
        }
    }
    rows
}

pub fn read_vm_rss_kib() -> u64 {
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if let Some(v) = parts.first() {
                    if let Ok(kb) = v.parse::<u64>() {
                        return kb;
                    }
                }
            }
        }
    }
    0
}

#[derive(Serialize, Debug)]
pub struct ReassemblyDosRow {
    pub flood_chunks: usize,
    pub unbounded_entries: usize,
    pub unbounded_est_heap_mib: f64,
    pub unbounded_rss_delta_mib: f64,
    pub unbounded_ingest_ms: f64,
    pub bounded_entries: usize,
    pub bounded_est_heap_mib: f64,
    pub bounded_rejected_non_vat: usize,
    pub bounded_rejected_cap: usize,
    pub bounded_ingest_ms: f64,
}

pub fn run_reassembly_dos_suite(vat_size: usize, per_val_cap: usize) -> Vec<ReassemblyDosRow> {
    let mut vat = HashSet::with_capacity(vat_size);
    for i in 0..vat_size {
        let mut acct = [0u8; 32];
        acct[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        vat.insert(acct);
    }

    let mut rows = Vec::new();
    for &flood_n in &[50_000_usize, 200_000, 500_000] {
        // 2-of-3 incomplete chunks (chunk 0 and chunk 1 only, never chunk 2)
        // 50% from spoofed non-VAT accounts, 50% from real VAT accounts across fake slots.
        let mut unbounded = UnboundedReassembler::new();
        let rss_before = read_vm_rss_kib();
        let t0 = Instant::now();
        for i in 0..flood_n {
            let mut acct = [0u8; 32];
            if i % 2 == 0 {
                acct[0..8].copy_from_slice(&((i % vat_size) as u64).to_le_bytes());
            } else {
                acct[0..8].copy_from_slice(&((1_000_000 + i) as u64).to_le_bytes());
            }
            let mut bid = [0u8; 32];
            bid[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            let chunk0 = VoteChunk {
                version: WIRE_VERSION,
                chunk_index: 0,
                shred_version: 50093,
                slot: 484_358_908 + (i as u64 / 2),
                block_id: bid,
                vote_account: acct,
                signature_chunk: vec![0xAA; CHUNK0_SIG_BYTES],
            };
            unbounded.push_chunk(&chunk0);
        }
        let unbounded_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let rss_after = read_vm_rss_kib();
        let unbounded_entries = unbounded.map.len();
        let unbounded_heap_mib = unbounded.estimated_heap_bytes() as f64 / (1024.0 * 1024.0);
        let unbounded_rss_delta_mib =
            (rss_after.saturating_sub(rss_before)) as f64 / 1024.0;
        drop(unbounded);

        let mut bounded = BoundedVatReassembler::new(vat.clone(), per_val_cap);
        let t1 = Instant::now();
        for i in 0..flood_n {
            let mut acct = [0u8; 32];
            if i % 2 == 0 {
                acct[0..8].copy_from_slice(&((i % vat_size) as u64).to_le_bytes());
            } else {
                acct[0..8].copy_from_slice(&((1_000_000 + i) as u64).to_le_bytes());
            }
            let mut bid = [0u8; 32];
            bid[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            let chunk0 = VoteChunk {
                version: WIRE_VERSION,
                chunk_index: 0,
                shred_version: 50093,
                slot: 484_358_908 + (i as u64 / 2),
                block_id: bid,
                vote_account: acct,
                signature_chunk: vec![0xAA; CHUNK0_SIG_BYTES],
            };
            bounded.push_chunk(&chunk0);
        }
        let bounded_ms = t1.elapsed().as_secs_f64() * 1000.0;
        rows.push(ReassemblyDosRow {
            flood_chunks: flood_n,
            unbounded_entries,
            unbounded_est_heap_mib: (unbounded_heap_mib * 100.0).round() / 100.0,
            unbounded_rss_delta_mib: (unbounded_rss_delta_mib * 100.0).round() / 100.0,
            unbounded_ingest_ms: (unbounded_ms * 100.0).round() / 100.0,
            bounded_entries: bounded.map.len(),
            bounded_est_heap_mib: ((bounded.estimated_heap_bytes() as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0,
            bounded_rejected_non_vat: bounded.rejected_non_vat,
            bounded_rejected_cap: bounded.rejected_cap,
            bounded_ingest_ms: (bounded_ms * 100.0).round() / 100.0,
        });
    }
    rows
}

#[derive(Serialize, Debug)]
pub struct GarbageSigFloodResult {
    pub num_votes: usize,
    pub valid_verify_8t_ms: f64,
    pub garbage_verify_8t_ms: f64,
    pub garbage_verify_1t_ms: f64,
    pub per_garbage_verify_us_1t: f64,
    pub votes_to_saturate_200ms_8t: usize,
    pub flood_bandwidth_mbps_to_saturate_8t: f64,
}

/// Measure real FIPS 204 ML-DSA-44 verification CPU cost for valid vs 3-of-3 garbage signatures.
pub fn run_garbage_sig_flood_bench(num_votes: usize) -> GarbageSigFloodResult {
    let mut rng = ChaCha20Rng::seed_from_u64(0x7720_2026);
    let slot = 484_358_908u64;
    let block_id = [0x42u8; 32];
    let msg = signing_message(slot, &block_id);

    // Generate 16 distinct real keypairs and cycle across num_votes (keeps setup fast while exercising distinct keys)
    let mut pks = Vec::with_capacity(16);
    let mut valid_sigs = Vec::with_capacity(16);
    for _ in 0..16 {
        let (pk, sk) = ml_dsa_44::try_keygen_with_rng(&mut rng).expect("ml-dsa-44 keygen");
        let sig = sk.try_sign_with_rng(&mut rng, &msg, PQF_CONTEXT).expect("ml-dsa-44 sign");
        pks.push(pk.into_bytes());
        valid_sigs.push(sig);
    }

    let valid_batch: Vec<([u8; ML_DSA_44_PK_BYTES], [u8; ML_DSA_44_SIG_BYTES])> = (0..num_votes)
        .map(|i| (pks[i % 16], valid_sigs[i % 16]))
        .collect();

    // Garbage signatures: random bytes that pass length check (2,420 B)
    let garbage_batch: Vec<([u8; ML_DSA_44_PK_BYTES], [u8; ML_DSA_44_SIG_BYTES])> = (0..num_votes)
        .map(|i| {
            let mut g = [0u8; ML_DSA_44_SIG_BYTES];
            rng.fill(&mut g[..]);
            (pks[i % 16], g)
        })
        .collect();

    // Warmup
    let _ = ml_dsa_44::PublicKey::try_from_bytes(valid_batch[0].0)
        .unwrap()
        .verify(&msg, &valid_batch[0].1, PQF_CONTEXT);

    let t_valid = Instant::now();
    let ok_count: usize = valid_batch
        .par_iter()
        .filter(|(pk_b, sig)| {
            ml_dsa_44::PublicKey::try_from_bytes(*pk_b)
                .map(|pk| pk.verify(&msg, sig, PQF_CONTEXT))
                .unwrap_or(false)
        })
        .count();
    let valid_8t_ms = t_valid.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(ok_count, num_votes);

    let t_garb_8t = Instant::now();
    let g_ok: usize = garbage_batch
        .par_iter()
        .filter(|(pk_b, sig)| {
            ml_dsa_44::PublicKey::try_from_bytes(*pk_b)
                .map(|pk| pk.verify(&msg, sig, PQF_CONTEXT))
                .unwrap_or(false)
        })
        .count();
    let garb_8t_ms = t_garb_8t.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(g_ok, 0);

    let t_garb_1t = Instant::now();
    let g_ok_1t: usize = garbage_batch
        .iter()
        .filter(|(pk_b, sig)| {
            ml_dsa_44::PublicKey::try_from_bytes(*pk_b)
                .map(|pk| pk.verify(&msg, sig, PQF_CONTEXT))
                .unwrap_or(false)
        })
        .count();
    let garb_1t_ms = t_garb_1t.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(g_ok_1t, 0);

    let per_garb_us_1t = (garb_1t_ms * 1000.0) / (num_votes as f64);
    let votes_200ms_8t = ((200.0 / garb_8t_ms) * (num_votes as f64)).round() as usize;
    // Bandwidth in Mbps at 5 slots/sec (200 ms slots)
    let flood_mbps = (votes_200ms_8t as f64 * TOTAL_VOTE_WIRE_BYTES as f64 * 5.0 * 8.0) / 1_000_000.0;

    GarbageSigFloodResult {
        num_votes,
        valid_verify_8t_ms: (valid_8t_ms * 1000.0).round() / 1000.0,
        garbage_verify_8t_ms: (garb_8t_ms * 1000.0).round() / 1000.0,
        garbage_verify_1t_ms: (garb_1t_ms * 1000.0).round() / 1000.0,
        per_garbage_verify_us_1t: (per_garb_us_1t * 100.0).round() / 100.0,
        votes_to_saturate_200ms_8t: votes_200ms_8t,
        flood_bandwidth_mbps_to_saturate_8t: (flood_mbps * 100.0).round() / 100.0,
    }
}

#[derive(Serialize, Debug)]
pub struct PopTxSizeRow {
    pub tx_format: String,
    pub max_wire_bytes: usize,
    pub num_ed25519_signers: usize,
    pub has_ml_dsa_44_pop: bool,
    pub instruction_data_bytes: usize,
    pub serialized_tx_bytes: usize,
    pub headroom_bytes: isize,
    pub fits_limit: bool,
}

fn encode_compact_u16(val: u16, out: &mut Vec<u8>) {
    let mut v = val;
    loop {
        let mut elem = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(elem);
            break;
        } else {
            elem |= 0x80;
            out.push(elem);
        }
    }
}

/// Exact serialized byte size of a Solana v0/v1 (SIMD-0385 4,096 B) and v2 (SIMD-0759 8,192 B)
/// RegisterMlDsa44Pubkey transaction with and without a 2,420-byte ML-DSA-44 Proof-of-Possession.
/// Accounts (per SIMD-0772): 0=vote_acct, 1=pda, 2=withdrawer(signer), 3=funder(signer, optional separate),
/// 4=system_program, plus 5=vote_program_id (6 accounts if separate funder, 5 if same).
pub fn run_pop_tx_size_audit() -> Vec<PopTxSizeRow> {
    let mut rows = Vec::new();
    for &(tx_fmt, limit, extra_v2_hdr) in &[
        ("v1_simd0385_4kb", 4096_usize, 0_usize),
        ("v2_simd0759_8kb", 8192_usize, 16_usize), // TxV2 header overhead (version + flags + priority fee fields)
    ] {
        for &num_signers in &[1_usize, 2] {
            let num_accounts = if num_signers == 1 { 5 } else { 6 }; // vote, pda, withdrawer(=funder), sys, vote_prog (+ funder)
            for &with_pop in &[false, true] {
                let ix_data_len = if with_pop {
                    4 + ML_DSA_44_PK_BYTES + ML_DSA_44_SIG_BYTES // 3,736 B
                } else {
                    4 + ML_DSA_44_PK_BYTES // 1,316 B
                };
                let mut buf = Vec::new();
                // Signatures section: compact_u16(num_signers) + num_signers * 64 B Ed25519 sigs
                encode_compact_u16(num_signers as u16, &mut buf);
                buf.resize(buf.len() + num_signers * 64, 0);
                // Version prefix (1 B: 0x80 | version) + MessageHeader (3 B) + optional v2 header
                buf.push(0x81);
                buf.extend_from_slice(&[num_signers as u8, 0, 2]);
                buf.resize(buf.len() + extra_v2_hdr, 0);
                // Account keys: compact_u16(num_accounts) + num_accounts * 32 B
                encode_compact_u16(num_accounts as u16, &mut buf);
                buf.resize(buf.len() + num_accounts * 32, 0);
                // Recent blockhash: 32 B
                buf.resize(buf.len() + 32, 0);
                // Instructions: compact_u16(1) + prog_id_idx (1 B) + accounts (1 + 5 B) + data (compact_u16 + ix_data_len)
                encode_compact_u16(1, &mut buf);
                buf.push((num_accounts - 1) as u8);
                encode_compact_u16(5, &mut buf);
                buf.extend_from_slice(&[0, 1, 2, if num_signers == 1 { 2 } else { 3 }, 4]);
                encode_compact_u16(ix_data_len as u16, &mut buf);
                buf.resize(buf.len() + ix_data_len, 0);
                // Address table lookups: compact_u16(0)
                encode_compact_u16(0, &mut buf);

                let total = buf.len();
                let headroom = limit as isize - total as isize;
                rows.push(PopTxSizeRow {
                    tx_format: tx_fmt.to_string(),
                    max_wire_bytes: limit,
                    num_ed25519_signers: num_signers,
                    has_ml_dsa_44_pop: with_pop,
                    instruction_data_bytes: ix_data_len,
                    serialized_tx_bytes: total,
                    headroom_bytes: headroom,
                    fits_limit: total <= limit,
                });
            }
        }
    }
    rows
}
