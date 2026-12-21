use serde::Serialize;
use solana_pq_consensus_bench::quantumglow_ax::{run_ax_benchmark_suite, AxBenchSummary};
use solana_pq_consensus_bench::simd0772::{
    load_mainnet_stakes, run_garbage_sig_flood_bench, run_packet_loss_suite,
    run_pop_tx_size_audit, run_reassembly_dos_suite, scale_stake_curve, GarbageSigFloodResult,
    PacketLossRow, PopTxSizeRow, ReassemblyDosRow,
};

#[derive(Serialize)]
struct CombinedRustBench {
    mainnet_epoch: u64,
    mainnet_active_validators: usize,
    packet_loss_641: Vec<PacketLossRow>,
    packet_loss_1000: Vec<PacketLossRow>,
    packet_loss_1500: Vec<PacketLossRow>,
    reassembly_dos: Vec<ReassemblyDosRow>,
    garbage_sig_flood: GarbageSigFloodResult,
    pop_tx_sizes: Vec<PopTxSizeRow>,
    quantumglow_ax: AxBenchSummary,
}

fn main() {
    let stakes_641 = load_mainnet_stakes("data/mainnet_votes_epoch1121.json");
    let stakes_1000 = scale_stake_curve(&stakes_641, 1000);
    let stakes_1500 = scale_stake_curve(&stakes_641, 1500);

    eprintln!("[A1] Running SIMD-0772 3-chunk QUIC packet-loss Monte Carlo (5,000 slots per config)...");
    let packet_loss_641 = run_packet_loss_suite(&stakes_641, 5_000, 0xA11CE);
    let packet_loss_1000 = run_packet_loss_suite(&stakes_1000, 5_000, 0xB0B);
    let packet_loss_1500 = run_packet_loss_suite(&stakes_1500, 5_000, 0xCAFE);

    eprintln!("[A2] Running SIMD-0772 2-of-3 incomplete-chunk reassembly DoS benchmark...");
    let reassembly_dos = run_reassembly_dos_suite(641, 4);

    eprintln!("[A3] Running SIMD-0772 3-of-3 garbage ML-DSA-44 signature CPU flood benchmark (1,000 votes)...");
    let garbage_sig_flood = run_garbage_sig_flood_bench(1_000);

    eprintln!("[A4] Running RegisterMlDsa44Pubkey PoP transaction-size audit...");
    let pop_tx_sizes = run_pop_tx_size_audit();

    eprintln!("[C] Running Quantumglow Ax (W-OTS+ w=32 target-sum 781) benchmark + failover forgery PoC...");
    let quantumglow_ax = run_ax_benchmark_suite();

    let report = CombinedRustBench {
        mainnet_epoch: 1121,
        mainnet_active_validators: stakes_641.len(),
        packet_loss_641,
        packet_loss_1000,
        packet_loss_1500,
        reassembly_dos,
        garbage_sig_flood,
        pop_tx_sizes,
        quantumglow_ax,
    };

    let json = serde_json::to_string_pretty(&report).expect("serialize");
    std::fs::write("data/components_a_c_raw.json", &json).expect("write json");
    eprintln!("Wrote data/components_a_c_raw.json ({} bytes)", json.len());
}
