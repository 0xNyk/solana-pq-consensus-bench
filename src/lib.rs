pub mod quantumglow_ax;
pub mod simd0772;

#[cfg(test)]
mod tests {
    use super::quantumglow_ax::*;
    use super::simd0772::*;
    use std::collections::HashSet;

    #[test]
    fn test_simd0772_wire_roundtrip_and_reassembly() {
        let sig = [0x33u8; ML_DSA_44_SIG_BYTES];
        let bid = [0x11u8; 32];
        let acct = [0x22u8; 32];
        let chunks = split_signature_into_chunks(50093, 484_358_908, bid, acct, &sig);
        assert_eq!(chunks[0].encode().len(), CHUNK0_WIRE_BYTES);
        assert_eq!(chunks[1].encode().len(), CHUNK1_WIRE_BYTES);
        assert_eq!(chunks[2].encode().len(), CHUNK2_WIRE_BYTES);
        assert_eq!(
            chunks[0].encode().len() + chunks[1].encode().len() + chunks[2].encode().len(),
            TOTAL_VOTE_WIRE_BYTES
        );

        let mut vat = HashSet::new();
        vat.insert(acct);
        let mut reasm = BoundedVatReassembler::new(vat, 4);
        assert!(reasm.push_chunk(&VoteChunk::decode(&chunks[0].encode(), 50093).unwrap()).is_none());
        assert!(reasm.push_chunk(&VoteChunk::decode(&chunks[2].encode(), 50093).unwrap()).is_none());
        let done = reasm.push_chunk(&VoteChunk::decode(&chunks[1].encode(), 50093).unwrap()).unwrap();
        assert_eq!(&*done, &sig);
        assert_eq!(reasm.map.len(), 0);
    }

    #[test]
    fn test_bounded_reassembler_enforces_vat_and_cap() {
        let mut vat = HashSet::new();
        let valid_acct = [0x01u8; 32];
        let spoof_acct = [0x99u8; 32];
        vat.insert(valid_acct);
        let mut reasm = BoundedVatReassembler::new(vat, 2);

        let spoof_chunk = VoteChunk {
            version: WIRE_VERSION,
            chunk_index: 0,
            shred_version: 50093,
            slot: 1,
            block_id: [0u8; 32],
            vote_account: spoof_acct,
            signature_chunk: vec![0u8; CHUNK0_SIG_BYTES],
        };
        assert!(reasm.push_chunk(&spoof_chunk).is_none());
        assert_eq!(reasm.rejected_non_vat, 1);
        assert_eq!(reasm.map.len(), 0);

        for s in 0..5u64 {
            let c = VoteChunk {
                version: WIRE_VERSION,
                chunk_index: 0,
                shred_version: 50093,
                slot: s,
                block_id: [0u8; 32],
                vote_account: valid_acct,
                signature_chunk: vec![0u8; CHUNK0_SIG_BYTES],
            };
            reasm.push_chunk(&c);
        }
        assert_eq!(reasm.map.len(), 2);
        assert_eq!(reasm.rejected_cap, 3);
    }

    #[test]
    fn test_ax_sign_verify_and_zero_bit() {
        let kp = AxOtsKeypair::generate(&[0x77u8; 32], 100, 0);
        let msg = b"SOLANA_ALPENGLOW_TEST_BLOCK";
        let (sig, attempts) = kp.sign(msg);
        assert!(attempts >= 1);
        assert_eq!(sig.to_bytes().len(), AX_SIG_BYTES);
        assert!(ax_verify(&kp.public_key, msg, &sig));
        assert!(!ax_verify(&kp.public_key, b"OTHER_BLOCK", &sig));

        let (sec, commit) = ax_zero_bit_keygen(&[0x77u8; 32], 100, 9);
        assert!(ax_zero_bit_verify(&commit, 100, 9, &sec));
        assert!(!ax_zero_bit_verify(&commit, 101, 9, &sec));
    }

    #[test]
    fn test_ax_failover_key_reuse_forgery() {
        let res = run_ax_failover_forgery_poc();
        assert!(res.reused_key_forged, "expected failover key reuse forgery to succeed");
        assert!(res.forged_sig_verifies, "forged Ax signature must verify!");
    }
}
