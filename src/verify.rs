//! Zero-trust receipt, quorum certificate, equivocation, and checkout verdict
//! verifiers for HuMoCo Sync Locks (`SPEC.md` §6, Concept §5.3).

use crate::crypto::derive_bucket;
use crate::manifest::AnchorManifest;
use crate::retention::{decode_quarter, retention_covers};
use crate::types::{
    CheckoutVerdict, EquivocationProof, LockCommittee, LockPubKey, LockReceipt, LockReceiptKind,
    QuorumCertificate,
};
use std::collections::HashSet;

#[derive(Clone, Copy)]
struct CheckoutPolicy<'a> {
    anchor_id: &'a [u8; 32],
    init_deletable_at_ms: u64,
    manifest_retain_until_quarter: u16,
    manifest_revision: u64,
}

impl QuorumCertificate {
    /// Returns the uniform `manifest_revision` (`>= 1`) shared by all receipts in this certificate.
    pub fn manifest_revision(&self) -> Result<u64, &'static str> {
        let Some(first) = self.receipts.first() else {
            return Err("quorum certificate contains no receipts");
        };
        if first.manifest_revision == 0 {
            return Err("receipt manifest_revision must be positive");
        }
        if self
            .receipts
            .iter()
            .any(|r| r.manifest_revision != first.manifest_revision)
        {
            return Err("inconsistent manifest_revision across quorum receipts");
        }
        Ok(first.manifest_revision)
    }

    /// Verifies that this `QuorumCertificate` contains at least `committee.threshold` distinct,
    /// validly signed `FirstWrite` receipts from `committee` members for `(self.slot, self.child_lock)`.
    ///
    /// If `expected_retain_until_quarter` is `Some(q)`, all receipts must also match `q`.
    pub fn verify(
        &self,
        committee: &LockCommittee,
        expected_retain_until_quarter: Option<u16>,
    ) -> Result<(), &'static str> {
        self.verify_inner(committee, None, expected_retain_until_quarter, None)
    }

    /// Verifies this `QuorumCertificate` with strict `anchor_id`-derived bucket binding and exact
    /// retention quarter verification.
    pub fn verify_with_anchor(
        &self,
        committee: &LockCommittee,
        anchor_id: &[u8; 32],
        expected_retain_until_quarter: u16,
    ) -> Result<(), &'static str> {
        self.verify_inner(
            committee,
            Some(anchor_id),
            Some(expected_retain_until_quarter),
            None,
        )
    }

    /// Verifies this `QuorumCertificate` with strict `anchor_id`-derived bucket binding, retention
    /// quarter, and exact `expected_manifest_revision` enforcement.
    pub fn verify_with_anchor_and_revision(
        &self,
        committee: &LockCommittee,
        anchor_id: &[u8; 32],
        expected_retain_until_quarter: u16,
        expected_manifest_revision: u64,
    ) -> Result<(), &'static str> {
        self.verify_inner(
            committee,
            Some(anchor_id),
            Some(expected_retain_until_quarter),
            Some(expected_manifest_revision),
        )
    }

    /// Verifies this `QuorumCertificate` strictly against the **active** committee snapshot in
    /// `manifest` (`manifest_revision == manifest.revision`).
    ///
    /// Use this for every authoritative client finality, quarantine-override, or checkout-frontier
    /// decision so retired/historical committees cannot suppress active-revision conflicts.
    pub fn verify_active(
        &self,
        manifest: &AnchorManifest,
        anchor_id: &[u8; 32],
    ) -> Result<(), &'static str> {
        let committee = manifest.committee()?;
        self.verify_with_anchor_and_revision(
            &committee,
            anchor_id,
            manifest.retain_until_quarter,
            manifest.revision,
        )
    }

    /// Verifies this `QuorumCertificate` against the historical or active committee snapshot in
    /// `manifest` for its self-reported `manifest_revision` (`1 <= rev <= manifest.revision`).
    ///
    /// **Security Scope:** Valid ONLY for storing/forwarding QCs and `origin_rev`-fenced
    /// `LOCK_CONFLICTS` healing (`resolve_import_union` / `POST ?lock`). NEVER use for active
    /// client finality or quarantine suppression (use [`Self::verify_active`] instead).
    pub fn verify_for_historical_revision(
        &self,
        manifest: &AnchorManifest,
        anchor_id: &[u8; 32],
    ) -> Result<(), &'static str> {
        let rev = self.manifest_revision()?;
        let committee = manifest.committee_for_revision(rev)?;
        self.verify_with_anchor_and_revision(
            &committee,
            anchor_id,
            manifest.retain_until_quarter,
            rev,
        )
    }

    fn verify_inner(
        &self,
        committee: &LockCommittee,
        expected_anchor_id: Option<&[u8; 32]>,
        expected_retain_until_quarter: Option<u16>,
        expected_manifest_revision: Option<u64>,
    ) -> Result<(), &'static str> {
        committee.validate()?;

        if self.receipts.len() > committee.members.len() {
            return Err("too many receipts for committee size");
        }
        if self.receipts.len() < usize::from(committee.threshold) {
            return Err("insufficient receipts for quorum threshold");
        }
        if let Some(exp_rev) = expected_manifest_revision {
            if exp_rev == 0 {
                return Err("expected manifest_revision must be positive");
            }
        }

        let mut seen_signers = HashSet::with_capacity(self.receipts.len());
        let mut expected_entry_hash: Option<[u8; 32]> = None;
        let mut expected_rev: Option<u64> = expected_manifest_revision;

        for receipt in &self.receipts {
            if receipt.kind != LockReceiptKind::FirstWrite {
                return Err("quorum certificate requires FirstWrite receipts");
            }
            if receipt.slot != self.slot {
                return Err("receipt slot mismatch");
            }
            if receipt.child_lock != self.child_lock {
                return Err("receipt child_lock mismatch");
            }
            if receipt.recipient_nonce == [0u8; 32] {
                return Err("receipt recipient_nonce must be non-zero");
            }
            if receipt.write_seq == 0 {
                return Err("receipt write_seq must be positive");
            }
            if receipt.manifest_revision == 0 {
                return Err("receipt manifest_revision must be positive");
            }
            match expected_rev {
                None => expected_rev = Some(receipt.manifest_revision),
                Some(rev) if rev != receipt.manifest_revision => {
                    return Err(if expected_manifest_revision.is_some() {
                        "receipt manifest_revision mismatch"
                    } else {
                        "inconsistent manifest_revision across quorum receipts"
                    });
                }
                _ => {}
            }
            decode_quarter(receipt.retain_until_quarter)?;
            if let Some(expected_q) = expected_retain_until_quarter {
                if receipt.retain_until_quarter != expected_q {
                    return Err("receipt retain_until_quarter mismatch");
                }
            }
            if let Some(anchor_id) = expected_anchor_id {
                if receipt.bucket != derive_bucket(anchor_id, &receipt.lock_pub) {
                    return Err("receipt bucket does not match anchor_id and lock_pub");
                }
            }
            if !committee.contains(&receipt.lock_pub) {
                return Err("receipt signer not in committee");
            }
            if !seen_signers.insert(receipt.lock_pub) {
                return Err("duplicate receipt signer in quorum certificate");
            }
            match expected_entry_hash {
                None => expected_entry_hash = Some(receipt.entry_hash),
                Some(eh) if eh != receipt.entry_hash => {
                    return Err("inconsistent entry_hash across quorum receipts");
                }
                _ => {}
            }
            if !receipt.verify_signature() {
                return Err("invalid receipt signature");
            }
        }

        Ok(())
    }
}

impl EquivocationProof {
    /// Verifies that both receipts are validly signed `FirstWrite` claims from the exact same
    /// server `lock_pub` on the same `slot` and `manifest_revision`, but committing conflicting
    /// `child_lock` or `entry_hash`.
    ///
    /// Same-revision matching is intentional: during rotation, an honest minority server may
    /// legitimately converge from a losing branch in `rev r` to the QC-winning branch in `rev r+1`.
    /// Active-revision QC enforcement ([`QuorumCertificate::verify_active`]) prevents retired
    /// revisions from overriding current committees.
    ///
    /// On success, returns the offending server's `LockPubKey`.
    pub fn verify(&self) -> Result<LockPubKey, &'static str> {
        if self.receipt_a.kind != LockReceiptKind::FirstWrite
            || self.receipt_b.kind != LockReceiptKind::FirstWrite
        {
            return Err("equivocation requires two FirstWrite receipts");
        }
        if self.receipt_a.lock_pub != self.receipt_b.lock_pub {
            return Err("equivocation receipts must share the same lock_pub");
        }
        if self.receipt_a.slot != self.receipt_b.slot {
            return Err("equivocation receipts must reference the same slot");
        }
        if self.receipt_a.manifest_revision != self.receipt_b.manifest_revision {
            return Err("equivocation receipts must share the same manifest_revision");
        }
        if self.receipt_a.child_lock == self.receipt_b.child_lock
            && self.receipt_a.entry_hash == self.receipt_b.entry_hash
        {
            return Err("receipts do not conflict");
        }
        if !self.receipt_a.verify_signature() || !self.receipt_b.verify_signature() {
            return Err("invalid equivocation receipt signature");
        }
        Ok(self.receipt_a.lock_pub)
    }
}

/// Evaluates merchant PoS checkout receipts exclusively via the Green-Rule (Concept §5.3):
///
/// - Any validly signed `ConflictSeen` or conflicting `FirstWrite` from a committee member on
///   `expected_slot` immediately yields [`CheckoutVerdict::Red`].
/// - Otherwise, [`CheckoutVerdict::Green`] iff distinct valid `FirstWrite` receipts reach `Q` AND
///   at least `N - Q + 1` of them are from `trusted_servers`.
/// - All other cases yield [`CheckoutVerdict::Yellow`].
pub fn evaluate_checkout(
    committee: &LockCommittee,
    expected_slot: &[u8; 32],
    expected_child_lock: &[u8; 32],
    expected_entry_hash: &[u8; 32],
    receipts: &[LockReceipt],
    trusted_servers: &[LockPubKey],
) -> CheckoutVerdict {
    evaluate_checkout_inner(
        committee,
        expected_slot,
        expected_child_lock,
        expected_entry_hash,
        receipts,
        trusted_servers,
        None,
    )
}

/// Evaluates merchant PoS checkout receipts together with `anchor_id` bucket binding,
/// `init.deletable_at` vs. `retain_until_quarter` retention enforcement, and exact active
/// `manifest_revision` binding (Concept §4.3, §5.3, §6.6).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_checkout_with_policy(
    committee: &LockCommittee,
    anchor_id: &[u8; 32],
    expected_slot: &[u8; 32],
    expected_child_lock: &[u8; 32],
    expected_entry_hash: &[u8; 32],
    init_deletable_at_ms: u64,
    manifest_retain_until_quarter: u16,
    manifest_revision: u64,
    receipts: &[LockReceipt],
    trusted_servers: &[LockPubKey],
) -> CheckoutVerdict {
    evaluate_checkout_inner(
        committee,
        expected_slot,
        expected_child_lock,
        expected_entry_hash,
        receipts,
        trusted_servers,
        Some(CheckoutPolicy {
            anchor_id,
            init_deletable_at_ms,
            manifest_retain_until_quarter,
            manifest_revision,
        }),
    )
}

fn evaluate_checkout_inner(
    committee: &LockCommittee,
    expected_slot: &[u8; 32],
    expected_child_lock: &[u8; 32],
    expected_entry_hash: &[u8; 32],
    receipts: &[LockReceipt],
    trusted_servers: &[LockPubKey],
    policy: Option<CheckoutPolicy<'_>>,
) -> CheckoutVerdict {
    if committee.validate().is_err() {
        return CheckoutVerdict::Red;
    }

    if let Some(p) = policy {
        if p.manifest_revision == 0
            || !retention_covers(p.init_deletable_at_ms, p.manifest_retain_until_quarter)
        {
            return CheckoutVerdict::Red;
        }
    }

    let mut seen_first_write: HashSet<LockPubKey> = HashSet::with_capacity(committee.members.len());

    for receipt in receipts {
        if !committee.contains(&receipt.lock_pub)
            || receipt.slot != *expected_slot
            || receipt.recipient_nonce == [0u8; 32]
            || (receipt.kind == LockReceiptKind::FirstWrite && receipt.write_seq == 0)
            || receipt.manifest_revision == 0
            || decode_quarter(receipt.retain_until_quarter).is_err()
        {
            continue;
        }

        if let Some(p) = policy {
            if receipt.manifest_revision != p.manifest_revision
                || receipt.bucket != derive_bucket(p.anchor_id, &receipt.lock_pub)
            {
                continue;
            }
        }

        if !receipt.verify_signature() {
            continue;
        }

        if receipt.kind == LockReceiptKind::ConflictSeen {
            return CheckoutVerdict::Red;
        }

        if let Some(p) = policy {
            if receipt.retain_until_quarter != p.manifest_retain_until_quarter
                || !retention_covers(p.init_deletable_at_ms, receipt.retain_until_quarter)
            {
                return CheckoutVerdict::Red;
            }
        }

        if receipt.child_lock != *expected_child_lock || receipt.entry_hash != *expected_entry_hash
        {
            return CheckoutVerdict::Red;
        }

        seen_first_write.insert(receipt.lock_pub);
    }

    let ok_count = seen_first_write.len();
    let trusted_count = seen_first_write
        .iter()
        .filter(|pk| trusted_servers.contains(*pk))
        .count();

    if ok_count >= usize::from(committee.threshold) && trusted_count >= committee.needed_trusted() {
        CheckoutVerdict::Green
    } else {
        CheckoutVerdict::Yellow
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::encode_quarter;
    use ed25519_dalek::{Signer, SigningKey};

    #[allow(clippy::too_many_arguments)]
    fn make_signed_receipt_rev(
        sk: &SigningKey,
        kind: LockReceiptKind,
        anchor_id: &[u8; 32],
        slot: [u8; 32],
        child_lock: [u8; 32],
        entry_hash: [u8; 32],
        write_seq: u64,
        retain_until_quarter: u16,
        manifest_revision: u64,
    ) -> LockReceipt {
        let lock_pub = sk.verifying_key().to_bytes();
        let mut r = LockReceipt {
            kind,
            lock_pub,
            bucket: derive_bucket(anchor_id, &lock_pub),
            slot,
            child_lock,
            entry_hash,
            retain_until_quarter,
            manifest_revision,
            write_seq,
            bucket_head: [0x55; 32],
            recipient_nonce: [0x99; 32],
            sig: [0; 64],
        };
        r.sig = sk.sign(&r.digest()).to_bytes();
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn make_signed_receipt(
        sk: &SigningKey,
        kind: LockReceiptKind,
        anchor_id: &[u8; 32],
        slot: [u8; 32],
        child_lock: [u8; 32],
        entry_hash: [u8; 32],
        write_seq: u64,
        retain_until_quarter: u16,
    ) -> LockReceipt {
        make_signed_receipt_rev(
            sk,
            kind,
            anchor_id,
            slot,
            child_lock,
            entry_hash,
            write_seq,
            retain_until_quarter,
            1,
        )
    }

    #[test]
    fn test_exhaustive_green_rule_878_cases() {
        let keys: Vec<SigningKey> = (1u8..=5u8)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect();
        let pubs: Vec<LockPubKey> = keys
            .iter()
            .map(|sk| sk.verifying_key().to_bytes())
            .collect();

        let anchor_id = [0x11; 32];
        let slot = [0x22; 32];
        let child_a = [0x33; 32];
        let entry_hash_a = [0x44; 32];
        let retain_q = encode_quarter(2031, 2).unwrap();

        let base_receipts: Vec<LockReceipt> = keys
            .iter()
            .enumerate()
            .map(|(i, sk)| {
                make_signed_receipt(
                    sk,
                    LockReceiptKind::FirstWrite,
                    &anchor_id,
                    slot,
                    child_a,
                    entry_hash_a,
                    (i + 1) as u64,
                    retain_q,
                )
            })
            .collect();

        let mut total_states = 0usize;
        let mut quorum_states = 0usize;
        let mut green_states = 0usize;
        let mut violations = 0usize;

        for n in 1usize..=5usize {
            let committee_members = pubs[..n].to_vec();
            let valid_thresholds: Vec<u8> = (1u8..=(n as u8))
                .filter(|&q| 2 * usize::from(q) > n)
                .collect();

            for threshold in valid_thresholds {
                let committee = LockCommittee {
                    members: committee_members.clone(),
                    threshold,
                };
                committee.validate().unwrap();
                let q = usize::from(threshold);
                let needed_trusted = n - q + 1;

                for trusted_mask in 0usize..(1usize << n) {
                    let trusted: Vec<LockPubKey> = (0..n)
                        .filter(|&i| (trusted_mask & (1 << i)) != 0)
                        .map(|i| pubs[i])
                        .collect();

                    for response_mask in 0usize..(1usize << n) {
                        total_states += 1;
                        let resp_count = response_mask.count_ones() as usize;
                        if resp_count >= q {
                            quorum_states += 1;
                        }

                        let receipts: Vec<LockReceipt> = (0..n)
                            .filter(|&i| (response_mask & (1 << i)) != 0)
                            .map(|i| base_receipts[i].clone())
                            .collect();

                        let verdict = evaluate_checkout(
                            &committee,
                            &slot,
                            &child_a,
                            &entry_hash_a,
                            &receipts,
                            &trusted,
                        );

                        // Trusted honest locks held in R cannot participate in a competing spend C.
                        let honest_locked_count =
                            (response_mask & trusted_mask).count_ones() as usize;
                        let max_competing_committee = n - honest_locked_count;
                        let competing_quorum_possible = max_competing_committee >= q;

                        if resp_count >= q && honest_locked_count >= needed_trusted {
                            assert_eq!(verdict, CheckoutVerdict::Green);
                            green_states += 1;
                            if competing_quorum_possible {
                                violations += 1;
                            }
                            // Exhaustively verify every competing mask C of size >= Q hits at least one
                            // server in (response_mask & trusted_mask).
                            for competing_mask in 0usize..(1usize << n) {
                                if (competing_mask.count_ones() as usize) >= q
                                    && (competing_mask & response_mask & trusted_mask) == 0
                                {
                                    violations += 1;
                                }
                            }
                        } else {
                            assert_eq!(verdict, CheckoutVerdict::Yellow);
                            if resp_count >= q {
                                // Strict tightness: when quorum is reached but verdict is Yellow,
                                // a competing subset of size >= Q strictly exists.
                                assert!(competing_quorum_possible);
                            }
                        }
                    }
                }
            }
        }

        assert_eq!(total_states, 3732);
        assert_eq!(quorum_states, 878);
        assert_eq!(violations, 0);
        assert!(green_states > 0);
    }

    #[test]
    fn test_conflict_forged_sig_and_retention_checkout_policy() {
        let keys: Vec<SigningKey> = (10u8..13u8)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect();
        let pubs: Vec<LockPubKey> = keys
            .iter()
            .map(|sk| sk.verifying_key().to_bytes())
            .collect();
        let committee = LockCommittee {
            members: pubs.clone(),
            threshold: 2,
        };
        let anchor_id = [0xAA; 32];
        let slot = [0xBB; 32];
        let child_a = [0xCC; 32];
        let child_b = [0xDD; 32];
        let q_2031_q2 = encode_quarter(2031, 2).unwrap();
        let q_2031_q1 = encode_quarter(2031, 1).unwrap();

        let r0 = make_signed_receipt(
            &keys[0],
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x01; 32],
            1,
            q_2031_q2,
        );
        let r1 = make_signed_receipt(
            &keys[1],
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x01; 32],
            1,
            q_2031_q2,
        );
        // Valid 2/3 with 2 trusted -> Green
        assert_eq!(
            evaluate_checkout(
                &committee,
                &slot,
                &child_a,
                &[0x01; 32],
                &[r0.clone(), r1.clone()],
                &pubs
            ),
            CheckoutVerdict::Green
        );

        // One ConflictSeen from third member flips straight to Red
        let conflict = make_signed_receipt(
            &keys[2],
            LockReceiptKind::ConflictSeen,
            &anchor_id,
            slot,
            child_b,
            [0x02; 32],
            1,
            q_2031_q2,
        );
        assert_eq!(
            evaluate_checkout(
                &committee,
                &slot,
                &child_a,
                &[0x01; 32],
                &[r0.clone(), r1.clone(), conflict.clone()],
                &pubs
            ),
            CheckoutVerdict::Red
        );

        // Forged ConflictSeen MUST be ignored (attacker cannot force bogus Red)
        let mut forged_conflict = conflict;
        forged_conflict.sig[0] ^= 0xFF;
        assert_eq!(
            evaluate_checkout(
                &committee,
                &slot,
                &child_a,
                &[0x01; 32],
                &[r0.clone(), r1.clone(), forged_conflict],
                &pubs
            ),
            CheckoutVerdict::Green
        );

        // Uncovered deletable_at fails retention -> Red
        let uncaught_deletable_at_ms = 2_000_000_000_000; // year 2033
        assert_eq!(
            evaluate_checkout_with_policy(
                &committee,
                &anchor_id,
                &slot,
                &child_a,
                &[0x01; 32],
                uncaught_deletable_at_ms,
                q_2031_q2,
                1,
                &[r0.clone(), r1.clone()],
                &pubs
            ),
            CheckoutVerdict::Red
        );

        // Receipt claiming shorter quarter than manifest fails retention -> Red
        let short_r1 = make_signed_receipt(
            &keys[1],
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x01; 32],
            1,
            q_2031_q1,
        );
        let covered_ms = 1_893_456_000_000; // 2030-01-01
        assert_eq!(
            evaluate_checkout_with_policy(
                &committee,
                &anchor_id,
                &slot,
                &child_a,
                &[0x01; 32],
                covered_ms,
                q_2031_q2,
                1,
                &[r0.clone(), short_r1],
                &pubs
            ),
            CheckoutVerdict::Red
        );

        // Matching covered retention -> Green
        assert_eq!(
            evaluate_checkout_with_policy(
                &committee,
                &anchor_id,
                &slot,
                &child_a,
                &[0x01; 32],
                covered_ms,
                q_2031_q2,
                1,
                &[r0, r1],
                &pubs
            ),
            CheckoutVerdict::Green
        );
    }

    #[test]
    fn test_quorum_certificate_and_equivocation_proof() {
        let sk0 = SigningKey::from_bytes(&[20; 32]);
        let sk1 = SigningKey::from_bytes(&[21; 32]);
        let pk0 = sk0.verifying_key().to_bytes();
        let pk1 = sk1.verifying_key().to_bytes();
        let committee = LockCommittee {
            members: vec![pk0, pk1],
            threshold: 2,
        };
        let anchor_id = [0x31; 32];
        let slot = [0x32; 32];
        let child_a = [0x33; 32];
        let child_b = [0x34; 32];
        let q = encode_quarter(2031, 2).unwrap();

        let r0 = make_signed_receipt(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x77; 32],
            1,
            q,
        );
        let r1 = make_signed_receipt(
            &sk1,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x77; 32],
            1,
            q,
        );

        let qc = QuorumCertificate {
            slot,
            child_lock: child_a,
            receipts: vec![r0.clone(), r1.clone()],
        };
        qc.verify(&committee, Some(q)).unwrap();
        qc.verify_with_anchor(&committee, &anchor_id, q).unwrap();
        qc.verify_with_anchor_and_revision(&committee, &anchor_id, q, 1)
            .unwrap();
        assert_eq!(qc.manifest_revision(), Ok(1));

        // JSON & bincode roundtrips preserve exact signature validity
        let qc_json = serde_json::to_string(&qc).unwrap();
        let qc_from_json: QuorumCertificate = serde_json::from_str(&qc_json).unwrap();
        qc_from_json
            .verify_with_anchor_and_revision(&committee, &anchor_id, q, 1)
            .unwrap();
        let qc_bin = bincode::serialize(&qc).unwrap();
        let qc_from_bin: QuorumCertificate = bincode::deserialize(&qc_bin).unwrap();
        qc_from_bin
            .verify_with_anchor_and_revision(&committee, &anchor_id, q, 1)
            .unwrap();

        // Duplicate signer rejected
        let dup_qc = QuorumCertificate {
            slot,
            child_lock: child_a,
            receipts: vec![r0.clone(), r0.clone()],
        };
        assert_eq!(
            dup_qc.verify(&committee, Some(q)),
            Err("duplicate receipt signer in quorum certificate")
        );

        // Mixed manifest_revision in QC rejected
        let r1_rev2 = make_signed_receipt_rev(
            &sk1,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x77; 32],
            1,
            q,
            2,
        );
        let mixed_qc = QuorumCertificate {
            slot,
            child_lock: child_a,
            receipts: vec![r0.clone(), r1_rev2],
        };
        assert_eq!(
            mixed_qc.manifest_revision(),
            Err("inconsistent manifest_revision across quorum receipts")
        );
        assert_eq!(
            mixed_qc.verify_with_anchor(&committee, &anchor_id, q),
            Err("inconsistent manifest_revision across quorum receipts")
        );

        // Zero manifest_revision rejected
        let r1_rev0 = make_signed_receipt_rev(
            &sk1,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x77; 32],
            1,
            q,
            0,
        );
        let zero_rev_qc = QuorumCertificate {
            slot,
            child_lock: child_a,
            receipts: vec![r1_rev0, r0.clone()],
        };
        assert_eq!(
            zero_rev_qc.verify_with_anchor(&committee, &anchor_id, q),
            Err("receipt manifest_revision must be positive")
        );

        // Same-revision equivocation proof convicts sk0
        let r0_b_rev1 = make_signed_receipt_rev(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_b,
            [0x88; 32],
            2,
            q,
            1,
        );
        let eq = EquivocationProof {
            receipt_a: r0.clone(),
            receipt_b: r0_b_rev1,
        };
        assert_eq!(eq.verify().unwrap(), pk0);

        // Non-conflicting pair rejected as equivocation
        let non_eq = EquivocationProof {
            receipt_a: r1.clone(),
            receipt_b: r1,
        };
        assert_eq!(non_eq.verify(), Err("receipts do not conflict"));
    }

    #[test]
    fn test_equivocation_proof_requires_two_valid_conflicting_first_writes() {
        let sk0 = SigningKey::from_bytes(&[25; 32]);
        let pk0 = sk0.verifying_key().to_bytes();
        let anchor_id = [0x35; 32];
        let slot = [0x36; 32];
        let child_a = [0x37; 32];
        let child_b = [0x38; 32];
        let q = encode_quarter(2031, 2).unwrap();

        let r0 = make_signed_receipt_rev(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x77; 32],
            1,
            q,
            1,
        );
        let r0_same_child_diff_eh = make_signed_receipt_rev(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x89; 32],
            2,
            q,
            1,
        );
        assert_eq!(
            EquivocationProof {
                receipt_a: r0.clone(),
                receipt_b: r0_same_child_diff_eh,
            }
            .verify(),
            Ok(pk0)
        );

        let r0_cs = make_signed_receipt_rev(
            &sk0,
            LockReceiptKind::ConflictSeen,
            &anchor_id,
            slot,
            child_b,
            [0x88; 32],
            2,
            q,
            1,
        );
        assert_eq!(
            EquivocationProof {
                receipt_a: r0.clone(),
                receipt_b: r0_cs,
            }
            .verify(),
            Err("equivocation requires two FirstWrite receipts")
        );

        let mut forged_b = make_signed_receipt_rev(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_b,
            [0x88; 32],
            2,
            q,
            1,
        );
        forged_b.sig[0] ^= 0xFF;
        assert_eq!(
            EquivocationProof {
                receipt_a: r0,
                receipt_b: forged_b,
            }
            .verify(),
            Err("invalid equivocation receipt signature")
        );
    }

    #[test]
    fn test_equivocation_proof_rejects_cross_revision_first_writes() {
        let sk0 = SigningKey::from_bytes(&[30; 32]);
        let pk0 = sk0.verifying_key().to_bytes();
        let anchor_id = [0x41; 32];
        let slot = [0x42; 32];
        let child_a = [0x43; 32];
        let child_b = [0x44; 32];
        let q = encode_quarter(2031, 2).unwrap();

        let r0_rev1 = make_signed_receipt_rev(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x77; 32],
            1,
            q,
            1,
        );
        let r0_b_rev1 = make_signed_receipt_rev(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_b,
            [0x88; 32],
            2,
            q,
            1,
        );
        let same_rev_eq = EquivocationProof {
            receipt_a: r0_rev1.clone(),
            receipt_b: r0_b_rev1,
        };
        assert_eq!(same_rev_eq.verify(), Ok(pk0));

        // Honest minority server converging from rev 1 losing branch to rev 2 QC winner must NOT be convicted
        let r0_b_rev2 = make_signed_receipt_rev(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_b,
            [0x88; 32],
            2,
            q,
            2,
        );
        let cross_rev_eq = EquivocationProof {
            receipt_a: r0_rev1,
            receipt_b: r0_b_rev2,
        };
        assert_eq!(
            cross_rev_eq.verify(),
            Err("equivocation receipts must share the same manifest_revision")
        );
    }

    #[test]
    fn test_conflict_seen_with_zero_write_seq_triggers_red_while_first_write_zero_ignored() {
        let keys: Vec<SigningKey> = (40u8..43u8)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect();
        let pubs: Vec<LockPubKey> = keys
            .iter()
            .map(|sk| sk.verifying_key().to_bytes())
            .collect();
        let committee = LockCommittee {
            members: pubs.clone(),
            threshold: 2,
        };
        let anchor_id = [0x51; 32];
        let slot = [0x52; 32];
        let child_a = [0x53; 32];
        let child_b = [0x54; 32];
        let eh_a = [0x55; 32];
        let eh_b = [0x56; 32];
        let q = encode_quarter(2031, 2).unwrap();
        let covered_ms = 1_893_456_000_000;

        let fw0 = make_signed_receipt(
            &keys[0],
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );
        let fw1 = make_signed_receipt(
            &keys[1],
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );
        let fw2_zero = make_signed_receipt(
            &keys[2],
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            0,
            q,
        );
        let cs2_zero = make_signed_receipt(
            &keys[2],
            LockReceiptKind::ConflictSeen,
            &anchor_id,
            slot,
            child_b,
            eh_b,
            0,
            q,
        );

        assert_eq!(
            evaluate_checkout(
                &committee,
                &slot,
                &child_a,
                &eh_a,
                &[fw0.clone(), fw1.clone()],
                &pubs
            ),
            CheckoutVerdict::Green
        );
        assert_eq!(
            evaluate_checkout(
                &committee,
                &slot,
                &child_a,
                &eh_a,
                &[fw0.clone(), fw2_zero],
                &pubs
            ),
            CheckoutVerdict::Yellow
        );
        assert_eq!(
            evaluate_checkout(
                &committee,
                &slot,
                &child_a,
                &eh_a,
                &[fw0.clone(), fw1.clone(), cs2_zero.clone()],
                &pubs
            ),
            CheckoutVerdict::Red
        );
        assert_eq!(
            evaluate_checkout_with_policy(
                &committee,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                1,
                &[fw0, fw1, cs2_zero],
                &pubs
            ),
            CheckoutVerdict::Red
        );
    }

    #[test]
    fn test_evaluate_checkout_requires_exact_expected_entry_hash_uniform_red() {
        let keys: Vec<SigningKey> = (50u8..53u8)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect();
        let pubs: Vec<LockPubKey> = keys
            .iter()
            .map(|sk| sk.verifying_key().to_bytes())
            .collect();
        let committee = LockCommittee {
            members: pubs.clone(),
            threshold: 2,
        };
        let trusted_subset = vec![pubs[0], pubs[1]]; // pubs[2] intentionally untrusted
        let anchor_id = [0x61; 32];
        let slot = [0x62; 32];
        let child_a = [0x63; 32];
        let eh_ok = [0x64; 32];
        let eh_bad = [0x65; 32];
        let q = encode_quarter(2031, 2).unwrap();
        let covered_ms = 1_893_456_000_000;

        let fw0_ok = make_signed_receipt(
            &keys[0],
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_ok,
            1,
            q,
        );
        let fw1_ok = make_signed_receipt(
            &keys[1],
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_ok,
            1,
            q,
        );
        let fw1_bad = make_signed_receipt(
            &keys[1],
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_bad,
            1,
            q,
        );
        let fw2_untrusted_bad = make_signed_receipt(
            &keys[2],
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_bad,
            1,
            q,
        );

        assert_eq!(
            evaluate_checkout(
                &committee,
                &slot,
                &child_a,
                &eh_ok,
                &[fw0_ok.clone(), fw1_ok.clone()],
                &trusted_subset
            ),
            CheckoutVerdict::Green
        );
        assert_eq!(
            evaluate_checkout(
                &committee,
                &slot,
                &child_a,
                &eh_ok,
                &[fw0_ok.clone(), fw1_bad],
                &trusted_subset
            ),
            CheckoutVerdict::Red
        );
        assert_eq!(
            evaluate_checkout_with_policy(
                &committee,
                &anchor_id,
                &slot,
                &child_a,
                &eh_ok,
                covered_ms,
                q,
                1,
                &[fw0_ok, fw1_ok, fw2_untrusted_bad],
                &trusted_subset
            ),
            CheckoutVerdict::Red
        );
    }

    fn build_two_rev_manifest_for_qc_tests(
    ) -> ([u8; 32], u16, AnchorManifest, SigningKey, SigningKey) {
        let creator_mig_sk = SigningKey::from_bytes(&[91; 32]);
        let sk1 = SigningKey::from_bytes(&[92; 32]);
        let sk2 = SigningKey::from_bytes(&[93; 32]);
        let sk3 = SigningKey::from_bytes(&[94; 32]);
        let mk_entry = |seed: u8, sk: &SigningKey| -> crate::manifest::ServerEntry {
            let lp = sk.verifying_key().to_bytes();
            let write_url = format!("https://s{seed}.example/sync.php");
            let read_url = format!("https://s{seed}.example/locks");
            let ts = 1_794_916_800;
            let msg =
                crate::crypto::format_lock_delegate_message(&lp, &lp, &write_url, &read_url, ts);
            crate::manifest::ServerEntry {
                write_url,
                read_url,
                admin_pub: lp,
                lock_pub: lp,
                nominated_by: crate::manifest::NominatedBy::Creator,
                locator_issued_at: ts,
                locator_sig: sk.sign(msg.as_bytes()).to_bytes(),
            }
        };
        let (s1, s2, s3) = (mk_entry(1, &sk1), mk_entry(2, &sk2), mk_entry(3, &sk3));
        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone(), s3.clone()],
            successors: vec![],
            authority: crate::manifest::AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();
        let mut prop = crate::rotation::MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1.clone(), s2.clone(), s3.clone()],
            new_successors: vec![],
            retain_until_quarter: q,
            proposed_at: 1_760_050_000,
            initiator: crate::rotation::ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        let prop_hash = prop.core_digest().unwrap();
        prop.proposer_sig = Some(creator_mig_sk.sign(&prop_hash).to_bytes());
        let imp_hash = crate::rotation::compute_import_union_state_hash(
            &anchor_id,
            2,
            None,
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        let import_acks: Vec<crate::rotation::ImportAck> = [&sk1, &sk2, &sk3]
            .iter()
            .map(|sk| {
                let mut ack = crate::rotation::ImportAck {
                    anchor_id,
                    proposal_hash: prop_hash,
                    to_rev: 2,
                    imported_state_hash: imp_hash,
                    retain_until_quarter: q,
                    lock_pub: sk.verifying_key().to_bytes(),
                    acked_at: 1_760_310_000,
                    sig: [0; 64],
                };
                ack.sig = sk.sign(&ack.digest()).to_bytes();
                ack
            })
            .collect();
        let commit_dig =
            crate::rotation::MigrationCert::commit_digest(&anchor_id, &prop_hash, 2, &imp_hash);
        let commit_sigs: Vec<crate::rotation::CommitteeSignature> = [&sk1, &sk2]
            .iter()
            .map(|sk| crate::rotation::CommitteeSignature {
                lock_pub: sk.verifying_key().to_bytes(),
                committed_at: 1_760_310_100,
                sig: sk.sign(&commit_dig).to_bytes(),
            })
            .collect();
        let cert = crate::rotation::MigrationCert {
            anchor_id,
            genesis_manifest: Some(Box::new(rev1)),
            proposal: prop,
            imported_state_hash: imp_hash,
            import_acks,
            commit_sigs,
        };
        let rev2 = AnchorManifest {
            revision: 2,
            threshold: 2,
            servers: vec![s1, s2, s3],
            successors: vec![],
            authority: crate::manifest::AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![],
            },
            migration_chain: vec![cert],
            issued_at_ms: 1_760_050_000_000,
            retain_until_quarter: q,
        };
        rev2.verify_anchor_id(&anchor_id).unwrap();
        (anchor_id, q, rev2, sk1, sk2)
    }

    #[test]
    fn test_quorum_certificate_verify_active_rejects_historical_while_historical_allows() {
        let (anchor_id, q, rev2, sk1, sk2) = build_two_rev_manifest_for_qc_tests();

        let slot = [0xAA; 32];
        let child = [0xBB; 32];
        let eh = [0xCC; 32];
        let qc_rev1 = QuorumCertificate {
            slot,
            child_lock: child,
            receipts: vec![
                make_signed_receipt_rev(
                    &sk1,
                    LockReceiptKind::FirstWrite,
                    &anchor_id,
                    slot,
                    child,
                    eh,
                    1,
                    q,
                    1,
                ),
                make_signed_receipt_rev(
                    &sk2,
                    LockReceiptKind::FirstWrite,
                    &anchor_id,
                    slot,
                    child,
                    eh,
                    1,
                    q,
                    1,
                ),
            ],
        };
        assert_eq!(
            qc_rev1.verify_active(&rev2, &anchor_id),
            Err("receipt manifest_revision mismatch")
        );
        assert!(qc_rev1
            .verify_for_historical_revision(&rev2, &anchor_id)
            .is_ok());

        let qc_rev2 = QuorumCertificate {
            slot,
            child_lock: child,
            receipts: vec![
                make_signed_receipt_rev(
                    &sk1,
                    LockReceiptKind::FirstWrite,
                    &anchor_id,
                    slot,
                    child,
                    eh,
                    1,
                    q,
                    2,
                ),
                make_signed_receipt_rev(
                    &sk2,
                    LockReceiptKind::FirstWrite,
                    &anchor_id,
                    slot,
                    child,
                    eh,
                    1,
                    q,
                    2,
                ),
            ],
        };
        assert!(qc_rev2.verify_active(&rev2, &anchor_id).is_ok());
    }
}
