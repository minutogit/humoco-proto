//! Committee rotation wire types, nomination-binding checks, union resolution,
//! and chain verification for HuMoCo Sync Locks (`SPEC.md` §6.10, Concept §5.4–§5.6).

use crate::causal::LockEntry;
use crate::crypto::{
    derive_bucket, verify_ed25519_strict, CREATOR_HEARTBEAT_DOMAIN, FREEZE_SNAPSHOT_DOMAIN,
    FREEZE_STATE_DOMAIN, IMPORT_ACK_DOMAIN, IMPORT_UNION_STATE_DOMAIN, MAX_MIGRATION_CHAIN_LEN,
    MIGRATION_CERT_DOMAIN, MIGRATION_PROPOSAL_DOMAIN, MIGRATION_VETO_DOMAIN,
};
use crate::manifest::{AnchorAuthority, AnchorManifest, NominatedBy, ServerEntry};
use crate::types::{
    decode_hex_fixed, serde_hex_32, serde_hex_64, serde_hex_opt_32, serde_hex_opt_64,
    LockCommittee, LockPubKey, QuorumCertificate,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Party initiating a committee rotation proposal (`Concept` §5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProposalInitiator {
    /// Voucher creator signed with `creator_mig_sk`.
    Creator,
    /// Co-signer at `cosigner_index` in `AnchorAuthority::cosigner_mig_pubs` after 30d creator inactivity.
    Cosigner {
        /// Index into `AnchorAuthority::cosigner_mig_pubs`.
        cosigner_index: u8,
    },
    /// Any voucher holder promoting pre-declared `successors` matching the failed slot's `NominatedBy`.
    HolderStandby,
}

impl ProposalInitiator {
    fn write_canonical(&self, out: &mut Vec<u8>) {
        match *self {
            Self::Creator => out.push(0x00),
            Self::Cosigner { cosigner_index } => {
                out.push(0x01);
                out.push(cosigner_index);
            }
            Self::HolderStandby => out.push(0x02),
        }
    }
}

/// Optional co-signature by a co-signer approving changes to its nominated seat(s).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignerCosig {
    /// Index into `AnchorAuthority::cosigner_mig_pubs`.
    pub cosigner_index: u8,
    /// Ed25519 signature over [`MigrationProposal::core_digest`].
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

/// Result of checking [`verify_nomination_binding`] on a rotation proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NominationCheckOutcome {
    /// `true` if any `Cosigner(i)` slot had to be shrunk without co-signature / standby replacement.
    pub cosigner_protection_reduced: bool,
}

/// Proposal transitioning an anchor set from `from_rev` to `to_rev = from_rev + 1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationProposal {
    /// Immutable Genesis revision-1 `anchor_id`.
    #[serde(with = "serde_hex_32")]
    pub anchor_id: [u8; 32],
    /// Current revision being rotated away from.
    pub from_rev: u64,
    /// Target revision (`must equal from_rev + 1`).
    pub to_rev: u64,
    /// Target quorum threshold (`1 <= new_threshold <= new_servers.len()`, `2 * threshold > len`).
    pub new_threshold: u8,
    /// Ordered target committee members (`1 <= N <= 5`).
    pub new_servers: Vec<ServerEntry>,
    /// Remaining standby successor servers per nominator.
    pub new_successors: Vec<ServerEntry>,
    /// Immutable bucket retention quarter (`must equal prev_manifest.retain_until_quarter`).
    pub retain_until_quarter: u16,
    /// Proposal creation timestamp in UTC Unix seconds (starts the 72h timelock).
    pub proposed_at: u64,
    /// Role initiating the rotation (`Creator`, `Cosigner`, or `HolderStandby`).
    pub initiator: ProposalInitiator,
    /// Proposer Ed25519 signature over [`Self::core_digest`]; `None` iff `HolderStandby`.
    #[serde(with = "serde_hex_opt_64")]
    pub proposer_sig: Option<[u8; 64]>,
    /// Optional co-signer co-signatures over [`Self::core_digest`].
    pub cosigner_cosigs: Vec<CosignerCosig>,
}

impl MigrationProposal {
    /// Validates `new_threshold` and `new_servers` as a strict `LockCommittee`.
    pub fn new_committee(&self) -> Result<LockCommittee, &'static str> {
        let committee = LockCommittee {
            members: self.new_servers.iter().map(|s| s.lock_pub).collect(),
            threshold: self.new_threshold,
        };
        committee.validate()?;
        Ok(committee)
    }

    /// Computes the canonical `HUMOCO_MIGRATION_PROP_V1` SHA-256 digest covering all
    /// proposal parameters and `initiator`, signed by `proposer_sig` and `cosigner_cosigs`.
    pub fn core_digest(&self) -> Result<[u8; 32], &'static str> {
        if self.proposed_at == 0 {
            return Err("proposal timestamp must be positive");
        }
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(MIGRATION_PROPOSAL_DOMAIN);
        buf.extend_from_slice(&self.anchor_id);
        buf.extend_from_slice(&self.from_rev.to_le_bytes());
        buf.extend_from_slice(&self.to_rev.to_le_bytes());
        buf.push(self.new_threshold);
        let server_count =
            u8::try_from(self.new_servers.len()).map_err(|_| "new_servers count overflow")?;
        buf.push(server_count);
        for s in &self.new_servers {
            s.write_canonical(&mut buf);
        }
        let succ_count = u16::try_from(self.new_successors.len())
            .map_err(|_| "new_successors count overflow")?;
        buf.extend_from_slice(&succ_count.to_le_bytes());
        for s in &self.new_successors {
            s.write_canonical(&mut buf);
        }
        buf.extend_from_slice(&self.retain_until_quarter.to_le_bytes());
        buf.extend_from_slice(&self.proposed_at.to_le_bytes());
        self.initiator.write_canonical(&mut buf);
        Ok(Sha256::digest(&buf).into())
    }

    /// Verifies structural validity, authority signatures, retention invariance, and
    /// nomination-binding rules against `prev_manifest` for `expected_anchor_id`.
    pub fn verify_against_manifest(
        &self,
        expected_anchor_id: &[u8; 32],
        prev_manifest: &AnchorManifest,
    ) -> Result<NominationCheckOutcome, &'static str> {
        prev_manifest.verify_anchor_id(expected_anchor_id)?;
        self.verify_against_verified_manifest(expected_anchor_id, prev_manifest)
    }

    pub(crate) fn verify_against_verified_manifest(
        &self,
        expected_anchor_id: &[u8; 32],
        prev_manifest: &AnchorManifest,
    ) -> Result<NominationCheckOutcome, &'static str> {
        prev_manifest.validate_local()?;
        if self.anchor_id != *expected_anchor_id {
            return Err("proposal anchor_id mismatch");
        }
        if self.from_rev != prev_manifest.revision {
            return Err("proposal from_rev does not match current manifest revision");
        }
        if self.to_rev != self.from_rev.checked_add(1).ok_or("revision overflow")? {
            return Err("proposal to_rev must equal from_rev + 1");
        }
        if self.retain_until_quarter != prev_manifest.retain_until_quarter {
            return Err("proposal must preserve retain_until_quarter");
        }
        let committee = self.new_committee()?;
        let cosigner_count = prev_manifest.authority.cosigner_mig_pubs.len();
        for server in &self.new_servers {
            server.validate(cosigner_count)?;
        }
        for (i, succ) in self.new_successors.iter().enumerate() {
            succ.validate(cosigner_count)?;
            if committee.contains(&succ.lock_pub) {
                return Err("proposal successor lock_pub already in active new_servers");
            }
            if self.new_successors[..i]
                .iter()
                .any(|p| p.lock_pub == succ.lock_pub)
            {
                return Err("duplicate proposal successor lock_pub");
            }
        }

        let digest = self.core_digest()?;
        match self.initiator {
            ProposalInitiator::Creator => {
                let sig = self
                    .proposer_sig
                    .ok_or("creator proposal requires proposer_sig")?;
                if !verify_ed25519_strict(&prev_manifest.authority.creator_mig_pub, &digest, &sig) {
                    return Err("invalid creator proposer_sig");
                }
            }
            ProposalInitiator::Cosigner { cosigner_index } => {
                let sig = self
                    .proposer_sig
                    .ok_or("cosigner proposal requires proposer_sig")?;
                let g_pub = prev_manifest
                    .authority
                    .cosigner_mig_pubs
                    .get(usize::from(cosigner_index))
                    .ok_or("cosigner_index out of range")?;
                if !verify_ed25519_strict(g_pub, &digest, &sig) {
                    return Err("invalid cosigner proposer_sig");
                }
            }
            ProposalInitiator::HolderStandby => {
                if self.proposer_sig.is_some() || !self.cosigner_cosigs.is_empty() {
                    return Err("holder standby proposal must not carry authority signatures");
                }
            }
        }

        let mut seen_cosig_idx = HashSet::new();
        for cosig in &self.cosigner_cosigs {
            if !seen_cosig_idx.insert(cosig.cosigner_index) {
                return Err("duplicate cosigner cosig");
            }
            let g_pub = prev_manifest
                .authority
                .cosigner_mig_pubs
                .get(usize::from(cosig.cosigner_index))
                .ok_or("cosigner cosig index out of range")?;
            if !verify_ed25519_strict(g_pub, &digest, &cosig.sig) {
                return Err("invalid cosigner cosig");
            }
        }

        verify_nomination_binding(prev_manifest, self)
    }
}

fn server_slices_same_identity<'a, I1, I2>(a: I1, b: I2) -> bool
where
    I1: IntoIterator<Item = &'a ServerEntry>,
    I2: IntoIterator<Item = &'a ServerEntry>,
{
    let mut ia = a.into_iter();
    let mut ib = b.into_iter();
    loop {
        match (ia.next(), ib.next()) {
            (Some(sa), Some(sb)) if sa.same_identity(sb) => continue,
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// Returns `true` iff `proposal` strictly expands `prev_manifest` by preserving every existing
/// active server identity while increasing committee size and keeping `new_threshold >= prev.threshold`.
pub fn is_pure_committee_growth(
    prev_manifest: &AnchorManifest,
    proposal: &MigrationProposal,
) -> bool {
    proposal.new_servers.len() > prev_manifest.servers.len()
        && proposal.new_threshold >= prev_manifest.threshold
        && prev_manifest.servers.iter().all(|old_s| {
            proposal
                .new_servers
                .iter()
                .any(|new_s| new_s.same_identity(old_s))
        })
}

/// Pure verifier enforcing Concept §5.4 nomination-binding across revisions:
///
/// - A `HolderStandby` proposal may only swap active slots with the next declared standby
///   successor of the same `NominatedBy` origin while leaving threshold and committee size intact.
/// - A `Cosigner(i)` seat cannot be reassigned to an unendorsed server or replaced by a creator
///   server unless co-signer `i` co-signed or a declared `Cosigner(i)` successor is promoted
///   in declaration order; if no successors remain, the seat may only shrink (flagging
///   `cosigner_protection_reduced`) without increasing creator-seat count.
pub fn verify_nomination_binding(
    prev_manifest: &AnchorManifest,
    proposal: &MigrationProposal,
) -> Result<NominationCheckOutcome, &'static str> {
    if proposal.initiator == ProposalInitiator::HolderStandby {
        if proposal.new_threshold != prev_manifest.threshold
            || proposal.new_servers.len() != prev_manifest.servers.len()
        {
            return Err("holder standby rotation cannot alter committee size or threshold");
        }
        if server_slices_same_identity(&proposal.new_servers, &prev_manifest.servers) {
            return Err("holder standby rotation must replace at least one server");
        }
        let mut standby_pool = prev_manifest.successors.clone();
        for (old_s, new_s) in prev_manifest.servers.iter().zip(&proposal.new_servers) {
            if new_s.same_identity(old_s) {
                continue;
            }
            let next_pos = standby_pool
                .iter()
                .position(|cand| cand.nominated_by == old_s.nominated_by)
                .ok_or("no declared standby successor available for slot origin")?;
            let expected_succ = standby_pool.remove(next_pos);
            if !new_s.same_identity(&expected_succ) {
                return Err("holder standby rotation must promote the next declared successor");
            }
        }
        if !server_slices_same_identity(&proposal.new_successors, &standby_pool) {
            return Err("holder standby rotation must remove exactly the promoted successors");
        }
        return Ok(NominationCheckOutcome {
            cosigner_protection_reduced: false,
        });
    }

    let mut signed_cosigners = HashSet::new();
    if let ProposalInitiator::Cosigner { cosigner_index } = proposal.initiator {
        signed_cosigners.insert(cosigner_index);
    }
    for cosig in &proposal.cosigner_cosigs {
        signed_cosigners.insert(cosig.cosigner_index);
    }

    let creator_signed = matches!(proposal.initiator, ProposalInitiator::Creator);
    let mut reduced = false;
    let mut all_cosigners_signed = true;

    for idx_usize in 0..prev_manifest.authority.cosigner_mig_pubs.len() {
        let g_idx = u8::try_from(idx_usize).map_err(|_| "cosigner count overflow")?;
        let role = NominatedBy::Cosigner(g_idx);
        let role_signed = signed_cosigners.contains(&g_idx);
        if !role_signed {
            all_cosigners_signed = false;
        }
        if role_signed {
            continue;
        }
        check_unsigned_role_servers_and_successors(role, prev_manifest, proposal, &mut reduced)?;
    }

    if !creator_signed {
        let mut unused_creator_reduce = false;
        check_unsigned_role_servers_and_successors(
            NominatedBy::Creator,
            prev_manifest,
            proposal,
            &mut unused_creator_reduce,
        )?;
    }

    let prev_creator_cnt = prev_manifest
        .servers
        .iter()
        .filter(|s| s.nominated_by == NominatedBy::Creator)
        .count();
    let new_creator_cnt = proposal
        .new_servers
        .iter()
        .filter(|s| s.nominated_by == NominatedBy::Creator)
        .count();

    let has_cosigners = !prev_manifest.authority.cosigner_mig_pubs.is_empty();
    let unanimous = creator_signed && all_cosigners_signed;

    if has_cosigners && !unanimous {
        if new_creator_cnt > prev_creator_cnt {
            return Err("cannot expand creator-nominated seats without all cosigners co-signing");
        }
        let emergency_cosigner_takeover = !creator_signed
            && all_cosigners_signed
            && new_creator_cnt == 0
            && proposal.new_servers.len() == usize::from(prev_manifest.threshold)
            && proposal.new_servers.len() <= prev_manifest.servers.len();
        for idx_usize in 0..prev_manifest.authority.cosigner_mig_pubs.len() {
            let g_idx = u8::try_from(idx_usize).map_err(|_| "cosigner count overflow")?;
            let role = NominatedBy::Cosigner(g_idx);
            let prev_cnt = prev_manifest
                .servers
                .iter()
                .filter(|s| s.nominated_by == role)
                .count();
            let new_cnt = proposal
                .new_servers
                .iter()
                .filter(|s| s.nominated_by == role)
                .count();
            if new_cnt > prev_cnt && !emergency_cosigner_takeover {
                return Err(
                    "cannot expand nominated seats without creator and all cosigners signing",
                );
            }
        }
    }

    if prev_manifest.threshold >= 2 && proposal.new_threshold < 2 {
        return Err("cannot shrink multi-server committee below threshold 2");
    }

    if has_cosigners && !unanimous {
        if proposal.new_threshold < prev_manifest.threshold {
            return Err(
                "cannot reduce committee threshold without creator and all cosigners signing",
            );
        }
        if proposal.new_threshold > prev_manifest.threshold {
            return Err(
                "cannot alter committee threshold without creator and all cosigners signing",
            );
        }
    }

    Ok(NominationCheckOutcome {
        cosigner_protection_reduced: reduced,
    })
}

fn check_unsigned_role_servers_and_successors(
    role: NominatedBy,
    prev_manifest: &AnchorManifest,
    proposal: &MigrationProposal,
    reduced_flag: &mut bool,
) -> Result<(), &'static str> {
    let prev_active: Vec<&ServerEntry> = prev_manifest
        .servers
        .iter()
        .filter(|s| s.nominated_by == role)
        .collect();
    let new_active: Vec<&ServerEntry> = proposal
        .new_servers
        .iter()
        .filter(|s| s.nominated_by == role)
        .collect();

    if new_active.len() > prev_active.len() {
        return Err("cannot expand seats for an un-signed nominator");
    }

    let prev_succ: Vec<&ServerEntry> = prev_manifest
        .successors
        .iter()
        .filter(|s| s.nominated_by == role)
        .collect();
    let new_succ: Vec<&ServerEntry> = proposal
        .new_successors
        .iter()
        .filter(|s| s.nominated_by == role)
        .collect();

    let prev_active_set: HashSet<([u8; 32], [u8; 32])> = prev_active
        .iter()
        .map(|s| (s.admin_pub, s.lock_pub))
        .collect();
    let added: Vec<&ServerEntry> = new_active
        .iter()
        .copied()
        .filter(|s| !prev_active_set.contains(&(s.admin_pub, s.lock_pub)))
        .collect();

    if added.len() > prev_succ.len() {
        return Err("replacement server is not in declared standby successors");
    }
    for (idx, added_srv) in added.iter().enumerate() {
        if !added_srv.same_identity(prev_succ[idx]) {
            return Err("standby successors must be promoted in declared FIFO order");
        }
    }
    let remaining_succ = &prev_succ[added.len()..];
    if new_succ.len() != remaining_succ.len()
        || new_succ
            .iter()
            .zip(remaining_succ)
            .any(|(a, b)| !a.same_identity(b))
    {
        return Err("unpromoted successors must remain unchanged for un-signed nominator");
    }

    if new_active.len() < prev_active.len() {
        if !remaining_succ.is_empty() {
            return Err("cannot shrink nominator seat while unused standby successors remain");
        }
        if matches!(role, NominatedBy::Cosigner(_)) {
            *reduced_flag = true;
        }
    }
    Ok(())
}

/// Authority veto cancelling an active `MigrationProposal` during its 72h timelock (`Concept` §5.4–5.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationVeto {
    /// Target `anchor_id`.
    #[serde(with = "serde_hex_32")]
    pub anchor_id: [u8; 32],
    /// Revision that was targeted by the vetoed proposal.
    pub from_rev: u64,
    /// `proposal.core_digest()` being vetoed.
    #[serde(with = "serde_hex_32")]
    pub proposal_hash: [u8; 32],
    /// Public key (`creator_mig_pub` or `cosigner_mig_pubs[i]`) signing the veto.
    #[serde(with = "serde_hex_32")]
    pub vetoer_pub: [u8; 32],
    /// Timestamp of veto creation in UTC Unix seconds.
    pub vetoed_at: u64,
    /// Ed25519 signature over `HUMOCO_MIGRATION_VETO_V1`.
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

impl MigrationVeto {
    /// Computes the canonical `HUMOCO_MIGRATION_VETO_V1` SHA-256 digest.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(MIGRATION_VETO_DOMAIN);
        hasher.update(self.anchor_id);
        hasher.update(self.from_rev.to_le_bytes());
        hasher.update(self.proposal_hash);
        hasher.update(self.vetoer_pub);
        hasher.update(self.vetoed_at.to_le_bytes());
        hasher.finalize().into()
    }

    /// Verifies that `vetoer_pub` is a legitimate authority distinct from the proposer and that
    /// `sig` validates cleanly over `self.digest()`.
    pub fn verify(
        &self,
        authority: &AnchorAuthority,
        proposer_initiator: &ProposalInitiator,
    ) -> Result<(), &'static str> {
        if self.vetoed_at == 0 {
            return Err("veto timestamp must be positive");
        }
        let is_creator = self.vetoer_pub == authority.creator_mig_pub;
        let cosigner_idx = authority
            .cosigner_mig_pubs
            .iter()
            .position(|g| *g == self.vetoer_pub)
            .map(|i| i as u8);
        if !is_creator && cosigner_idx.is_none() {
            return Err("vetoer_pub is not an authority in manifest");
        }
        match *proposer_initiator {
            ProposalInitiator::Creator if is_creator => {
                return Err("creator cannot veto creator's own proposal");
            }
            ProposalInitiator::Cosigner { cosigner_index }
                if cosigner_idx == Some(cosigner_index) =>
            {
                return Err("cosigner cannot veto cosigner's own proposal");
            }
            _ => {}
        }
        let digest = self.digest();
        if !verify_ed25519_strict(&self.vetoer_pub, &digest, &self.sig) {
            return Err("invalid veto signature");
        }
        Ok(())
    }
}

/// Signed creator liveness proof resetting the 30-day co-signer takeover timer (`SPEC.md` §6.10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatorHeartbeat {
    /// Anchor set ID.
    #[serde(with = "serde_hex_32")]
    pub anchor_id: [u8; 32],
    /// Liveness timestamp in UTC Unix seconds.
    pub timestamp_secs: u64,
    /// Creator migration signature (`creator_mig_sk`) over `HUMOCO_CREATOR_HB_V1`.
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

impl CreatorHeartbeat {
    /// Computes the canonical `HUMOCO_CREATOR_HB_V1` SHA-256 digest.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(CREATOR_HEARTBEAT_DOMAIN);
        hasher.update(self.anchor_id);
        hasher.update(self.timestamp_secs.to_le_bytes());
        hasher.finalize().into()
    }

    /// Strictly verifies `sig` against `creator_mig_pub`.
    pub fn verify(&self, creator_mig_pub: &[u8; 32]) -> bool {
        if self.timestamp_secs == 0 {
            return false;
        }
        let digest = self.digest();
        verify_ed25519_strict(creator_mig_pub, &digest, &self.sig)
    }
}

/// Authoritative provenance explaining why a slot sits in conflict quarantine (`SPEC.md` §6.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictProvenance {
    /// Slot holds `>= 2` competing entries or participates directly in a distinct-slot
    /// `(parent_entry_hash, output_branch)` branch conflict.
    RootConflict,
    /// Single-entry descendant quarantined solely because an ancestor conflict remained unresolved.
    DescendantQuarantine,
    /// Terminal conflict caused by an ambiguous same-revision dual-QC equivocation; never heals or promotes.
    DualQcLocked,
}

impl ConflictProvenance {
    /// Canonical single-byte wire tag used inside freeze and import state digests.
    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::RootConflict => 0x01,
            Self::DescendantQuarantine => 0x02,
            Self::DualQcLocked => 0x03,
        }
    }
}

/// Deterministic commitment over a server's locked entries and unresolved conflict pairs
/// exported during Phase 1 (`?lock_freeze`).
pub fn compute_freeze_state_hash(
    anchor_id: &[u8; 32],
    from_rev: u64,
    entries: &[LockEntry],
    conflicts: &[(u64, ConflictProvenance, Vec<LockEntry>)],
) -> Result<[u8; 32], &'static str> {
    let mut single_items: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(entries.len());
    for entry in entries {
        single_items.push((entry.slot, entry.entry_hash()?));
    }
    single_items.sort_unstable();

    type FreezeConflictItem = ([u8; 32], u64, ConflictProvenance, Vec<[u8; 32]>);
    let mut conflict_items: Vec<FreezeConflictItem> = Vec::with_capacity(conflicts.len());
    for (origin_rev, provenance, group) in conflicts {
        if *origin_rev == 0 || *origin_rev > from_rev {
            return Err("conflict group origin_rev out of bounds");
        }
        if group.is_empty() {
            return Err("conflict group must not be empty");
        }
        let slot = group[0].slot;
        let mut hashes = Vec::with_capacity(group.len());
        for entry in group {
            if entry.slot != slot {
                return Err("conflict group entries must share identical slot");
            }
            hashes.push(entry.entry_hash()?);
        }
        hashes.sort_unstable();
        hashes.dedup();
        conflict_items.push((slot, *origin_rev, *provenance, hashes));
    }
    conflict_items.sort_unstable();
    for pair in conflict_items.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err("duplicate conflict slot in freeze state");
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(FREEZE_STATE_DOMAIN);
    hasher.update(anchor_id);
    hasher.update(from_rev.to_le_bytes());
    hasher.update(
        u64::try_from(single_items.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    for (slot, eh) in single_items {
        hasher.update(slot);
        hasher.update(eh);
    }
    hasher.update(
        u64::try_from(conflict_items.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    for (slot, origin_rev, provenance, hashes) in conflict_items {
        hasher.update(slot);
        hasher.update(origin_rev.to_le_bytes());
        hasher.update([provenance.tag_byte()]);
        hasher.update(
            u64::try_from(hashes.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        for eh in hashes {
            hasher.update(eh);
        }
    }
    Ok(hasher.finalize().into())
}

/// Signed Phase-1 snapshot attesting a server's frozen bucket contents (`SPEC.md` §6.10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeSnapshot {
    /// Immutable Genesis `anchor_id`.
    #[serde(with = "serde_hex_32")]
    pub anchor_id: [u8; 32],
    /// Server-blinded bucket `derive_bucket(anchor_id, lock_pub)`.
    #[serde(with = "serde_hex_32")]
    pub bucket: [u8; 32],
    /// Current revision whose bucket state was frozen.
    pub from_rev: u64,
    /// Immutable bucket retention quarter.
    pub retain_until_quarter: u16,
    /// Bucket write counter at snapshot time.
    pub write_seq: u64,
    /// Bucket hash-chain tip at snapshot time.
    #[serde(with = "serde_hex_32")]
    pub bucket_head: [u8; 32],
    /// Commitment over all entries and conflicts via [`compute_freeze_state_hash`].
    #[serde(with = "serde_hex_32")]
    pub state_hash: [u8; 32],
    /// Optional single-voucher root slot binding persisted on the frozen bucket.
    #[serde(default, with = "serde_hex_opt_32")]
    pub bound_root_slot: Option<[u8; 32]>,
    /// `true` once locked permanently to a valid `proposal_hash`, `false` for temporary pre-proposal freeze.
    pub permanent: bool,
    /// Core digest of the bound [`MigrationProposal`], `Some` iff `permanent == true`.
    #[serde(with = "serde_hex_opt_32")]
    pub proposal_hash: Option<[u8; 32]>,
    /// Freeze timestamp in UTC Unix seconds.
    pub frozen_at: u64,
    /// Pre-proposal freeze expiration timestamp; `None` when `permanent == true`.
    pub expires_at: Option<u64>,
    /// Signing server's `LockPubKey`.
    #[serde(with = "serde_hex_32")]
    pub lock_pub: LockPubKey,
    /// Ed25519 signature by `S.lock_sk` over `FreezeSnapshot::digest()`.
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

impl FreezeSnapshot {
    /// Computes the canonical `HUMOCO_FREEZE_SNAP_V1` digest signed in `sig`.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(FREEZE_SNAPSHOT_DOMAIN);
        hasher.update(self.anchor_id);
        hasher.update(self.bucket);
        hasher.update(self.from_rev.to_le_bytes());
        hasher.update(self.retain_until_quarter.to_le_bytes());
        hasher.update(self.write_seq.to_le_bytes());
        hasher.update(self.bucket_head);
        hasher.update(self.state_hash);
        match self.bound_root_slot {
            Some(slot) => {
                hasher.update([1u8]);
                hasher.update(slot);
            }
            None => hasher.update([0u8]),
        }
        hasher.update([if self.permanent { 1 } else { 0 }]);
        match self.proposal_hash {
            Some(ph) => {
                hasher.update([1]);
                hasher.update(ph);
            }
            None => hasher.update([0]),
        }
        hasher.update(self.frozen_at.to_le_bytes());
        hasher.update(self.expires_at.unwrap_or(0).to_le_bytes());
        hasher.update(self.lock_pub);
        hasher.finalize().into()
    }

    /// Verifies syntactic invariants, bucket derivation, and `sig`.
    pub fn verify(&self) -> bool {
        if self.frozen_at == 0 || self.from_rev == 0 {
            return false;
        }
        if self.bound_root_slot == Some([0u8; 32]) {
            return false;
        }
        if self.permanent && (self.proposal_hash.is_none() || self.expires_at.is_some()) {
            return false;
        }
        if !self.permanent && (self.proposal_hash.is_some() || self.expires_at.is_none()) {
            return false;
        }
        if self.bucket != derive_bucket(&self.anchor_id, &self.lock_pub) {
            return false;
        }
        let digest = self.digest();
        verify_ed25519_strict(&self.lock_pub, &digest, &self.sig)
    }

    /// Verifies signature, `bound_root_slot` constraint on `depth == 0` entries, and `state_hash`.
    pub fn verify_with_entries(
        &self,
        entries: &[LockEntry],
        conflicts: &[(u64, ConflictProvenance, Vec<LockEntry>)],
    ) -> Result<(), &'static str> {
        if !self.verify() {
            return Err("invalid FreezeSnapshot signature or metadata");
        }
        if let Some(brs) = self.bound_root_slot {
            for e in entries
                .iter()
                .chain(conflicts.iter().flat_map(|(_, _, g)| g.iter()))
            {
                if e.depth == 0 && e.slot != brs {
                    return Err("FreezeSnapshot contains depth-0 entry outside bound_root_slot");
                }
            }
        }
        let expected =
            compute_freeze_state_hash(&self.anchor_id, self.from_rev, entries, conflicts)?;
        if expected != self.state_hash {
            return Err("FreezeSnapshot state_hash does not match entries");
        }
        Ok(())
    }
}

/// Exported conflict group for one slot, carrying the manifest revision where the conflict originated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictGroupExport {
    /// Manifest revision (`1..=from_rev`) at which this conflict group originated.
    pub origin_rev: u64,
    /// Authoritative provenance classifying root/branch conflicts vs. descendant quarantines vs. dual-QC locks.
    pub provenance: ConflictProvenance,
    /// Conflicting entries encoded as canonical 1402-char wire hex.
    pub entries: Vec<String>,
}

/// Exported frozen state supplied by one old server to Phase 2 (`?lock_import`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotExport {
    /// Server-signed Phase 1 freeze snapshot attestation.
    pub snapshot: FreezeSnapshot,
    /// Single-entry slots encoded as canonical 1402-char wire hex.
    pub entries: Vec<String>,
    /// Preserved unresolved `CONFLICT([A, B, ...])` slot entry groups with origin revision.
    pub conflicts: Vec<ConflictGroupExport>,
}

/// Deterministic outcome per slot after QC-aware union across surviving old snapshots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedSlot {
    /// Uncontested entry or conflict resolved cleanly by a verified `QuorumCertificate`.
    Single(Box<LockEntry>),
    /// Multiple distinct spends on `slot` or quarantined branch/descendant lacking an unambiguous
    /// `QuorumCertificate`; preserves SST V5, origin revision, and conflict provenance.
    Conflict {
        /// Earliest authoritative revision (`1..=active_manifest.revision`) of this conflict.
        origin_rev: u64,
        /// Authoritative conflict provenance carried into `LOCK_CONFLICTS` and `HUMOCO_IMPORT_STATE_V1`.
        provenance: ConflictProvenance,
        /// Distinct conflicting `LockEntry` spends preserved for SST V5 extraction.
        entries: Vec<LockEntry>,
    },
}

/// Verified union output passed from [`resolve_import_union`] to target servers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedImportUnion {
    /// Per-slot resolved entries sorted by canonical `slot`.
    pub slots: BTreeMap<[u8; 32], ResolvedSlot>,
    /// Unambiguous `(parent_entry_hash, output_branch) -> child_slot` claims across single & conflict parents.
    pub output_claims: BTreeMap<([u8; 32], u8), [u8; 32]>,
    /// Reconciled single-voucher root slot binding (`Some` iff the frozen bucket was bound).
    pub bound_root_slot: Option<[u8; 32]>,
    /// Deterministic SHA-256 commitment (`HUMOCO_IMPORT_STATE_V1`) signed inside [`ImportAck`].
    pub imported_state_hash: [u8; 32],
}

/// Verifies `>= Q_old` permanent snapshots and computes the lossless union with QC conflict
/// resolution (`Concept` §5.4 Nr. 3).
pub fn resolve_import_union(
    anchor_id: &[u8; 32],
    active_manifest: &AnchorManifest,
    proposal: &MigrationProposal,
    exports: &[SnapshotExport],
    quorum_certificates: &[QuorumCertificate],
    pow_base_bits: u32,
) -> Result<ResolvedImportUnion, &'static str> {
    proposal.verify_against_manifest(anchor_id, active_manifest)?;
    let active_committee = active_manifest.committee()?;
    let proposal_hash = proposal.core_digest()?;

    if exports.len() < usize::from(active_committee.threshold) {
        return Err("fewer than Q_old freeze snapshots supplied for import");
    }

    let mut seen_servers = HashSet::new();
    let mut candidate_entries: BTreeMap<(u32, [u8; 32], [u8; 32]), LockEntry> = BTreeMap::new();
    let mut export_conflict_origins: Vec<BTreeMap<[u8; 32], u64>> =
        Vec::with_capacity(exports.len());
    let mut export_dual_qc_votes: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut resolved_bound_root: Option<[u8; 32]> = None;

    for export in exports {
        let snap = &export.snapshot;
        if snap.anchor_id != *anchor_id || snap.from_rev != active_manifest.revision {
            return Err("snapshot anchor_id or from_rev mismatch");
        }
        if snap.retain_until_quarter != active_manifest.retain_until_quarter {
            return Err("snapshot retain_until_quarter mismatch");
        }
        if !snap.permanent || snap.proposal_hash != Some(proposal_hash) {
            return Err("snapshot is not permanently bound to this proposal");
        }
        if !active_committee.contains(&snap.lock_pub) {
            return Err("snapshot signer is not in active committee");
        }
        if !seen_servers.insert(snap.lock_pub) {
            return Err("duplicate freeze snapshot from same server");
        }
        if let Some(snap_brs) = snap.bound_root_slot {
            match resolved_bound_root {
                Some(prev_brs) if prev_brs != snap_brs => {
                    return Err("conflicting bound_root_slot across freeze snapshots");
                }
                None => resolved_bound_root = Some(snap_brs),
                _ => {}
            }
        }

        let mut decoded_entries = Vec::with_capacity(export.entries.len());
        for hex_s in &export.entries {
            decoded_entries.push(LockEntry::from_wire_hex(hex_s)?);
        }
        let mut decoded_conflicts: Vec<(u64, ConflictProvenance, Vec<LockEntry>)> =
            Vec::with_capacity(export.conflicts.len());
        let mut slot_origins: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        for group in &export.conflicts {
            let mut decoded_group = Vec::with_capacity(group.entries.len());
            for hex_s in &group.entries {
                decoded_group.push(LockEntry::from_wire_hex(hex_s)?);
            }
            if let Some(first) = decoded_group.first() {
                slot_origins.insert(first.slot, group.origin_rev);
                if group.provenance == ConflictProvenance::DualQcLocked {
                    *export_dual_qc_votes.entry(first.slot).or_insert(0) += 1;
                }
            }
            decoded_conflicts.push((group.origin_rev, group.provenance, decoded_group));
        }
        snap.verify_with_entries(&decoded_entries, &decoded_conflicts)?;
        export_conflict_origins.push(slot_origins);

        for entry in decoded_entries
            .into_iter()
            .chain(decoded_conflicts.into_iter().flat_map(|(_, _, g)| g))
        {
            let eh = entry.entry_hash()?;
            let req_bits = crate::crypto::required_lock_pow_bits(pow_base_bits, entry.depth);
            let has_valid_pow = crate::crypto::verify_lock_pow(
                &entry.slot,
                &entry.child_lock,
                entry.depth,
                entry.pow_nonce,
                req_bits,
            );
            match candidate_entries.entry((entry.depth, entry.slot, eh)) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(entry);
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    if has_valid_pow {
                        o.insert(entry);
                    }
                }
            }
        }
    }

    // Verify causal lineage in strict ascending (depth, slot, entry_hash) order (#7b).
    let mut verified_slots: BTreeMap<[u8; 32], Vec<(LockEntry, [u8; 32])>> = BTreeMap::new();
    let mut matched_parents: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
    let mut has_root_entry = false;
    for ((_d, slot, eh), entry) in candidate_entries {
        if entry.depth == 0 {
            has_root_entry = true;
            if let Some(brs) = resolved_bound_root {
                if entry.slot != brs {
                    return Err("imported depth-0 entry does not match bound_root_slot");
                }
            }
            entry.verify_entry(
                anchor_id,
                &active_manifest.authority.creator_mig_pub,
                pow_base_bits,
                None,
            )?;
        } else {
            let parents = verified_slots
                .get(&entry.parent_slot)
                .ok_or("imported entry missing verified parent slot")?;
            let mut parent_hashes = Vec::new();
            for (p, p_eh) in parents {
                if entry
                    .verify_entry(
                        anchor_id,
                        &active_manifest.authority.creator_mig_pub,
                        pow_base_bits,
                        Some(p),
                    )
                    .is_ok()
                {
                    parent_hashes.push(*p_eh);
                }
            }
            if parent_hashes.is_empty() {
                return Err(
                    "imported entry fails causal verification against all candidate parents",
                );
            }
            matched_parents.insert(eh, parent_hashes);
        }
        verified_slots.entry(slot).or_default().push((entry, eh));
    }

    // DESIGN INTENT (not a vulnerability): Cold-empty cosigner rotations (zero root entries across Q_old
    // snapshots) legitimately yield bound_root_slot = None; humoco-sync keeps ticket_admitted = false so
    // first-write admission still enforces bound_root_slot, while any QC-confirmed root survives via quorum intersection.
    if !active_manifest.authority.cosigner_mig_pubs.is_empty()
        && has_root_entry
        && resolved_bound_root.is_none()
    {
        return Err("cosigner-anchored import with root entries requires bound_root_slot");
    }

    // Determine per-slot authoritative origin_rev via order statistic tolerating up to f_both
    // Byzantine/high lies while blocking downgrade lies on fresh active-revision conflicts.
    let f_both = active_committee
        .byzantine_tolerance()
        .min(active_committee.crash_tolerance());
    let inherited_dual_qc_slots: HashSet<[u8; 32]> = export_dual_qc_votes
        .into_iter()
        .filter_map(|(slot, votes)| (votes > f_both).then_some(slot))
        .collect();
    let mut slot_origin_revs: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for slot in verified_slots.keys() {
        let mut votes: Vec<u64> = export_conflict_origins
            .iter()
            .map(|m| m.get(slot).copied().unwrap_or(active_manifest.revision))
            .collect();
        votes.sort_unstable();
        let idx = votes.len().saturating_sub(1 + f_both);
        slot_origin_revs.insert(*slot, votes[idx]);
    }

    let mut committees_by_rev: BTreeMap<u64, LockCommittee> = BTreeMap::new();
    for r in 1..=active_manifest.revision {
        committees_by_rev.insert(r, active_manifest.committee_for_revision(r)?);
    }

    // Resolve conflicts per slot using active-revision QCs or historical QCs (threshold >= 2)
    // strictly fenced to revisions in [slot_origin_rev, active_manifest.revision].
    let entry_has_qc_at_rev = |slot: [u8; 32], entry: &LockEntry, eh: [u8; 32], rev: u64| -> bool {
        let Some(comm_r) = committees_by_rev.get(&rev) else {
            return false;
        };
        if rev < active_manifest.revision && comm_r.threshold < 2 {
            return false;
        }
        quorum_certificates.iter().any(|qc| {
            qc.slot == slot
                && qc.child_lock == entry.child_lock
                && qc.receipts.iter().all(|r| r.entry_hash == eh)
                && qc
                    .verify_with_anchor_and_revision(
                        comm_r,
                        anchor_id,
                        active_manifest.retain_until_quarter,
                        rev,
                    )
                    .is_ok()
        })
    };

    let entry_max_valid_qc_rev = |slot: [u8; 32], entry: &LockEntry, eh: [u8; 32]| -> Option<u64> {
        let origin_rev = slot_origin_revs
            .get(&slot)
            .copied()
            .unwrap_or(active_manifest.revision);
        (origin_rev..=active_manifest.revision)
            .rev()
            .find(|&r| entry_has_qc_at_rev(slot, entry, eh, r))
    };

    let mut post_qc_entries: Vec<(u32, [u8; 32], [u8; 32], LockEntry)> = Vec::new();
    let mut dual_qc_slots: HashSet<[u8; 32]> = HashSet::new();
    for (slot, mut entries_with_hash) in verified_slots {
        entries_with_hash.sort_by_key(|(_, eh)| *eh);
        if entries_with_hash.len() == 1 {
            let (e, eh) = entries_with_hash
                .into_iter()
                .next()
                .ok_or("empty slot list")?;
            post_qc_entries.push((e.depth, slot, eh, e));
            continue;
        }
        if inherited_dual_qc_slots.contains(&slot) {
            dual_qc_slots.insert(slot);
            for (e, eh) in entries_with_hash {
                post_qc_entries.push((e.depth, slot, eh, e));
            }
            continue;
        }

        let origin_rev = slot_origin_revs
            .get(&slot)
            .copied()
            .unwrap_or(active_manifest.revision);
        let mut resolved_winner: Option<(LockEntry, [u8; 32])> = None;
        let mut ambiguous_same_rev = false;
        for r in (origin_rev..=active_manifest.revision).rev() {
            let matches: Vec<(LockEntry, [u8; 32])> = entries_with_hash
                .iter()
                .filter(|(entry, eh)| entry_has_qc_at_rev(slot, entry, *eh, r))
                .cloned()
                .collect();
            if matches.len() == 1 {
                resolved_winner = Some(matches[0].clone());
                break;
            }
            if matches.len() >= 2 {
                ambiguous_same_rev = true;
                dual_qc_slots.insert(slot);
                break;
            }
        }

        if let Some((winner, eh)) = resolved_winner.filter(|_| !ambiguous_same_rev) {
            post_qc_entries.push((winner.depth, slot, eh, winner));
        } else {
            for (e, eh) in entries_with_hash {
                post_qc_entries.push((e.depth, slot, eh, e));
            }
        }
    }

    // Stage 2b (#7a): When competing child slots claim the same (parent_entry_hash, output_branch),
    // an unambiguous highest-revision QC-backed winner prunes rival slots (and Stage 3 prunes
    // their orphaned descendants). Dual-QC across distinct slots stays unresolved/quarantined.
    type BranchKey = ([u8; 32], u8);
    type QcBranchCandidate = (u64, BTreeSet<[u8; 32]>);
    post_qc_entries.sort_by_key(|(d, s, eh, _)| (*d, *s, *eh));
    let mut branch_has_inherited_dual_qc: HashSet<BranchKey> = HashSet::new();
    let mut qc_branch_candidates: BTreeMap<BranchKey, QcBranchCandidate> = BTreeMap::new();
    for (_d, slot, eh, entry) in &post_qc_entries {
        if entry.depth > 0 {
            if let Some(parents) = matched_parents.get(eh) {
                if inherited_dual_qc_slots.contains(slot) {
                    for &p_eh in parents {
                        branch_has_inherited_dual_qc.insert((p_eh, entry.output_branch));
                    }
                }
                if let Some(qc_rev) = entry_max_valid_qc_rev(*slot, entry, *eh) {
                    for &p_eh in parents {
                        qc_branch_candidates
                            .entry((p_eh, entry.output_branch))
                            .and_modify(|(best_rev, slots)| {
                                if qc_rev > *best_rev {
                                    *best_rev = qc_rev;
                                    slots.clear();
                                    slots.insert(*slot);
                                } else if qc_rev == *best_rev {
                                    slots.insert(*slot);
                                }
                            })
                            .or_insert_with(|| (qc_rev, BTreeSet::from([*slot])));
                    }
                }
            }
        }
    }
    let mut dual_qc_branches: HashSet<BranchKey> = branch_has_inherited_dual_qc.clone();
    for (k, (_, slots)) in &qc_branch_candidates {
        if slots.len() >= 2 {
            dual_qc_branches.insert(*k);
        }
    }
    let qc_claimed_branch_slot: BTreeMap<([u8; 32], u8), [u8; 32]> = qc_branch_candidates
        .into_iter()
        .filter_map(|(k, (_, slots))| {
            (slots.len() == 1 && !branch_has_inherited_dual_qc.contains(&k))
                .then(|| slots.into_iter().next().map(|win| (k, win)))
                .flatten()
        })
        .collect();

    // Stage 3: Prune orphaned descendants whose losing causal parent was eliminated (#7c / #7a),
    // then propagate quarantine across any surviving descendants of unresolved conflicts so neither
    // conflicting branch can be promoted to a clean singleton in the new committee.
    let mut live_entry_hashes: HashSet<[u8; 32]> = HashSet::new();
    let mut parent_entry_hashes: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
    let mut live_by_slot: BTreeMap<[u8; 32], Vec<(LockEntry, [u8; 32])>> = BTreeMap::new();
    let mut surviving_in_topo_order: Vec<(u32, [u8; 32], [u8; 32])> = Vec::new();
    for (d, slot, eh, entry) in post_qc_entries {
        if d > 0 {
            let Some(live_parent_eh) = matched_parents
                .get(&eh)
                .and_then(|ps| {
                    ps.iter().find(|p| {
                        live_entry_hashes.contains(*p)
                            && qc_claimed_branch_slot
                                .get(&(**p, entry.output_branch))
                                .is_none_or(|&win_slot| win_slot == slot)
                    })
                })
                .copied()
            else {
                continue;
            };
            parent_entry_hashes.insert(eh, live_parent_eh);
        }
        live_entry_hashes.insert(eh);
        live_by_slot.entry(slot).or_default().push((entry, eh));
        surviving_in_topo_order.push((d, slot, eh));
    }

    let mut quarantined_entry_hashes: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let mut root_conflict_slots: HashSet<[u8; 32]> = HashSet::new();
    for (slot, entries_with_hash) in &live_by_slot {
        if entries_with_hash.len() >= 2 {
            root_conflict_slots.insert(*slot);
            let slot_origin = slot_origin_revs
                .get(slot)
                .copied()
                .unwrap_or(active_manifest.revision);
            for (_, eh) in entries_with_hash {
                quarantined_entry_hashes.insert(*eh, slot_origin);
            }
        }
    }
    // Seed distinct competing child slots claiming the same (parent_entry_hash, output_branch).
    type SlotEntryHashesMap = BTreeMap<[u8; 32], Vec<[u8; 32]>>;
    let mut by_output_branch: BTreeMap<BranchKey, SlotEntryHashesMap> = BTreeMap::new();
    for (slot, entries_with_hash) in &live_by_slot {
        for (e, eh) in entries_with_hash {
            if e.depth > 0 {
                if let Some(&parent_eh) = parent_entry_hashes.get(eh) {
                    by_output_branch
                        .entry((parent_eh, e.output_branch))
                        .or_default()
                        .entry(*slot)
                        .or_default()
                        .push(*eh);
                }
            }
        }
    }
    for (branch_key, slot_map) in by_output_branch {
        if slot_map.len() >= 2 {
            let group_origin = slot_map
                .keys()
                .filter_map(|s| slot_origin_revs.get(s).copied())
                .min()
                .unwrap_or(active_manifest.revision);
            let branch_is_dual_qc = dual_qc_branches.contains(&branch_key);
            for (competing_slot, ehs) in slot_map {
                root_conflict_slots.insert(competing_slot);
                if branch_is_dual_qc {
                    dual_qc_slots.insert(competing_slot);
                }
                for eh in ehs {
                    quarantined_entry_hashes
                        .entry(eh)
                        .and_modify(|rev| *rev = (*rev).min(group_origin))
                        .or_insert(group_origin);
                }
            }
        }
    }
    for (d, slot, eh) in surviving_in_topo_order {
        if d == 0 {
            continue;
        }
        let Some(&parent_eh) = parent_entry_hashes.get(&eh) else {
            continue;
        };
        let Some(&parent_origin_rev) = quarantined_entry_hashes.get(&parent_eh) else {
            continue;
        };
        let slot_origin = slot_origin_revs
            .get(&slot)
            .copied()
            .unwrap_or(active_manifest.revision);
        let effective_origin = parent_origin_rev.min(slot_origin);
        if let Some(slot_entries) = live_by_slot.get(&slot) {
            for (_, sibling_eh) in slot_entries {
                quarantined_entry_hashes
                    .entry(*sibling_eh)
                    .and_modify(|rev| *rev = (*rev).min(effective_origin))
                    .or_insert(effective_origin);
            }
        }
    }

    let mut slots: BTreeMap<[u8; 32], ResolvedSlot> = BTreeMap::new();
    let mut output_claims: BTreeMap<([u8; 32], u8), [u8; 32]> = BTreeMap::new();
    for (slot, mut entries_with_hash) in live_by_slot {
        entries_with_hash.sort_by_key(|(_, eh)| *eh);
        for (e, eh) in &entries_with_hash {
            if e.depth > 0 {
                let parent_eh = *parent_entry_hashes
                    .get(eh)
                    .ok_or("imported entry missing verified parent entry hash")?;
                // `live_by_slot` visits slots in ascending order, so `.or_insert` stores min(slot).
                output_claims
                    .entry((parent_eh, e.output_branch))
                    .or_insert(e.slot);
            }
        }
        let slot_quarantine_rev = entries_with_hash
            .iter()
            .filter_map(|(_, eh)| quarantined_entry_hashes.get(eh).copied())
            .min();
        if entries_with_hash.len() == 1 && slot_quarantine_rev.is_none() {
            let (e, _) = entries_with_hash
                .into_iter()
                .next()
                .ok_or("empty slot list")?;
            slots.insert(slot, ResolvedSlot::Single(Box::new(e)));
        } else {
            let entries = entries_with_hash.into_iter().map(|(e, _)| e).collect();
            let slot_origin = slot_origin_revs
                .get(&slot)
                .copied()
                .unwrap_or(active_manifest.revision);
            let origin_rev =
                slot_quarantine_rev.map_or(slot_origin, |q_rev| q_rev.min(slot_origin));
            let provenance = if dual_qc_slots.contains(&slot) && root_conflict_slots.contains(&slot)
            {
                ConflictProvenance::DualQcLocked
            } else if root_conflict_slots.contains(&slot) {
                ConflictProvenance::RootConflict
            } else {
                ConflictProvenance::DescendantQuarantine
            };
            slots.insert(
                slot,
                ResolvedSlot::Conflict {
                    origin_rev,
                    provenance,
                    entries,
                },
            );
        }
    }

    let imported_state_hash =
        compute_import_union_state_hash(anchor_id, proposal.to_rev, resolved_bound_root, &slots)?;
    Ok(ResolvedImportUnion {
        slots,
        output_claims,
        bound_root_slot: resolved_bound_root,
        imported_state_hash,
    })
}

/// Computes the deterministic SHA-256 commitment over a [`ResolvedSlot`] map (`HUMOCO_IMPORT_STATE_V1`).
pub fn compute_import_union_state_hash(
    anchor_id: &[u8; 32],
    to_rev: u64,
    bound_root_slot: Option<[u8; 32]>,
    slots: &BTreeMap<[u8; 32], ResolvedSlot>,
) -> Result<[u8; 32], &'static str> {
    let mut hasher = Sha256::new();
    hasher.update(IMPORT_UNION_STATE_DOMAIN);
    hasher.update(anchor_id);
    hasher.update(to_rev.to_le_bytes());
    match bound_root_slot {
        Some(slot) => {
            hasher.update([1u8]);
            hasher.update(slot);
        }
        None => hasher.update([0u8]),
    }
    hasher.update(u64::try_from(slots.len()).unwrap_or(u64::MAX).to_le_bytes());
    for (slot, resolved) in slots {
        hasher.update(slot);
        match resolved {
            ResolvedSlot::Single(e) => {
                hasher.update([0x01]);
                hasher.update(e.entry_hash()?);
            }
            ResolvedSlot::Conflict {
                origin_rev,
                provenance,
                entries,
            } => {
                if *origin_rev == 0 || *origin_rev > to_rev {
                    return Err("resolved conflict origin_rev out of bounds");
                }
                hasher.update([0x02, provenance.tag_byte()]);
                hasher.update(origin_rev.to_le_bytes());
                hasher.update(
                    u64::try_from(entries.len())
                        .unwrap_or(u64::MAX)
                        .to_le_bytes(),
                );
                for e in entries {
                    hasher.update(e.entry_hash()?);
                }
            }
        }
    }
    Ok(hasher.finalize().into())
}

/// Target server Phase-2 acknowledgment confirming union import (`SPEC.md` §6.10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportAck {
    /// Immutable Genesis `anchor_id`.
    #[serde(with = "serde_hex_32")]
    pub anchor_id: [u8; 32],
    /// Core digest of the bound [`MigrationProposal`].
    #[serde(with = "serde_hex_32")]
    pub proposal_hash: [u8; 32],
    /// Target revision (`proposal.to_rev`).
    pub to_rev: u64,
    /// Deterministic commitment computed over the imported union via [`compute_import_union_state_hash`].
    #[serde(with = "serde_hex_32")]
    pub imported_state_hash: [u8; 32],
    /// Verified immutable retention quarter.
    pub retain_until_quarter: u16,
    /// Target server's `LockPubKey`.
    #[serde(with = "serde_hex_32")]
    pub lock_pub: LockPubKey,
    /// Target server acceptance timestamp in UTC Unix seconds.
    pub acked_at: u64,
    /// Ed25519 signature by `target.lock_sk` over `ImportAck::digest()`.
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

impl ImportAck {
    /// Computes the canonical `HUMOCO_IMPORT_ACK_V1` digest signed in `sig`.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(IMPORT_ACK_DOMAIN);
        hasher.update(self.anchor_id);
        hasher.update(self.proposal_hash);
        hasher.update(self.to_rev.to_le_bytes());
        hasher.update(self.imported_state_hash);
        hasher.update(self.retain_until_quarter.to_le_bytes());
        hasher.update(self.lock_pub);
        hasher.update(self.acked_at.to_le_bytes());
        hasher.finalize().into()
    }

    /// Strictly verifies `sig` against `lock_pub`.
    pub fn verify(&self) -> bool {
        if self.acked_at == 0 || self.to_rev <= 1 {
            return false;
        }
        let digest = self.digest();
        verify_ed25519_strict(&self.lock_pub, &digest, &self.sig)
    }
}

/// Old-committee server counter-signature committing a completed Phase-3 migration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitteeSignature {
    /// Signing old-committee server `LockPubKey`.
    #[serde(with = "serde_hex_32")]
    pub lock_pub: LockPubKey,
    /// Commit timestamp in UTC Unix seconds.
    pub committed_at: u64,
    /// Ed25519 signature by `S.lock_sk` over [`MigrationCert::commit_digest`].
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

/// Self-verifiable revision transition certificate linking `from_rev` to `to_rev` (`Concept` §5.4, §5.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationCert {
    /// Immutable Genesis `anchor_id`.
    #[serde(with = "serde_hex_32")]
    pub anchor_id: [u8; 32],
    /// Full Genesis Revision-1 manifest; required strictly on step `1 -> 2`, `None` for all later steps.
    pub genesis_manifest: Option<Box<AnchorManifest>>,
    /// Verified proposal authorizing the new committee & successors.
    pub proposal: MigrationProposal,
    /// Union state commitment acknowledged by every target server.
    #[serde(with = "serde_hex_32")]
    pub imported_state_hash: [u8; 32],
    /// Complete set of `ImportAck`s from every member of `proposal.new_servers`.
    pub import_acks: Vec<ImportAck>,
    /// Counter-signatures from at least `Q_old` members of the previous committee.
    pub commit_sigs: Vec<CommitteeSignature>,
}

impl MigrationCert {
    /// Computes the canonical `HUMOCO_MIGRATION_CERT_V1` message digest signed inside `commit_sigs`.
    pub fn commit_digest(
        anchor_id: &[u8; 32],
        proposal_hash: &[u8; 32],
        to_rev: u64,
        imported_state_hash: &[u8; 32],
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(MIGRATION_CERT_DOMAIN);
        hasher.update(anchor_id);
        hasher.update(proposal_hash);
        hasher.update(to_rev.to_le_bytes());
        hasher.update(imported_state_hash);
        hasher.finalize().into()
    }

    /// Computes this certificate's own `commit_digest` using `self.proposal.core_digest()`.
    pub fn digest(&self) -> Result<[u8; 32], &'static str> {
        let prop_hash = self.proposal.core_digest()?;
        Ok(Self::commit_digest(
            &self.anchor_id,
            &prop_hash,
            self.proposal.to_rev,
            &self.imported_state_hash,
        ))
    }

    /// Verifies one migration step `prev_manifest -> next_manifest`, checking proposal authority,
    /// nomination binding, all target `ImportAck`s, and `>= Q_old` old-committee `commit_sigs`.
    pub fn verify_step(
        &self,
        expected_anchor_id: &[u8; 32],
        prev_manifest: &AnchorManifest,
    ) -> Result<(AnchorManifest, bool), &'static str> {
        prev_manifest.verify_anchor_id(expected_anchor_id)?;
        self.verify_step_with_verified_prev(expected_anchor_id, prev_manifest)
    }

    pub(crate) fn verify_step_with_verified_prev(
        &self,
        expected_anchor_id: &[u8; 32],
        prev_manifest: &AnchorManifest,
    ) -> Result<(AnchorManifest, bool), &'static str> {
        if self.anchor_id != *expected_anchor_id {
            return Err("migration cert anchor_id mismatch");
        }
        if prev_manifest.revision == 1 {
            let genesis = self
                .genesis_manifest
                .as_deref()
                .ok_or("rev 1->2 migration cert must carry genesis_manifest")?;
            genesis.validate_local()?;
            if genesis.revision != 1 || !genesis.migration_chain.is_empty() {
                return Err("embedded genesis_manifest must be revision 1");
            }
            if genesis.rev1_anchor_id()? != *expected_anchor_id {
                return Err("embedded genesis_manifest anchor_id mismatch");
            }
            if !genesis.same_identity(prev_manifest) {
                return Err("embedded genesis_manifest mismatch");
            }
        } else if self.genesis_manifest.is_some() {
            return Err("non-genesis migration step must not carry genesis_manifest");
        }

        let binding = self
            .proposal
            .verify_against_verified_manifest(expected_anchor_id, prev_manifest)?;
        let proposal_hash = self.proposal.core_digest()?;

        // Every target server in proposal.new_servers must have acknowledged import with identical state.
        let new_committee = self.proposal.new_committee()?;
        if self.import_acks.len() != new_committee.members.len() {
            return Err("import_acks must cover every target server");
        }
        let mut acked_targets = HashSet::with_capacity(self.import_acks.len());
        for ack in &self.import_acks {
            if ack.anchor_id != *expected_anchor_id
                || ack.proposal_hash != proposal_hash
                || ack.to_rev != self.proposal.to_rev
                || ack.imported_state_hash != self.imported_state_hash
                || ack.retain_until_quarter != self.proposal.retain_until_quarter
                || !new_committee.contains(&ack.lock_pub)
                || !ack.verify()
                || !acked_targets.insert(ack.lock_pub)
            {
                return Err("invalid or duplicate ImportAck in migration cert");
            }
        }

        // At least Q_old distinct previous-committee servers must have signed the commit digest.
        let prev_committee = prev_manifest.committee()?;
        let commit_digest = Self::commit_digest(
            expected_anchor_id,
            &proposal_hash,
            self.proposal.to_rev,
            &self.imported_state_hash,
        );
        let mut committers = HashSet::new();
        for cs in &self.commit_sigs {
            if cs.committed_at == 0 || !prev_committee.contains(&cs.lock_pub) {
                return Err("commit_sig signer not in previous committee");
            }
            if !committers.insert(cs.lock_pub) {
                return Err("duplicate commit_sig signer");
            }
            if !verify_ed25519_strict(&cs.lock_pub, &commit_digest, &cs.sig) {
                return Err("invalid commit_sig signature");
            }
        }
        if committers.len() < usize::from(prev_committee.threshold) {
            return Err("insufficient commit_sigs for Q_old quorum");
        }

        let mut next_chain = prev_manifest.migration_chain.clone();
        next_chain.push(self.clone());
        let next_manifest = AnchorManifest {
            revision: self.proposal.to_rev,
            threshold: self.proposal.new_threshold,
            servers: self.proposal.new_servers.clone(),
            successors: self.proposal.new_successors.clone(),
            authority: prev_manifest.authority.clone(),
            migration_chain: next_chain,
            issued_at_ms: self.proposal.proposed_at.saturating_mul(1_000),
            retain_until_quarter: prev_manifest.retain_until_quarter,
        };
        Ok((next_manifest, binding.cosigner_protection_reduced))
    }
}

/// Summary produced when verifying an [`AnchorManifest`] from Genesis revision 1 (`verify_anchor_id`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainVerificationReport {
    /// Verified immutable Genesis revision-1 `anchor_id`.
    pub anchor_id: [u8; 32],
    /// `true` if any rotation shrunk a co-signer slot without co-signature / replacement.
    pub cosigner_protection_reduced: bool,
    /// Ordered valid `LockCommittee` snapshots across revisions `1..=manifest.revision`.
    pub historical_committees: Vec<LockCommittee>,
}

/// Verifies a full `AnchorManifest` (revision 1 or multi-revision chain `<= MAX_MIGRATION_CHAIN_LEN`)
/// against `expected_anchor_id` (`Concept` §5.4, §5.6).
pub fn verify_anchor_manifest_chain(
    manifest: &AnchorManifest,
    expected_anchor_id: &[u8; 32],
) -> Result<ChainVerificationReport, &'static str> {
    manifest.validate_local()?;
    if manifest.migration_chain.len() > MAX_MIGRATION_CHAIN_LEN {
        return Err("migration_chain exceeds maximum allowed length");
    }

    if manifest.revision == 1 {
        let rev1 = manifest.rev1_anchor_id()?;
        if rev1 != *expected_anchor_id {
            return Err("revision 1 manifest rev1_anchor_id mismatches expected anchor_id");
        }
        return Ok(ChainVerificationReport {
            anchor_id: rev1,
            cosigner_protection_reduced: false,
            historical_committees: vec![manifest.committee()?],
        });
    }

    let genesis = manifest
        .migration_chain
        .first()
        .and_then(|c| c.genesis_manifest.as_deref())
        .ok_or("multi-revision manifest missing genesis_manifest in migration_chain[0]")?;
    genesis.validate_local()?;
    if genesis.revision != 1 || !genesis.migration_chain.is_empty() {
        return Err("migration_chain[0].genesis_manifest must be revision 1");
    }
    let anchor_id = genesis.rev1_anchor_id()?;
    if anchor_id != *expected_anchor_id {
        return Err("genesis_manifest anchor_id mismatches expected anchor_id");
    }

    let mut historical_committees = Vec::with_capacity(manifest.migration_chain.len() + 1);
    historical_committees.push(genesis.committee()?);

    let mut current = genesis.clone();
    let mut reduced_any = false;
    for cert in &manifest.migration_chain {
        let (next, step_reduced) =
            cert.verify_step_with_verified_prev(expected_anchor_id, &current)?;
        reduced_any |= step_reduced;
        historical_committees.push(next.committee()?);
        current = next;
    }

    if !current.same_identity(manifest) {
        return Err("manifest header fields do not match end of verified migration_chain");
    }

    Ok(ChainVerificationReport {
        anchor_id,
        cosigner_protection_reduced: reduced_any,
        historical_committees,
    })
}

/// Optional replacement server target advertised inside a planned-move [`SyncRevocationNotice`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationReplacementTarget {
    /// New server write endpoint URL (`POST ?lock` / `?lock_*`).
    pub write_url: String,
    /// New server static read endpoint URL (`/locks/...`).
    pub read_url: String,
    /// Hex-encoded server admin public key of the destination host.
    pub drop_pub: String,
}

/// Admin-signed server revocation notice (`HUMOCO-DROP-REVOKE-V1`, `Concept` §5.4 Fall A).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRevocationNotice {
    /// Hex-encoded admin public key of the retiring server (`S.admin_pub`).
    pub drop_pub: String,
    /// Canonical write URL of the revoked server itself (prevents cross-server replay).
    pub write_url: String,
    /// Notice creation timestamp in UTC Unix seconds.
    pub issued_at: u64,
    /// Effective timestamp in UTC Unix seconds.
    pub effective_at: u64,
    /// Optional human-readable reason (bounded, newline-free).
    pub reason: Option<String>,
    /// Optional replacement endpoint coordinates for planned migrations.
    pub replacement: Option<RevocationReplacementTarget>,
    /// Hex-encoded Ed25519 signature created by `S.admin_sk`.
    pub signature: String,
}

fn normalize_url_for_revocation_match(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (scheme, rest) = trimmed.split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return None;
    }
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let tail_trimmed = tail.trim_end_matches('/');
    Some(format!(
        "{}://{}{}",
        scheme_lower,
        authority.to_ascii_lowercase(),
        tail_trimmed
    ))
}

impl SyncRevocationNotice {
    /// Builds the canonical `HUMOCO-DROP-REVOKE-V1` plaintext signed in `signature`.
    pub fn canonical_message(&self) -> String {
        let (rep_w, rep_r, rep_p) = match &self.replacement {
            Some(r) => (
                r.write_url.as_str(),
                r.read_url.as_str(),
                r.drop_pub.to_ascii_lowercase(),
            ),
            None => ("", "", String::new()),
        };
        format!(
            "HUMOCO-DROP-REVOKE-V1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.drop_pub.to_ascii_lowercase(),
            self.write_url,
            self.issued_at,
            self.effective_at,
            rep_w,
            rep_r,
            rep_p,
            self.reason.as_deref().unwrap_or("")
        )
    }

    /// Strictly verifies `signature` against `expected_admin_pub`, validates fields, and binds
    /// `self.write_url` to `expected_write_url` (rejecting self-redirect replacements).
    pub fn verify(
        &self,
        expected_admin_pub: &[u8; 32],
        expected_write_url: &str,
    ) -> Result<(), &'static str> {
        let drop_pub_bytes = decode_hex_fixed::<32>(&self.drop_pub.to_ascii_lowercase())?;
        if drop_pub_bytes != *expected_admin_pub {
            return Err("revocation notice drop_pub mismatches server admin_pub");
        }
        let Some(norm_notice_write) = normalize_url_for_revocation_match(&self.write_url) else {
            return Err("invalid revocation notice write_url");
        };
        let Some(norm_expected_write) = normalize_url_for_revocation_match(expected_write_url)
        else {
            return Err("invalid expected revocation write_url");
        };
        if norm_notice_write != norm_expected_write {
            return Err("revocation notice write_url mismatches target server");
        }
        if self.issued_at == 0 || self.effective_at == 0 {
            return Err("revocation timestamps must be positive");
        }
        if let Some(ref reason) = self.reason {
            if reason.len() > 200
                || reason.contains('\n')
                || reason.contains('\r')
                || reason.contains('\0')
            {
                return Err("invalid revocation reason");
            }
        }
        if let Some(ref rep) = self.replacement {
            let rep_pk = decode_hex_fixed::<32>(&rep.drop_pub.to_ascii_lowercase())?;
            if VerifyingKey::from_bytes(&rep_pk).is_err() {
                return Err("invalid replacement drop_pub");
            }
            let Some(norm_rep_write) = normalize_url_for_revocation_match(&rep.write_url) else {
                return Err("invalid replacement URL scheme");
            };
            let Some(norm_rep_read) = normalize_url_for_revocation_match(&rep.read_url) else {
                return Err("invalid replacement URL scheme");
            };
            if norm_rep_write == norm_notice_write || norm_rep_read == norm_notice_write {
                return Err("revocation self-redirect replacement is not allowed");
            }
        }
        let sig_bytes = decode_hex_fixed::<64>(&self.signature.to_ascii_lowercase())?;
        let msg = self.canonical_message();
        if !verify_ed25519_strict(expected_admin_pub, msg.as_bytes(), &sig_bytes) {
            return Err("invalid revocation signature");
        }
        Ok(())
    }
}

/// Checks if `signer_pub` belongs to `authority` as either creator or co-signer migration key.
pub fn is_migration_authority_key(authority: &AnchorAuthority, signer_pub: &[u8; 32]) -> bool {
    *signer_pub == authority.creator_mig_pub || authority.cosigner_mig_pubs.contains(signer_pub)
}

/// Deduplicates and validates canonical server entries by `lock_pub`.
pub fn unique_server_keys(servers: &[ServerEntry]) -> BTreeSet<LockPubKey> {
    servers.iter().map(|s| s.lock_pub).collect()
}

/// Utility helper returning whether any slot inside `ResolvedImportUnion` remained in `Conflict`.
pub fn union_has_unresolved_conflicts(union: &ResolvedImportUnion) -> bool {
    union
        .slots
        .values()
        .any(|s| matches!(s, ResolvedSlot::Conflict { .. }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::causal::CausalOutputProof;
    use crate::crypto::{
        compute_root_mig_auth_digest, derive_slot, hash_pubkey_sha3, solve_lock_pow,
        DEFAULT_LOCK_POW_BASE_BITS,
    };
    use crate::retention::encode_quarter;
    use crate::types::{LockReceipt, LockReceiptKind};
    use ed25519_dalek::{Signer, SigningKey};

    fn make_server(seed: u8, role: NominatedBy) -> (ServerEntry, SigningKey, SigningKey) {
        let admin_sk = SigningKey::from_bytes(&[seed; 32]);
        let lock_sk = SigningKey::from_bytes(&[seed.wrapping_add(100); 32]);
        let admin_pub = admin_sk.verifying_key().to_bytes();
        let lock_pub = lock_sk.verifying_key().to_bytes();
        let write_url = format!("https://s{seed}.example/sync.php");
        let read_url = format!("https://s{seed}.example/locks");
        let locator_issued_at = 1_794_916_800;
        let msg = crate::crypto::format_lock_delegate_message(
            &admin_pub,
            &lock_pub,
            &write_url,
            &read_url,
            locator_issued_at,
        );
        let locator_sig = admin_sk.sign(msg.as_bytes()).to_bytes();
        let entry = ServerEntry {
            write_url,
            read_url,
            admin_pub,
            lock_pub,
            nominated_by: role,
            locator_issued_at,
            locator_sig,
        };
        (entry, lock_sk, admin_sk)
    }

    fn make_root_entry(
        anchor_id: [u8; 32],
        creator_mig_sk: &SigningKey,
        seed: u8,
        recv_seed: u8,
    ) -> LockEntry {
        let ds_tag = [seed; 32];
        let slot = derive_slot(&anchor_id, &ds_tag);
        let child_lock = [seed.wrapping_add(50); 32];
        let g_sk = SigningKey::from_bytes(&[seed.wrapping_add(10); 32]);
        let g_pub = g_sk.verifying_key().to_bytes();
        let recv_sk = SigningKey::from_bytes(&[recv_seed; 32]);
        let recv_hash = hash_pubkey_sha3(&recv_sk.verifying_key().to_bytes());
        let mut cp = CausalOutputProof {
            anchor_id,
            slot,
            parent_slot: [0; 32],
            output_branch: 0,
            depth: 0,
            child_lock,
            sender_pubkey: g_pub,
            receiver_pubkey_hash: recv_hash,
            change_pubkey_hash: None,
            causal_sig: [0; 64],
        };
        cp.causal_sig = g_sk.sign(&cp.digest().unwrap()).to_bytes();
        let rms = creator_mig_sk
            .sign(&compute_root_mig_auth_digest(&anchor_id, &slot, &g_pub))
            .to_bytes();
        let pow_nonce = solve_lock_pow(
            &slot,
            &child_lock,
            0,
            DEFAULT_LOCK_POW_BASE_BITS,
            0,
            500_000,
        )
        .unwrap();
        LockEntry {
            slot,
            parent_slot: [0; 32],
            output_branch: 0,
            depth: 0,
            child_lock,
            sender_pubkey: g_pub,
            receiver_pubkey_hash: recv_hash,
            change_pubkey_hash: None,
            causal_sig: cp.causal_sig,
            root_mig_sig: Some(rms),
            encrypted_payload: [0x22; crate::HOP_ENCRYPTED_PAYLOAD_LEN],
            pow_nonce,
        }
    }

    fn build_cert(
        anchor_id: [u8; 32],
        prev_manifest: &AnchorManifest,
        old_lock_sks: &[&SigningKey],
        new_lock_sks: &[&SigningKey],
        proposal: MigrationProposal,
        imported_state_hash: [u8; 32],
    ) -> MigrationCert {
        let prop_hash = proposal.core_digest().unwrap();
        let import_acks: Vec<ImportAck> = new_lock_sks
            .iter()
            .map(|sk| {
                let mut ack = ImportAck {
                    anchor_id,
                    proposal_hash: prop_hash,
                    to_rev: proposal.to_rev,
                    imported_state_hash,
                    retain_until_quarter: proposal.retain_until_quarter,
                    lock_pub: sk.verifying_key().to_bytes(),
                    acked_at: proposal.proposed_at + 260_000,
                    sig: [0; 64],
                };
                ack.sig = sk.sign(&ack.digest()).to_bytes();
                ack
            })
            .collect();
        let commit_digest = MigrationCert::commit_digest(
            &anchor_id,
            &prop_hash,
            proposal.to_rev,
            &imported_state_hash,
        );
        let commit_sigs: Vec<CommitteeSignature> = old_lock_sks
            .iter()
            .take(usize::from(prev_manifest.threshold))
            .map(|sk| CommitteeSignature {
                lock_pub: sk.verifying_key().to_bytes(),
                committed_at: proposal.proposed_at + 260_100,
                sig: sk.sign(&commit_digest).to_bytes(),
            })
            .collect();
        MigrationCert {
            anchor_id,
            genesis_manifest: if prev_manifest.revision == 1 {
                Some(Box::new(prev_manifest.clone()))
            } else {
                None
            },
            proposal,
            imported_state_hash,
            import_acks,
            commit_sigs,
        }
    }

    #[test]
    fn test_three_revision_chain_nomination_binding_and_veto() {
        let creator_mig_sk = SigningKey::from_bytes(&[201; 32]);
        let g0_mig_sk = SigningKey::from_bytes(&[202; 32]);
        let (s1, sk1, _) = make_server(1, NominatedBy::Creator);
        let (s2, sk2, _) = make_server(2, NominatedBy::Cosigner(0));
        let (s3, _sk3, _) = make_server(3, NominatedBy::Cosigner(0));
        let (s4, _sk4, _) = make_server(4, NominatedBy::Creator);
        let (s5, sk5, _) = make_server(5, NominatedBy::Cosigner(0));
        let (s6_creator, sk6, _) = make_server(6, NominatedBy::Creator);

        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone(), s3.clone()],
            successors: vec![s4.clone(), s5.clone()],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![g0_mig_sk.verifying_key().to_bytes()],
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();

        // Malicious Creator attempt to replace Cosigner(0) slot s3 with s6_creator -> REJECTED!
        let mut evil_prop = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1.clone(), s2.clone(), s6_creator.clone()],
            new_successors: vec![s4.clone(), s5.clone()],
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        evil_prop.proposer_sig = Some(
            creator_mig_sk
                .sign(&evil_prop.core_digest().unwrap())
                .to_bytes(),
        );
        assert_eq!(
            evil_prop.verify_against_manifest(&anchor_id, &rev1),
            Err("cannot shrink nominator seat while unused standby successors remain")
        );

        // Compromised creator proposal can be vetoed by Cosigner(0), while Creator cannot veto own proposal
        let veto_by_creator = MigrationVeto {
            anchor_id,
            from_rev: 1,
            proposal_hash: evil_prop.core_digest().unwrap(),
            vetoer_pub: rev1.authority.creator_mig_pub,
            vetoed_at: 1_760_100_100,
            sig: [0; 64],
        };
        let mut veto_creator_signed = veto_by_creator;
        veto_creator_signed.sig = creator_mig_sk
            .sign(&veto_creator_signed.digest())
            .to_bytes();
        assert_eq!(
            veto_creator_signed.verify(&rev1.authority, &evil_prop.initiator),
            Err("creator cannot veto creator's own proposal")
        );

        let mut veto_by_g0 = MigrationVeto {
            anchor_id,
            from_rev: 1,
            proposal_hash: evil_prop.core_digest().unwrap(),
            vetoer_pub: rev1.authority.cosigner_mig_pubs[0],
            vetoed_at: 1_760_100_200,
            sig: [0; 64],
        };
        veto_by_g0.sig = g0_mig_sk.sign(&veto_by_g0.digest()).to_bytes();
        assert!(veto_by_g0
            .verify(&rev1.authority, &evil_prop.initiator)
            .is_ok());

        // Step 1 -> 2: Any holder promotes Cosigner(0) standby s5 to replace s3
        let prop_rev2 = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1.clone(), s2.clone(), s5.clone()],
            new_successors: vec![s4.clone()],
            retain_until_quarter: q,
            proposed_at: 1_760_200_000,
            initiator: ProposalInitiator::HolderStandby,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        let cert12 = build_cert(
            anchor_id,
            &rev1,
            &[&sk1, &sk2],
            &[&sk1, &sk2, &sk5],
            prop_rev2,
            [0x12; 32],
        );
        let (rev2, reduced12) = cert12.verify_step(&anchor_id, &rev1).unwrap();
        assert!(!reduced12);

        // Step 2 -> 3: Creator drops lost Cosigner(0) slot s5 (no C0 successor remains)
        // Must preserve threshold invariant, forbid Creator expansion, and flag cosigner_protection_reduced
        let mut prop_rev3 = MigrationProposal {
            anchor_id,
            from_rev: 2,
            to_rev: 3,
            new_threshold: 2,
            new_servers: vec![s1.clone(), s2.clone()],
            new_successors: vec![s4.clone()],
            retain_until_quarter: q,
            proposed_at: 1_760_600_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        prop_rev3.proposer_sig = Some(
            creator_mig_sk
                .sign(&prop_rev3.core_digest().unwrap())
                .to_bytes(),
        );
        let cert23 = build_cert(
            anchor_id,
            &rev2,
            &[&sk1, &sk5],
            &[&sk1, &sk2],
            prop_rev3,
            [0x23; 32],
        );
        let (rev3, reduced23) = cert23.verify_step(&anchor_id, &rev2).unwrap();
        assert!(reduced23);

        // Step 3 -> 4: Creator swaps own server s1 -> s6_creator (C0 slot s2 intact!)
        let mut prop_rev4 = MigrationProposal {
            anchor_id,
            from_rev: 3,
            to_rev: 4,
            new_threshold: 2,
            new_servers: vec![s6_creator, s2.clone()],
            new_successors: vec![s4],
            retain_until_quarter: q,
            proposed_at: 1_761_000_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        prop_rev4.proposer_sig = Some(
            creator_mig_sk
                .sign(&prop_rev4.core_digest().unwrap())
                .to_bytes(),
        );
        let cert34 = build_cert(
            anchor_id,
            &rev3,
            &[&sk1, &sk2],
            &[&sk6, &sk2],
            prop_rev4,
            [0x34; 32],
        );
        let (rev4, _) = cert34.verify_step(&anchor_id, &rev3).unwrap();

        let report = rev4.verify_anchor_id(&anchor_id).unwrap();
        assert_eq!(report.anchor_id, anchor_id);
        assert!(report.cosigner_protection_reduced);
        assert_eq!(report.historical_committees.len(), 4);
        assert!(rev4.effective_anchor_id().unwrap() == anchor_id);
    }

    #[test]
    fn test_resolve_import_union_qc_winner_and_conflict_preservation() {
        let creator_mig_sk = SigningKey::from_bytes(&[201; 32]);
        let (s1, sk1, _) = make_server(1, NominatedBy::Creator);
        let (s2, sk2, _) = make_server(2, NominatedBy::Creator);
        let (s3, sk3, _) = make_server(3, NominatedBy::Creator);
        let (s4, _, _) = make_server(4, NominatedBy::Creator);

        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1, s2, s3.clone()],
            successors: vec![s4.clone()],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();

        let prop = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![rev1.servers[0].clone(), rev1.servers[1].clone(), s4],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::HolderStandby,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        let prop_hash = prop.core_digest().unwrap();

        // Slot 1 has a QC on e1_win (s1 & s2 hold e1_win, s3 holds conflicting e1_lose)
        let e1_win = make_root_entry(anchor_id, &creator_mig_sk, 1, 11);
        let e1_lose = make_root_entry(anchor_id, &creator_mig_sk, 1, 12);
        // Slot 2 has NO QC (s1 holds e2_a, s2 holds e2_b) -> must remain Conflict([e2_a, e2_b])!
        let e2_a = make_root_entry(anchor_id, &creator_mig_sk, 2, 21);
        let e2_b = make_root_entry(anchor_id, &creator_mig_sk, 2, 22);

        let make_snap = |sk: &SigningKey, entries: Vec<LockEntry>| {
            let state_hash = compute_freeze_state_hash(&anchor_id, 1, &entries, &[]).unwrap();
            let mut snap = FreezeSnapshot {
                anchor_id,
                bucket: derive_bucket(&anchor_id, &sk.verifying_key().to_bytes()),
                from_rev: 1,
                retain_until_quarter: q,
                write_seq: entries.len() as u64,
                bucket_head: [0x55; 32],
                state_hash,
                bound_root_slot: None,
                permanent: true,
                proposal_hash: Some(prop_hash),
                frozen_at: 1_760_100_010,
                expires_at: None,
                lock_pub: sk.verifying_key().to_bytes(),
                sig: [0; 64],
            };
            snap.sig = sk.sign(&snap.digest()).to_bytes();
            SnapshotExport {
                snapshot: snap,
                entries: entries
                    .into_iter()
                    .map(|e| e.to_wire_hex().unwrap())
                    .collect(),
                conflicts: Vec::new(),
            }
        };

        let exp1 = make_snap(&sk1, vec![e1_win.clone(), e2_a.clone()]);
        let exp2 = make_snap(&sk2, vec![e1_win.clone(), e2_b.clone()]);
        let exp3 = make_snap(&sk3, vec![e1_lose]);

        // Build QC on e1_win from s1 + s2
        let e1_eh = e1_win.entry_hash().unwrap();
        let qc_receipts = [&sk1, &sk2]
            .iter()
            .map(|sk| {
                let lp = sk.verifying_key().to_bytes();
                let mut r = LockReceipt {
                    kind: LockReceiptKind::FirstWrite,
                    lock_pub: lp,
                    bucket: derive_bucket(&anchor_id, &lp),
                    slot: e1_win.slot,
                    child_lock: e1_win.child_lock,
                    entry_hash: e1_eh,
                    retain_until_quarter: q,
                    manifest_revision: 1,
                    write_seq: 1,
                    bucket_head: [0x66; 32],
                    recipient_nonce: [0x77; 32],
                    sig: [0; 64],
                };
                r.sig = sk.sign(&r.digest()).to_bytes();
                r
            })
            .collect();
        let qc1 = QuorumCertificate {
            slot: e1_win.slot,
            child_lock: e1_win.child_lock,
            receipts: qc_receipts,
        };

        let resolved = resolve_import_union(
            &anchor_id,
            &rev1,
            &prop,
            &[exp1.clone(), exp2.clone(), exp3.clone()],
            &[qc1],
            DEFAULT_LOCK_POW_BASE_BITS,
        )
        .unwrap();
        assert_eq!(
            resolved.slots.get(&e1_win.slot),
            Some(&ResolvedSlot::Single(Box::new(e1_win)))
        );
        assert!(matches!(
            resolved.slots.get(&e2_a.slot),
            Some(ResolvedSlot::Conflict {
                entries: v,
                origin_rev: 1,
                provenance: ConflictProvenance::RootConflict,
            }) if v.len() == 2
        ));
        assert!(union_has_unresolved_conflicts(&resolved));

        // 2. Valid QC on a third competing child_lock for e2_a.slot + empty-receipt QC matching
        // (e2_a.slot, e2_a.child_lock) must NOT heal conflict on e2_a/e2_b
        let e2_c = make_root_entry(anchor_id, &creator_mig_sk, 2, 23);
        let e2_c_eh = e2_c.entry_hash().unwrap();
        let qc_other_child = QuorumCertificate {
            slot: e2_a.slot,
            child_lock: e2_c.child_lock,
            receipts: [&sk1, &sk2]
                .iter()
                .map(|sk| {
                    let lp = sk.verifying_key().to_bytes();
                    let mut r = LockReceipt {
                        kind: LockReceiptKind::FirstWrite,
                        lock_pub: lp,
                        bucket: derive_bucket(&anchor_id, &lp),
                        slot: e2_c.slot,
                        child_lock: e2_c.child_lock,
                        entry_hash: e2_c_eh,
                        retain_until_quarter: q,
                        manifest_revision: 1,
                        write_seq: 1,
                        bucket_head: [0x66; 32],
                        recipient_nonce: [0x77; 32],
                        sig: [0; 64],
                    };
                    r.sig = sk.sign(&r.digest()).to_bytes();
                    r
                })
                .collect(),
        };
        let qc_empty_receipts_same_lock = QuorumCertificate {
            slot: e2_a.slot,
            child_lock: e2_a.child_lock,
            receipts: Vec::new(),
        };
        let resolved_unhealed = resolve_import_union(
            &anchor_id,
            &rev1,
            &prop,
            &[exp1, exp2, exp3],
            &[qc_other_child, qc_empty_receipts_same_lock],
            DEFAULT_LOCK_POW_BASE_BITS,
        )
        .unwrap();
        assert!(matches!(
            resolved_unhealed.slots.get(&e2_a.slot),
            Some(ResolvedSlot::Conflict {
                entries: v,
                origin_rev: 1,
                provenance: ConflictProvenance::RootConflict,
            }) if v.len() == 2
        ));
        assert!(union_has_unresolved_conflicts(&resolved_unhealed));
    }

    #[test]
    fn test_sync_revocation_notice_verification() {
        let admin_sk = SigningKey::from_bytes(&[77; 32]);
        let admin_pub = admin_sk.verifying_key().to_bytes();
        let new_admin_sk = SigningKey::from_bytes(&[88; 32]);
        let target_write = "https://privat.example/sync.php";
        let mut notice = SyncRevocationNotice {
            drop_pub: hex::encode(admin_pub),
            write_url: target_write.into(),
            issued_at: 1_760_000_000,
            effective_at: 1_760_000_000,
            reason: Some("Planned host migration".into()),
            replacement: Some(RevocationReplacementTarget {
                write_url: "https://new.example/sync.php".into(),
                read_url: "https://new.example/locks".into(),
                drop_pub: hex::encode(new_admin_sk.verifying_key().to_bytes()),
            }),
            signature: String::new(),
        };
        notice.signature = hex::encode(
            admin_sk
                .sign(notice.canonical_message().as_bytes())
                .to_bytes(),
        );
        assert_eq!(
            notice.verify(&admin_pub, "HTTPS://PRIVAT.example/sync.php/"),
            Ok(())
        );

        // Cross-server replay with identical admin_pub must fail closed
        assert_eq!(
            notice.verify(&admin_pub, "https://firma.example/sync.php"),
            Err("revocation notice write_url mismatches target server")
        );

        let mut tampered = notice.clone();
        tampered.effective_at += 1;
        assert_eq!(
            tampered.verify(&admin_pub, target_write),
            Err("invalid revocation signature")
        );

        let mut self_redirect = notice.clone();
        self_redirect.replacement.as_mut().unwrap().write_url = target_write.into();
        self_redirect.signature = hex::encode(
            admin_sk
                .sign(self_redirect.canonical_message().as_bytes())
                .to_bytes(),
        );
        assert_eq!(
            self_redirect.verify(&admin_pub, target_write),
            Err("revocation self-redirect replacement is not allowed")
        );

        let mut self_redirect_read = notice.clone();
        self_redirect_read.replacement.as_mut().unwrap().read_url = target_write.into();
        assert_eq!(
            self_redirect_read.verify(&admin_pub, target_write),
            Err("revocation self-redirect replacement is not allowed")
        );

        let mut zero_issued = notice.clone();
        zero_issued.issued_at = 0;
        assert_eq!(
            zero_issued.verify(&admin_pub, target_write),
            Err("revocation timestamps must be positive")
        );

        let mut zero_effective = notice.clone();
        zero_effective.effective_at = 0;
        assert_eq!(
            zero_effective.verify(&admin_pub, target_write),
            Err("revocation timestamps must be positive")
        );

        let mut boundary_reason = notice.clone();
        boundary_reason.reason = Some("r".repeat(200));
        boundary_reason.signature = hex::encode(
            admin_sk
                .sign(boundary_reason.canonical_message().as_bytes())
                .to_bytes(),
        );
        assert_eq!(boundary_reason.verify(&admin_pub, target_write), Ok(()));

        for bad_reason in ["r".repeat(201), "a\nb".into(), "a\rb".into(), "a\0b".into()] {
            let mut n = notice.clone();
            n.reason = Some(bad_reason);
            assert_eq!(
                n.verify(&admin_pub, target_write),
                Err("invalid revocation reason")
            );
        }
    }

    #[test]
    fn test_nomination_binding_ignores_locator_url_relocation() {
        let (s1, _, _) = make_server(1, NominatedBy::Creator);
        let (s2, _, _) = make_server(2, NominatedBy::Cosigner(0));
        let (s3, _, _) = make_server(3, NominatedBy::Creator);
        let (s4, _, _) = make_server(4, NominatedBy::Creator);
        let creator_mig_sk = SigningKey::from_bytes(&[100; 32]);
        let g0_mig_pub = SigningKey::from_bytes(&[101; 32])
            .verifying_key()
            .to_bytes();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone(), s3],
            successors: vec![s4.clone()],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![g0_mig_pub],
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: encode_quarter(2031, 1).unwrap(),
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();

        let mut relocated_s2 = s2.clone();
        relocated_s2.write_url = "https://relocated-g0.example/sync.php".into();
        relocated_s2.read_url = "https://relocated-g0.example/d-0".into();

        let mut prop = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, relocated_s2, s4],
            new_successors: Vec::new(),
            retain_until_quarter: rev1.retain_until_quarter,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        prop.proposer_sig = Some(creator_mig_sk.sign(&prop.core_digest().unwrap()).to_bytes());
        let outcome = verify_nomination_binding(&rev1, &prop).unwrap();
        assert!(!outcome.cosigner_protection_reduced);
    }

    #[test]
    fn test_k4_pure_growth_and_monotone_quorum_floor() {
        let creator_mig_sk = SigningKey::from_bytes(&[203; 32]);
        let (s1, _, _) = make_server(1, NominatedBy::Creator);
        let (s2, _, _) = make_server(2, NominatedBy::Creator);
        let (s3, _, _) = make_server(3, NominatedBy::Creator);
        let (s4, _, _) = make_server(4, NominatedBy::Creator);
        let q = encode_quarter(2035, 4).unwrap();

        // 1 -> 3 growth is pure committee growth and allowed
        let rev1_single = AnchorManifest {
            revision: 1,
            threshold: 1,
            servers: vec![s1.clone()],
            successors: Vec::new(),
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let aid_single = rev1_single.rev1_anchor_id().unwrap();
        let mut grow_prop = MigrationProposal {
            anchor_id: aid_single,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1.clone(), s2.clone(), s3.clone()],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        grow_prop.proposer_sig = Some(
            creator_mig_sk
                .sign(&grow_prop.core_digest().unwrap())
                .to_bytes(),
        );
        assert!(is_pure_committee_growth(&rev1_single, &grow_prop));
        assert!(grow_prop
            .verify_against_manifest(&aid_single, &rev1_single)
            .is_ok());

        // Replacement 3 -> 3 is valid, NOT pure growth
        let rev1_three = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone(), s3.clone()],
            successors: Vec::new(),
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let aid_three = rev1_three.rev1_anchor_id().unwrap();
        let mut replace_prop = MigrationProposal {
            anchor_id: aid_three,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1.clone(), s2.clone(), s4.clone()],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        replace_prop.proposer_sig = Some(
            creator_mig_sk
                .sign(&replace_prop.core_digest().unwrap())
                .to_bytes(),
        );
        assert!(!is_pure_committee_growth(&rev1_three, &replace_prop));
        assert!(replace_prop
            .verify_against_manifest(&aid_three, &rev1_three)
            .is_ok());

        // Shrink 3(Q=2) -> 2(Q=2) is allowed (still threshold >= 2, not pure growth)
        let mut shrink_to_two = MigrationProposal {
            anchor_id: aid_three,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1.clone(), s2],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        shrink_to_two.proposer_sig = Some(
            creator_mig_sk
                .sign(&shrink_to_two.core_digest().unwrap())
                .to_bytes(),
        );
        assert!(!is_pure_committee_growth(&rev1_three, &shrink_to_two));
        assert!(shrink_to_two
            .verify_against_manifest(&aid_three, &rev1_three)
            .is_ok());

        // Collapse 3(Q=2) -> 1(Q=1) with empty cosigner_mig_pubs MUST be rejected
        let mut collapse_to_one = MigrationProposal {
            anchor_id: aid_three,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 1,
            new_servers: vec![s1],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        collapse_to_one.proposer_sig = Some(
            creator_mig_sk
                .sign(&collapse_to_one.core_digest().unwrap())
                .to_bytes(),
        );
        assert!(!is_pure_committee_growth(&rev1_three, &collapse_to_one));
        let err = collapse_to_one
            .verify_against_manifest(&aid_three, &rev1_three)
            .unwrap_err();
        assert!(err.contains("threshold 2"));
    }

    #[test]
    fn test_nomination_binding_rejects_unconsented_threshold_reduction_with_cosigners() {
        let (s1, _, _) = make_server(11, NominatedBy::Creator);
        let (s2, _, _) = make_server(12, NominatedBy::Cosigner(0));
        let (s3, _, _) = make_server(13, NominatedBy::Creator);
        let creator_mig_sk = SigningKey::from_bytes(&[110; 32]);
        let g0_mig_sk = SigningKey::from_bytes(&[111; 32]);
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 3,
            servers: vec![s1.clone(), s2.clone(), s3.clone()],
            successors: Vec::new(),
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![g0_mig_sk.verifying_key().to_bytes()],
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: encode_quarter(2031, 1).unwrap(),
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();

        let mut prop = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, s2, s3],
            new_successors: Vec::new(),
            retain_until_quarter: rev1.retain_until_quarter,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        prop.proposer_sig = Some(creator_mig_sk.sign(&prop.core_digest().unwrap()).to_bytes());
        let err = verify_nomination_binding(&rev1, &prop).unwrap_err();
        assert!(err.contains("reduce committee threshold"));

        prop.cosigner_cosigs = vec![CosignerCosig {
            cosigner_index: 0,
            sig: g0_mig_sk.sign(&prop.core_digest().unwrap()).to_bytes(),
        }];
        assert!(verify_nomination_binding(&rev1, &prop).is_ok());
    }

    #[test]
    fn test_resolve_import_union_bound_root_slot_enforcement_and_conflict_rejection() {
        let creator_mig_sk = SigningKey::from_bytes(&[205; 32]);
        let c0_mig_sk = SigningKey::from_bytes(&[206; 32]);
        let (s1, sk1, _) = make_server(1, NominatedBy::Creator);
        let (s2, sk2, _) = make_server(2, NominatedBy::Cosigner(0));
        let (s3, sk3, _) = make_server(3, NominatedBy::Cosigner(0));
        let (s4, _, _) = make_server(4, NominatedBy::Cosigner(0));
        let q = encode_quarter(2035, 4).unwrap();

        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone(), s3.clone()],
            successors: vec![s4.clone()],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![c0_mig_sk.verifying_key().to_bytes()],
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();
        let prop = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, s2, s4],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::HolderStandby,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        let prop_hash = prop.core_digest().unwrap();

        let root_a = make_root_entry(anchor_id, &creator_mig_sk, 1, 11);
        let root_b = make_root_entry(anchor_id, &creator_mig_sk, 2, 21);

        let make_bound_snap = |sk: &SigningKey, entries: Vec<LockEntry>, brs: Option<[u8; 32]>| {
            let state_hash = compute_freeze_state_hash(&anchor_id, 1, &entries, &[]).unwrap();
            let mut snap = FreezeSnapshot {
                anchor_id,
                bucket: derive_bucket(&anchor_id, &sk.verifying_key().to_bytes()),
                from_rev: 1,
                retain_until_quarter: q,
                write_seq: entries.len() as u64,
                bucket_head: [0x55; 32],
                state_hash,
                bound_root_slot: brs,
                permanent: true,
                proposal_hash: Some(prop_hash),
                frozen_at: 1_760_100_010,
                expires_at: None,
                lock_pub: sk.verifying_key().to_bytes(),
                sig: [0; 64],
            };
            snap.sig = sk.sign(&snap.digest()).to_bytes();
            SnapshotExport {
                snapshot: snap,
                entries: entries
                    .into_iter()
                    .map(|e| e.to_wire_hex().unwrap())
                    .collect(),
                conflicts: Vec::new(),
            }
        };

        // 1. Conflicting bound_root_slot across snapshots rejected
        let exp1 = make_bound_snap(&sk1, vec![root_a.clone()], Some(root_a.slot));
        let exp2_conflict = make_bound_snap(&sk2, vec![root_b.clone()], Some(root_b.slot));
        assert_eq!(
            resolve_import_union(
                &anchor_id,
                &rev1,
                &prop,
                &[exp1.clone(), exp2_conflict],
                &[],
                0
            )
            .unwrap_err(),
            "conflicting bound_root_slot across freeze snapshots"
        );

        // 2. Cosigner import with root entry but no bound_root_slot on any snapshot rejected
        let exp1_unbound = make_bound_snap(&sk1, vec![root_a.clone()], None);
        let exp2_unbound = make_bound_snap(&sk2, vec![], None);
        assert_eq!(
            resolve_import_union(
                &anchor_id,
                &rev1,
                &prop,
                &[exp1_unbound, exp2_unbound],
                &[],
                0
            )
            .unwrap_err(),
            "cosigner-anchored import with root entries requires bound_root_slot"
        );

        // 3. Matching bound_root_slot on both snapshots AND with a cold-empty None snapshot reconcile cleanly
        let exp2_same = make_bound_snap(&sk2, vec![root_a.clone()], Some(root_a.slot));
        let ok_both =
            resolve_import_union(&anchor_id, &rev1, &prop, &[exp1.clone(), exp2_same], &[], 0)
                .unwrap();
        assert_eq!(ok_both.bound_root_slot, Some(root_a.slot));

        let exp3_empty = make_bound_snap(&sk3, vec![], None);
        let ok_union =
            resolve_import_union(&anchor_id, &rev1, &prop, &[exp1, exp3_empty], &[], 0).unwrap();
        assert_eq!(ok_union.bound_root_slot, Some(root_a.slot));

        // 4. Single-field snapshot metadata mismatches (from_rev mismatch & non-permanent snapshot)
        let mut wrong_rev_exp = make_bound_snap(&sk2, vec![], None);
        wrong_rev_exp.snapshot.from_rev = 99;
        wrong_rev_exp.snapshot.sig = sk2.sign(&wrong_rev_exp.snapshot.digest()).to_bytes();
        assert_eq!(
            resolve_import_union(
                &anchor_id,
                &rev1,
                &prop,
                &[make_bound_snap(&sk1, vec![], None), wrong_rev_exp],
                &[],
                0
            )
            .unwrap_err(),
            "snapshot anchor_id or from_rev mismatch"
        );

        let mut non_perm_exp = make_bound_snap(&sk2, vec![], None);
        non_perm_exp.snapshot.permanent = false;
        non_perm_exp.snapshot.sig = sk2.sign(&non_perm_exp.snapshot.digest()).to_bytes();
        assert_eq!(
            resolve_import_union(
                &anchor_id,
                &rev1,
                &prop,
                &[make_bound_snap(&sk1, vec![], None), non_perm_exp],
                &[],
                0
            )
            .unwrap_err(),
            "snapshot is not permanently bound to this proposal"
        );
    }

    #[test]
    fn test_resolve_import_union_keys_output_claims_by_parent_entry_hash() {
        let creator_sk = SigningKey::from_bytes(&[0x31; 32]);
        let (s1, sk1, _) = make_server(11, NominatedBy::Creator);
        let (s2, sk2, _) = make_server(12, NominatedBy::Creator);
        let (s3, _, _) = make_server(13, NominatedBy::Creator);
        let q = crate::encode_quarter(2028, 3).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2],
            successors: vec![s3.clone()],
            authority: AnchorAuthority {
                creator_mig_pub: creator_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();
        let mut prop = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, s3],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        prop.proposer_sig = Some(creator_sk.sign(&prop.core_digest().unwrap()).to_bytes());
        let prop_hash = prop.core_digest().unwrap();

        let shared_slot = derive_slot(&anchor_id, &[0xAA; 32]);
        let sk_a = SigningKey::from_bytes(&[0x41; 32]);
        let sk_b = SigningKey::from_bytes(&[0x42; 32]);
        let sk_child_a = SigningKey::from_bytes(&[0x43; 32]);
        let sk_child_b = SigningKey::from_bytes(&[0x44; 32]);

        let make_root = |sk: &SigningKey, child_lock: [u8; 32], recv_sk: &SigningKey| {
            let sender_pubkey = sk.verifying_key().to_bytes();
            let receiver_pubkey_hash = hash_pubkey_sha3(&recv_sk.verifying_key().to_bytes());
            let mut cp = CausalOutputProof {
                anchor_id,
                slot: shared_slot,
                parent_slot: [0; 32],
                output_branch: 0,
                depth: 0,
                child_lock,
                sender_pubkey,
                receiver_pubkey_hash,
                change_pubkey_hash: None,
                causal_sig: [0; 64],
            };
            cp.causal_sig = sk.sign(&cp.digest().unwrap()).to_bytes();
            let rms = creator_sk
                .sign(&compute_root_mig_auth_digest(
                    &anchor_id,
                    &shared_slot,
                    &sender_pubkey,
                ))
                .to_bytes();
            LockEntry {
                slot: shared_slot,
                parent_slot: [0; 32],
                output_branch: 0,
                depth: 0,
                child_lock,
                sender_pubkey,
                receiver_pubkey_hash,
                change_pubkey_hash: None,
                causal_sig: cp.causal_sig,
                root_mig_sig: Some(rms),
                encrypted_payload: [0x22; crate::HOP_ENCRYPTED_PAYLOAD_LEN],
                pow_nonce: 0,
            }
        };
        let make_child = |slot_b: u8, sender_sk: &SigningKey| {
            let slot = derive_slot(&anchor_id, &[slot_b; 32]);
            let child_lock = [slot_b.wrapping_add(1); 32];
            let sender_pubkey = sender_sk.verifying_key().to_bytes();
            let receiver_pubkey_hash = [slot_b.wrapping_add(2); 32];
            let mut cp = CausalOutputProof {
                anchor_id,
                slot,
                parent_slot: shared_slot,
                output_branch: 0,
                depth: 1,
                child_lock,
                sender_pubkey,
                receiver_pubkey_hash,
                change_pubkey_hash: None,
                causal_sig: [0; 64],
            };
            cp.causal_sig = sender_sk.sign(&cp.digest().unwrap()).to_bytes();
            LockEntry {
                slot,
                parent_slot: shared_slot,
                output_branch: 0,
                depth: 1,
                child_lock,
                sender_pubkey,
                receiver_pubkey_hash,
                change_pubkey_hash: None,
                causal_sig: cp.causal_sig,
                root_mig_sig: None,
                encrypted_payload: [0x33; crate::HOP_ENCRYPTED_PAYLOAD_LEN],
                pow_nonce: 0,
            }
        };

        let root_a = make_root(&sk_a, [0x11; 32], &sk_child_a);
        let root_b = make_root(&sk_b, [0x22; 32], &sk_child_b);
        let child_a = make_child(0xB1, &sk_child_a);
        let child_b = make_child(0xB2, &sk_child_b);

        let make_snap = |sk: &SigningKey, entries: Vec<LockEntry>| {
            let state_hash = compute_freeze_state_hash(&anchor_id, 1, &entries, &[]).unwrap();
            let mut snap = FreezeSnapshot {
                anchor_id,
                bucket: derive_bucket(&anchor_id, &sk.verifying_key().to_bytes()),
                from_rev: 1,
                retain_until_quarter: q,
                write_seq: entries.len() as u64,
                bucket_head: [0x55; 32],
                state_hash,
                bound_root_slot: None,
                permanent: true,
                proposal_hash: Some(prop_hash),
                frozen_at: 1_760_100_010,
                expires_at: None,
                lock_pub: sk.verifying_key().to_bytes(),
                sig: [0; 64],
            };
            snap.sig = sk.sign(&snap.digest()).to_bytes();
            SnapshotExport {
                snapshot: snap,
                entries: entries
                    .into_iter()
                    .map(|e| e.to_wire_hex().unwrap())
                    .collect(),
                conflicts: Vec::new(),
            }
        };

        let union = resolve_import_union(
            &anchor_id,
            &rev1,
            &prop,
            &[
                make_snap(&sk1, vec![root_a.clone(), child_a.clone()]),
                make_snap(&sk2, vec![root_b.clone(), child_b.clone()]),
            ],
            &[],
            0,
        )
        .unwrap();
        assert_eq!(
            union.output_claims.get(&(root_a.entry_hash().unwrap(), 0)),
            Some(&child_a.slot)
        );
        assert_eq!(
            union.output_claims.get(&(root_b.entry_hash().unwrap(), 0)),
            Some(&child_b.slot)
        );

        // #7a Opt 1: Competing non-QC child slots sharing (parent_entry_hash, ob=0) must be kept
        // losslessly in `slots` and store `min(slot)` in `output_claims` instead of bricking rotation.
        let child_b_conflict = make_child(0xB3, &sk_child_b);
        let root_b_eh = root_b.entry_hash().unwrap();
        let conflict_slots = [child_b.slot, child_b_conflict.slot];
        let min_slot = *conflict_slots.iter().min().unwrap();
        let union_non_qc = resolve_import_union(
            &anchor_id,
            &rev1,
            &prop,
            &[
                make_snap(&sk1, vec![root_b.clone(), child_b.clone()]),
                make_snap(&sk2, vec![root_b.clone(), child_b_conflict.clone()]),
            ],
            &[],
            0,
        )
        .expect("#7a: competing non-QC child slots must succeed losslessly");
        // R1-F3 (supersedes old #7a Single expectation): Competing non-QC child slots sharing
        // (parent_entry_hash, ob=0) must be imported losslessly in `slots` AND quarantined as
        // 1-entry Conflicts (preserving min(slot) in `output_claims`), so neither branch can obtain
        // a clean singleton QC on the new committee.
        assert_eq!(union_non_qc.slots.len(), 3);
        assert_eq!(
            union_non_qc.slots.get(&child_b.slot),
            Some(&ResolvedSlot::Conflict {
                origin_rev: 1,
                provenance: ConflictProvenance::RootConflict,
                entries: vec![child_b.clone()],
            })
        );
        assert_eq!(
            union_non_qc.slots.get(&child_b_conflict.slot),
            Some(&ResolvedSlot::Conflict {
                origin_rev: 1,
                provenance: ConflictProvenance::RootConflict,
                entries: vec![child_b_conflict.clone()],
            })
        );
        assert_eq!(
            union_non_qc.output_claims.get(&(root_b_eh, 0)),
            Some(&min_slot)
        );
        let union_non_qc_rev = resolve_import_union(
            &anchor_id,
            &rev1,
            &prop,
            &[
                make_snap(&sk2, vec![root_b.clone(), child_b_conflict]),
                make_snap(&sk1, vec![root_b, child_b]),
            ],
            &[],
            0,
        )
        .unwrap();
        assert_eq!(
            union_non_qc_rev.output_claims.get(&(root_b_eh, 0)),
            Some(&min_slot)
        );
        assert_eq!(
            union_non_qc.imported_state_hash,
            union_non_qc_rev.imported_state_hash
        );
    }

    #[test]
    fn test_pure_growth_receipt_downgrade_rejected_by_manifest_revision() {
        let creator_mig_sk = SigningKey::from_bytes(&[211; 32]);
        let (s1, sk1, _) = make_server(1, NominatedBy::Creator);
        let (s2, sk2, _) = make_server(2, NominatedBy::Creator);
        let (s3, sk3, _) = make_server(3, NominatedBy::Creator);
        let (s4, _, _) = make_server(4, NominatedBy::Creator);

        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 1,
            servers: vec![s1.clone()],
            successors: vec![s4.clone()],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();

        let mut prop_1_to_2 = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1.clone(), s2.clone(), s3.clone()],
            new_successors: vec![s4.clone()],
            retain_until_quarter: q,
            proposed_at: 1_760_050_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        let pd12 = prop_1_to_2.core_digest().unwrap();
        prop_1_to_2.proposer_sig = Some(creator_mig_sk.sign(&pd12).to_bytes());
        let cert_1_to_2 = build_cert(
            anchor_id,
            &rev1,
            &[&sk1],
            &[&sk1, &sk2, &sk3],
            prop_1_to_2.clone(),
            compute_import_union_state_hash(&anchor_id, 2, None, &BTreeMap::new()).unwrap(),
        );
        let rev2 = AnchorManifest {
            revision: 2,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone(), s3.clone()],
            successors: vec![s4.clone()],
            authority: rev1.authority.clone(),
            migration_chain: vec![cert_1_to_2],
            issued_at_ms: 1_760_050_000_000,
            retain_until_quarter: q,
        };
        rev2.verify_anchor_id(&anchor_id).unwrap();

        assert_eq!(rev2.committee_for_revision(1).unwrap().threshold, 1);
        assert_eq!(rev2.committee_for_revision(2).unwrap().threshold, 2);
        assert_eq!(
            rev2.committee_for_revision(0),
            Err("manifest_revision out of range")
        );
        assert_eq!(
            rev2.committee_for_revision(3),
            Err("manifest_revision out of range")
        );

        let prop_2_to_3 = MigrationProposal {
            anchor_id,
            from_rev: 2,
            to_rev: 3,
            new_threshold: 2,
            new_servers: vec![s1.clone(), s2.clone(), s4],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::HolderStandby,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        let prop23_hash = prop_2_to_3.core_digest().unwrap();

        let e_win = make_root_entry(anchor_id, &creator_mig_sk, 1, 11);
        let e_lose = make_root_entry(anchor_id, &creator_mig_sk, 1, 12);

        let sign_receipt = |sk: &SigningKey, entry: &LockEntry, manifest_rev: u64| {
            let lp = sk.verifying_key().to_bytes();
            let mut r = LockReceipt {
                kind: LockReceiptKind::FirstWrite,
                lock_pub: lp,
                bucket: derive_bucket(&anchor_id, &lp),
                slot: entry.slot,
                child_lock: entry.child_lock,
                entry_hash: entry.entry_hash().unwrap(),
                retain_until_quarter: q,
                manifest_revision: manifest_rev,
                write_seq: 1,
                bucket_head: [0x66; 32],
                recipient_nonce: [0x77; 32],
                sig: [0; 64],
            };
            r.sig = sk.sign(&r.digest()).to_bytes();
            r
        };

        // 1. Compromised Genesis s1 stamps a lone rev=1 receipt trying to downgrade rev=2
        let rogue_r1_rev1 = sign_receipt(&sk1, &e_lose, 1);
        let rogue_qc_rev1 = QuorumCertificate {
            slot: e_lose.slot,
            child_lock: e_lose.child_lock,
            receipts: vec![rogue_r1_rev1.clone()],
        };
        assert_eq!(
            rogue_qc_rev1.verify_with_anchor_and_revision(
                &rev2.committee().unwrap(),
                &anchor_id,
                q,
                rev2.revision,
            ),
            Err("insufficient receipts for quorum threshold")
        );

        // If s1 stamps manifest_revision=2 on a lone receipt, rev=2 also rejects insufficient quorum
        let lone_r1_rev2 = sign_receipt(&sk1, &e_lose, 2);
        let lone_qc_rev2 = QuorumCertificate {
            slot: e_lose.slot,
            child_lock: e_lose.child_lock,
            receipts: vec![lone_r1_rev2],
        };
        assert_eq!(
            lone_qc_rev2.verify_active(&rev2, &anchor_id),
            Err("insufficient receipts for quorum threshold")
        );

        // PoS checkout on active rev=2 must ignore s1's rev=1 receipt -> Yellow, NEVER Green
        let trusted_all = vec![s1.lock_pub, s2.lock_pub, s3.lock_pub];
        let e_lose_eh = e_lose.entry_hash().unwrap();
        assert_eq!(
            crate::verify::evaluate_checkout_with_policy(
                &rev2.committee().unwrap(),
                &anchor_id,
                &e_lose.slot,
                &e_lose.child_lock,
                &e_lose_eh,
                1_893_456_000_000,
                q,
                rev2.revision,
                &[rogue_r1_rev1],
                &trusted_all,
            ),
            crate::types::CheckoutVerdict::Yellow
        );

        // 2. Migration rev2 -> rev3: rogue 1/1 rev=1 QC MUST NOT heal conflict,
        //    whereas genuine 2/3 rev=2 QC (s1+s2) DOES heal it.
        let make_snap = |sk: &SigningKey, entries: Vec<LockEntry>| {
            let state_hash = compute_freeze_state_hash(&anchor_id, 2, &entries, &[]).unwrap();
            let mut snap = FreezeSnapshot {
                anchor_id,
                bucket: derive_bucket(&anchor_id, &sk.verifying_key().to_bytes()),
                from_rev: 2,
                retain_until_quarter: q,
                write_seq: entries.len() as u64,
                bucket_head: [0x55; 32],
                state_hash,
                bound_root_slot: None,
                permanent: true,
                proposal_hash: Some(prop23_hash),
                frozen_at: 1_760_100_010,
                expires_at: None,
                lock_pub: sk.verifying_key().to_bytes(),
                sig: [0; 64],
            };
            snap.sig = sk.sign(&snap.digest()).to_bytes();
            SnapshotExport {
                snapshot: snap,
                entries: entries
                    .into_iter()
                    .map(|e| e.to_wire_hex().unwrap())
                    .collect(),
                conflicts: Vec::new(),
            }
        };
        let exp1 = make_snap(&sk1, vec![e_lose.clone()]);
        let exp2 = make_snap(&sk2, vec![e_win.clone()]);
        let exp3 = make_snap(&sk3, vec![e_win.clone()]);

        let unresolved = resolve_import_union(
            &anchor_id,
            &rev2,
            &prop_2_to_3,
            &[exp1.clone(), exp2.clone(), exp3.clone()],
            &[rogue_qc_rev1],
            DEFAULT_LOCK_POW_BASE_BITS,
        )
        .unwrap();
        assert!(matches!(
            unresolved.slots.get(&e_win.slot),
            Some(ResolvedSlot::Conflict {
                entries: v,
                origin_rev: 2,
                provenance: ConflictProvenance::RootConflict,
            }) if v.len() == 2
        ));

        let legit_qc_rev2 = QuorumCertificate {
            slot: e_win.slot,
            child_lock: e_win.child_lock,
            receipts: vec![sign_receipt(&sk2, &e_win, 2), sign_receipt(&sk3, &e_win, 2)],
        };
        let healed = resolve_import_union(
            &anchor_id,
            &rev2,
            &prop_2_to_3,
            &[exp1, exp2, exp3],
            &[legit_qc_rev2],
            DEFAULT_LOCK_POW_BASE_BITS,
        )
        .unwrap();
        assert_eq!(
            healed.slots.get(&e_win.slot),
            Some(&ResolvedSlot::Single(Box::new(e_win)))
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn make_test_entry(
        anchor_id: [u8; 32],
        slot: [u8; 32],
        parent_slot: [u8; 32],
        output_branch: u8,
        depth: u32,
        child_b: u8,
        sender_sk: &SigningKey,
        recv_sk: &SigningKey,
        change_sk: Option<&SigningKey>,
        creator_mig_sk: Option<&SigningKey>,
    ) -> LockEntry {
        let sender_pubkey = sender_sk.verifying_key().to_bytes();
        let receiver_pubkey_hash = hash_pubkey_sha3(&recv_sk.verifying_key().to_bytes());
        let change_pubkey_hash =
            change_sk.map(|ck| hash_pubkey_sha3(&ck.verifying_key().to_bytes()));
        let mut cp = CausalOutputProof {
            anchor_id,
            slot,
            parent_slot,
            output_branch,
            depth,
            child_lock: [child_b; 32],
            sender_pubkey,
            receiver_pubkey_hash,
            change_pubkey_hash,
            causal_sig: [0; 64],
        };
        cp.causal_sig = sender_sk.sign(&cp.digest().unwrap()).to_bytes();
        let root_mig_sig = creator_mig_sk.map(|cmk| {
            cmk.sign(&compute_root_mig_auth_digest(
                &anchor_id,
                &slot,
                &sender_pubkey,
            ))
            .to_bytes()
        });
        LockEntry {
            slot,
            parent_slot,
            output_branch,
            depth,
            child_lock: cp.child_lock,
            sender_pubkey,
            receiver_pubkey_hash,
            change_pubkey_hash,
            causal_sig: cp.causal_sig,
            root_mig_sig,
            encrypted_payload: [child_b; crate::HOP_ENCRYPTED_PAYLOAD_LEN],
            pow_nonce: 0,
        }
    }

    fn make_test_snap_export(
        anchor_id: [u8; 32],
        from_rev: u64,
        q: u16,
        prop_hash: [u8; 32],
        sk: &SigningKey,
        entries: Vec<LockEntry>,
    ) -> SnapshotExport {
        let state_hash = compute_freeze_state_hash(&anchor_id, from_rev, &entries, &[]).unwrap();
        let mut snap = FreezeSnapshot {
            anchor_id,
            bucket: derive_bucket(&anchor_id, &sk.verifying_key().to_bytes()),
            from_rev,
            retain_until_quarter: q,
            write_seq: entries.len() as u64,
            bucket_head: [0x55; 32],
            state_hash,
            bound_root_slot: None,
            permanent: true,
            proposal_hash: Some(prop_hash),
            frozen_at: 1_760_100_010,
            expires_at: None,
            lock_pub: sk.verifying_key().to_bytes(),
            sig: [0; 64],
        };
        snap.sig = sk.sign(&snap.digest()).to_bytes();
        SnapshotExport {
            snapshot: snap,
            entries: entries
                .into_iter()
                .map(|e| e.to_wire_hex().unwrap())
                .collect(),
            conflicts: Vec::new(),
        }
    }

    #[test]
    fn test_resolve_import_union_mixed_depth_same_slot_topological_order() {
        let creator_mig_sk = SigningKey::from_bytes(&[221; 32]);
        let (s1, sk1, _) = make_server(1, NominatedBy::Creator);
        let (s2, sk2, _) = make_server(2, NominatedBy::Creator);
        let (s3, _sk3, _) = make_server(3, NominatedBy::Creator);
        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone()],
            successors: vec![s3.clone()],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();
        let prop = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, s3],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::HolderStandby,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        let prop_hash = prop.core_digest().unwrap();

        let (sk_r0, sk_r0_recv, sk_p1, sk_p2, sk_leaf) = (
            SigningKey::from_bytes(&[0x71; 32]),
            SigningKey::from_bytes(&[0x75; 32]),
            SigningKey::from_bytes(&[0x72; 32]),
            SigningKey::from_bytes(&[0x73; 32]),
            SigningKey::from_bytes(&[0x74; 32]),
        );
        let (slot_r0, slot_p1, slot_p2, slot_shared) = (
            derive_slot(&anchor_id, &[0x01; 32]),
            derive_slot(&anchor_id, &[0x02; 32]),
            derive_slot(&anchor_id, &[0x04; 32]),
            derive_slot(&anchor_id, &[0x03; 32]),
        );
        let r0 = make_test_entry(
            anchor_id,
            slot_r0,
            [0; 32],
            0,
            0,
            0x11,
            &sk_r0,
            &sk_r0_recv,
            Some(&sk_p1),
            Some(&creator_mig_sk),
        );
        let d1_shared = make_test_entry(
            anchor_id,
            slot_shared,
            slot_r0,
            0,
            1,
            0xA1,
            &sk_r0_recv,
            &sk_leaf,
            None,
            None,
        );
        let d1_p1 = make_test_entry(
            anchor_id, slot_p1, slot_r0, 1, 1, 0xB1, &sk_p1, &sk_p2, None, None,
        );
        let d2_p2 = make_test_entry(
            anchor_id, slot_p2, slot_p1, 0, 2, 0xB2, &sk_p2, &sk_p1, None, None,
        );
        let d3_shared = make_test_entry(
            anchor_id,
            slot_shared,
            slot_p2,
            0,
            3,
            0xB3,
            &sk_p1,
            &sk_leaf,
            None,
            None,
        );

        let union = resolve_import_union(
            &anchor_id,
            &rev1,
            &prop,
            &[
                make_test_snap_export(
                    anchor_id,
                    1,
                    q,
                    prop_hash,
                    &sk1,
                    vec![r0.clone(), d1_shared],
                ),
                make_test_snap_export(
                    anchor_id,
                    1,
                    q,
                    prop_hash,
                    &sk2,
                    vec![r0, d1_p1, d2_p2, d3_shared],
                ),
            ],
            &[],
            0,
        )
        .expect("#7b: mixed-depth entries sharing slot_shared must verify cleanly");
        assert!(matches!(
            union.slots.get(&slot_shared),
            Some(ResolvedSlot::Conflict {
                entries: v,
                origin_rev: 1,
                provenance: ConflictProvenance::RootConflict,
            }) if v.len() == 2
        ));
    }

    #[test]
    fn test_resolve_import_union_prunes_orphaned_descendants_after_qc_healing() {
        let creator_mig_sk = SigningKey::from_bytes(&[222; 32]);
        let (s1, sk1, _) = make_server(1, NominatedBy::Creator);
        let (s2, sk2, _) = make_server(2, NominatedBy::Creator);
        let (s3, sk3, _) = make_server(3, NominatedBy::Creator);
        let (s4, _, _) = make_server(4, NominatedBy::Creator);
        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone(), s3.clone()],
            successors: vec![s4.clone()],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();
        let prop12 = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, s2, s4],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::HolderStandby,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        let prop12_hash = prop12.core_digest().unwrap();

        let (sk_r, sk_win, sk_lose, sk_win_next, sk_lose_next, sk_leaf) = (
            SigningKey::from_bytes(&[0x81; 32]),
            SigningKey::from_bytes(&[0x82; 32]),
            SigningKey::from_bytes(&[0x83; 32]),
            SigningKey::from_bytes(&[0x85; 32]),
            SigningKey::from_bytes(&[0x86; 32]),
            SigningKey::from_bytes(&[0x84; 32]),
        );
        let (slot_r, slot_p, slot_c, slot_gc) = (
            derive_slot(&anchor_id, &[0x11; 32]),
            derive_slot(&anchor_id, &[0x12; 32]),
            derive_slot(&anchor_id, &[0x13; 32]),
            derive_slot(&anchor_id, &[0x14; 32]),
        );
        let e_root = make_test_entry(
            anchor_id,
            slot_r,
            [0; 32],
            0,
            0,
            0x10,
            &sk_r,
            &sk_win,
            Some(&sk_lose),
            Some(&creator_mig_sk),
        );
        let p_win = make_test_entry(
            anchor_id,
            slot_p,
            slot_r,
            0,
            1,
            0x31,
            &sk_win,
            &sk_win_next,
            None,
            None,
        );
        let p_lose = make_test_entry(
            anchor_id,
            slot_p,
            slot_r,
            1,
            1,
            0x32,
            &sk_lose,
            &sk_lose_next,
            None,
            None,
        );
        let c_orphan = make_test_entry(
            anchor_id,
            slot_c,
            slot_p,
            0,
            2,
            0x33,
            &sk_lose_next,
            &sk_leaf,
            None,
            None,
        );
        let gc_orphan = make_test_entry(
            anchor_id, slot_gc, slot_c, 0, 3, 0x34, &sk_leaf, &sk_r, None, None,
        );

        let receipt = |sk: &SigningKey| {
            let lp = sk.verifying_key().to_bytes();
            let mut r = LockReceipt {
                kind: LockReceiptKind::FirstWrite,
                lock_pub: lp,
                bucket: derive_bucket(&anchor_id, &lp),
                slot: p_win.slot,
                child_lock: p_win.child_lock,
                entry_hash: p_win.entry_hash().unwrap(),
                retain_until_quarter: q,
                manifest_revision: 1,
                write_seq: 1,
                bucket_head: [0x66; 32],
                recipient_nonce: [0x77; 32],
                sig: [0; 64],
            };
            r.sig = sk.sign(&r.digest()).to_bytes();
            r
        };
        let qc_win = QuorumCertificate {
            slot: p_win.slot,
            child_lock: p_win.child_lock,
            receipts: vec![receipt(&sk1), receipt(&sk2)],
        };
        let union = resolve_import_union(
            &anchor_id,
            &rev1,
            &prop12,
            &[
                make_test_snap_export(
                    anchor_id,
                    1,
                    q,
                    prop12_hash,
                    &sk1,
                    vec![e_root.clone(), p_win.clone()],
                ),
                make_test_snap_export(
                    anchor_id,
                    1,
                    q,
                    prop12_hash,
                    &sk3,
                    vec![e_root, p_lose, c_orphan, gc_orphan],
                ),
            ],
            &[qc_win],
            0,
        )
        .unwrap();
        assert_eq!(
            union.slots.get(&slot_p),
            Some(&ResolvedSlot::Single(Box::new(p_win)))
        );
        assert!(
            !union.slots.contains_key(&slot_c),
            "#7c: orphaned descendant must be pruned"
        );
        assert!(
            !union.slots.contains_key(&slot_gc),
            "#7c: orphaned grandchild must be pruned transitively"
        );
        assert_eq!(union.slots.len(), 2);
    }

    #[test]
    fn test_nomination_binding_rejects_unsigned_role_admin_pub_hijack_preserves_url_relocation() {
        let creator_mig_sk = SigningKey::from_bytes(&[223; 32]);
        let g0_mig_sk = SigningKey::from_bytes(&[224; 32]);
        let (s1, _, adm1_sk) = make_server(1, NominatedBy::Creator);
        let (s2, _, _) = make_server(2, NominatedBy::Cosigner(0));
        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone()],
            successors: Vec::new(),
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![g0_mig_sk.verifying_key().to_bytes()],
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();

        // Legit URL relocation keeping admin_pub & lock_pub identical for un-signed Creator seat must pass
        let mut s1_reloc = s1.clone();
        s1_reloc.write_url = "https://relocated-1.example/sync.php".into();
        s1_reloc.read_url = "https://relocated-1.example".into();
        s1_reloc.locator_issued_at += 100;
        let msg_reloc = crate::crypto::format_lock_delegate_message(
            &s1_reloc.admin_pub,
            &s1_reloc.lock_pub,
            &s1_reloc.write_url,
            &s1_reloc.read_url,
            s1_reloc.locator_issued_at,
        );
        s1_reloc.locator_sig = adm1_sk.sign(msg_reloc.as_bytes()).to_bytes();

        let mut ok_prop = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1_reloc, s2.clone()],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Cosigner { cosigner_index: 0 },
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        ok_prop.proposer_sig = Some(g0_mig_sk.sign(&ok_prop.core_digest().unwrap()).to_bytes());
        assert!(verify_nomination_binding(&rev1, &ok_prop).is_ok());

        // Swapping admin_pub & URLs while keeping s1.lock_pub on un-signed Creator seat MUST fail!
        let attacker_adm_sk = SigningKey::from_bytes(&[225; 32]);
        let mut s1_hijacked = s1;
        s1_hijacked.admin_pub = attacker_adm_sk.verifying_key().to_bytes();
        s1_hijacked.write_url = "https://evil-hijack.example/sync.php".into();
        s1_hijacked.read_url = "https://evil-hijack.example".into();
        s1_hijacked.locator_issued_at += 200;
        let msg_hijack = crate::crypto::format_lock_delegate_message(
            &s1_hijacked.admin_pub,
            &s1_hijacked.lock_pub,
            &s1_hijacked.write_url,
            &s1_hijacked.read_url,
            s1_hijacked.locator_issued_at,
        );
        s1_hijacked.locator_sig = attacker_adm_sk.sign(msg_hijack.as_bytes()).to_bytes();

        let mut hijack_prop = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1_hijacked, s2],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Cosigner { cosigner_index: 0 },
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        hijack_prop.proposer_sig = Some(
            g0_mig_sk
                .sign(&hijack_prop.core_digest().unwrap())
                .to_bytes(),
        );
        let err = verify_nomination_binding(&rev1, &hijack_prop).unwrap_err();
        assert_eq!(
            err,
            "replacement server is not in declared standby successors"
        );
    }

    #[test]
    fn test_check_unsigned_role_standby_fifo_and_remaining_successor_invariants() {
        let creator_mig_sk = SigningKey::from_bytes(&[227; 32]);
        let g0_mig_sk = SigningKey::from_bytes(&[228; 32]);
        let (s1, _, _) = make_server(1, NominatedBy::Creator);
        let (s2, _, _) = make_server(2, NominatedBy::Cosigner(0));
        let (sa, _, _) = make_server(3, NominatedBy::Cosigner(0));
        let (sb, _, _) = make_server(4, NominatedBy::Cosigner(0));
        let (sc, _, _) = make_server(5, NominatedBy::Cosigner(0));
        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2],
            successors: vec![sa.clone(), sb.clone()],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![g0_mig_sk.verifying_key().to_bytes()],
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();
        let sign_creator = |new_servers, new_successors| {
            let mut prop = MigrationProposal {
                anchor_id,
                from_rev: 1,
                to_rev: 2,
                new_threshold: 2,
                new_servers,
                new_successors,
                retain_until_quarter: q,
                proposed_at: 1_760_100_000,
                initiator: ProposalInitiator::Creator,
                proposer_sig: None,
                cosigner_cosigs: Vec::new(),
            };
            prop.proposer_sig = Some(creator_mig_sk.sign(&prop.core_digest().unwrap()).to_bytes());
            verify_nomination_binding(&rev1, &prop)
        };
        assert_eq!(
            sign_creator(vec![s1.clone(), sb.clone()], vec![sa.clone()]),
            Err("standby successors must be promoted in declared FIFO order")
        );
        assert_eq!(
            sign_creator(vec![s1, sa.clone()], vec![sc]),
            Err("unpromoted successors must remain unchanged for un-signed nominator")
        );
        assert_eq!(
            sign_creator(rev1.servers.clone(), vec![sa]),
            Err("unpromoted successors must remain unchanged for un-signed nominator")
        );
    }

    #[test]
    fn test_verify_anchor_manifest_chain_rejects_forged_rev2_issued_at_ms() {
        let creator_mig_sk = SigningKey::from_bytes(&[226; 32]);
        let (s1, sk1, _) = make_server(1, NominatedBy::Creator);
        let (s2, sk2, _) = make_server(2, NominatedBy::Creator);
        let (s3, sk3, _) = make_server(3, NominatedBy::Creator);
        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone()],
            successors: vec![s3.clone()],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();
        let mut prop = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, s2, s3],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        prop.proposer_sig = Some(creator_mig_sk.sign(&prop.core_digest().unwrap()).to_bytes());
        let cert12 = build_cert(
            anchor_id,
            &rev1,
            &[&sk1, &sk2],
            &[&sk1, &sk2, &sk3],
            prop,
            [0x12; 32],
        );
        let (mut rev2, _) = cert12.verify_step(&anchor_id, &rev1).unwrap();
        assert!(rev2.verify_anchor_id(&anchor_id).is_ok());

        rev2.issued_at_ms = 1_000;
        let err = rev2.verify_anchor_id(&anchor_id).unwrap_err();
        assert_eq!(
            err,
            "manifest header fields do not match end of verified migration_chain"
        );
    }

    fn setup_rev1_prop_for_child_slot_qc_test() -> (
        AnchorManifest,
        [u8; 32],
        MigrationProposal,
        [u8; 32],
        u16,
        SigningKey,
        SigningKey,
        SigningKey,
    ) {
        let creator_mig_sk = SigningKey::from_bytes(&[231; 32]);
        let (s1, sk1, _) = make_server(21, NominatedBy::Creator);
        let (s2, sk2, _) = make_server(22, NominatedBy::Creator);
        let (s3, _, _) = make_server(23, NominatedBy::Creator);
        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone()],
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();
        let mut prop = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, s2, s3],
            new_successors: vec![],
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        prop.proposer_sig = Some(creator_mig_sk.sign(&prop.core_digest().unwrap()).to_bytes());
        let prop_hash = prop.core_digest().unwrap();
        (
            rev1,
            anchor_id,
            prop,
            prop_hash,
            q,
            creator_mig_sk,
            sk1,
            sk2,
        )
    }

    #[test]
    fn test_resolve_import_union_qc_prunes_competing_child_slot_same_output_branch() {
        let (rev1, anchor_id, prop, prop_hash, q, creator_mig_sk, sk1, sk2) =
            setup_rev1_prop_for_child_slot_qc_test();

        let owner_sk = SigningKey::from_bytes(&[232; 32]);
        let recv_a_sk = SigningKey::from_bytes(&[233; 32]);
        let recv_b_sk = SigningKey::from_bytes(&[234; 32]);
        let recv_gc_sk = SigningKey::from_bytes(&[235; 32]);
        let root_slot = [0x11; 32];
        let slot_x = [0x31; 32];
        let slot_y = [0x21; 32]; // Intentionally smaller than slot_x to verify QC overrides min()
        let slot_y_child = [0x41; 32];
        let slot_change = [0x51; 32];
        let change_sk = SigningKey::from_bytes(&[239; 32]);

        let root = make_test_entry(
            anchor_id,
            root_slot,
            [0u8; 32],
            0,
            0,
            0x01,
            &creator_mig_sk,
            &owner_sk,
            Some(&owner_sk),
            Some(&creator_mig_sk),
        );
        let child_x = make_test_entry(
            anchor_id, slot_x, root_slot, 0, 1, 0x02, &owner_sk, &recv_a_sk, None, None,
        );
        let change_ob1 = make_test_entry(
            anchor_id,
            slot_change,
            root_slot,
            1,
            1,
            0x05,
            &owner_sk,
            &change_sk,
            None,
            None,
        );
        let child_y = make_test_entry(
            anchor_id, slot_y, root_slot, 0, 1, 0x03, &owner_sk, &recv_b_sk, None, None,
        );
        let grandchild_y = make_test_entry(
            anchor_id,
            slot_y_child,
            slot_y,
            0,
            2,
            0x04,
            &recv_b_sk,
            &recv_gc_sk,
            None,
            None,
        );

        let child_x_eh = child_x.entry_hash().unwrap();
        let make_rcpt = |sk: &SigningKey| {
            let lp = sk.verifying_key().to_bytes();
            let mut r = LockReceipt {
                kind: LockReceiptKind::FirstWrite,
                lock_pub: lp,
                bucket: derive_bucket(&anchor_id, &lp),
                slot: slot_x,
                child_lock: child_x.child_lock,
                entry_hash: child_x_eh,
                retain_until_quarter: q,
                manifest_revision: 1,
                write_seq: 1,
                bucket_head: [0x55; 32],
                recipient_nonce: [0x66; 32],
                sig: [0; 64],
            };
            r.sig = sk.sign(&r.digest()).to_bytes();
            r
        };
        let qc_x = QuorumCertificate {
            slot: slot_x,
            child_lock: child_x.child_lock,
            receipts: vec![make_rcpt(&sk1), make_rcpt(&sk2)],
        };

        let union = resolve_import_union(
            &anchor_id,
            &rev1,
            &prop,
            &[
                make_test_snap_export(
                    anchor_id,
                    1,
                    q,
                    prop_hash,
                    &sk1,
                    vec![root.clone(), child_x.clone(), change_ob1.clone()],
                ),
                make_test_snap_export(
                    anchor_id,
                    1,
                    q,
                    prop_hash,
                    &sk2,
                    vec![root.clone(), child_y, grandchild_y],
                ),
            ],
            &[qc_x],
            0,
        )
        .expect("QC-backed child slot must prune rival slot and its descendants");
        assert_eq!(union.slots.len(), 3);
        assert!(union.slots.contains_key(&root_slot));
        assert_eq!(
            union.slots.get(&slot_x),
            Some(&ResolvedSlot::Single(Box::new(child_x)))
        );
        assert_eq!(
            union.slots.get(&slot_change),
            Some(&ResolvedSlot::Single(Box::new(change_ob1)))
        );
        assert!(!union.slots.contains_key(&slot_y));
        assert!(!union.slots.contains_key(&slot_y_child));
        assert_eq!(
            union.output_claims.get(&(root.entry_hash().unwrap(), 0)),
            Some(&slot_x)
        );
        assert_eq!(
            union.output_claims.get(&(root.entry_hash().unwrap(), 1)),
            Some(&slot_change)
        );
    }

    #[test]
    fn test_nomination_binding_rejects_cosigner_collapse_and_unilateral_threshold_drop() {
        let creator_mig_sk = SigningKey::from_bytes(&[236; 32]);
        let g0_mig_sk = SigningKey::from_bytes(&[237; 32]);
        let (s1, _, _) = make_server(31, NominatedBy::Creator);
        let (s2, _, _) = make_server(32, NominatedBy::Creator);
        let (sg, _, _) = make_server(33, NominatedBy::Cosigner(0));
        let (s4, _, _) = make_server(34, NominatedBy::Creator);
        let (s5, _, _) = make_server(35, NominatedBy::Creator);
        let q = encode_quarter(2035, 4).unwrap();

        let rev1_2of3 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone(), sg.clone()],
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![g0_mig_sk.verifying_key().to_bytes()],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let aid_2of3 = rev1_2of3.rev1_anchor_id().unwrap();
        let mut collapse = MigrationProposal {
            anchor_id: aid_2of3,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 1,
            new_servers: vec![sg.clone()],
            new_successors: vec![],
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Cosigner { cosigner_index: 0 },
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        collapse.proposer_sig = Some(g0_mig_sk.sign(&collapse.core_digest().unwrap()).to_bytes());
        assert_eq!(
            collapse.verify_against_manifest(&aid_2of3, &rev1_2of3),
            Err("cannot shrink multi-server committee below threshold 2")
        );

        let mut keep_q2 = collapse;
        keep_q2.new_threshold = 2;
        keep_q2.new_servers = vec![s1.clone(), sg.clone()];
        keep_q2.proposer_sig = Some(g0_mig_sk.sign(&keep_q2.core_digest().unwrap()).to_bytes());
        assert!(keep_q2
            .verify_against_manifest(&aid_2of3, &rev1_2of3)
            .is_ok());

        let mut collapse_unanimous = keep_q2.clone();
        collapse_unanimous.new_threshold = 1;
        collapse_unanimous.new_servers = vec![sg.clone()];
        collapse_unanimous.initiator = ProposalInitiator::Creator;
        collapse_unanimous.proposer_sig = Some(
            creator_mig_sk
                .sign(&collapse_unanimous.core_digest().unwrap())
                .to_bytes(),
        );
        collapse_unanimous.cosigner_cosigs = vec![CosignerCosig {
            cosigner_index: 0,
            sig: g0_mig_sk
                .sign(&collapse_unanimous.core_digest().unwrap())
                .to_bytes(),
        }];
        assert_eq!(
            collapse_unanimous.verify_against_manifest(&aid_2of3, &rev1_2of3),
            Err("cannot shrink multi-server committee below threshold 2")
        );

        let mk_2of3_prop = |initiator: ProposalInitiator,
                            new_threshold: u8,
                            new_servers: Vec<ServerEntry>,
                            signer: &SigningKey,
                            cosigs: Vec<CosignerCosig>| {
            let mut p = MigrationProposal {
                anchor_id: aid_2of3,
                from_rev: 1,
                to_rev: 2,
                new_threshold,
                new_servers,
                new_successors: vec![],
                retain_until_quarter: q,
                proposed_at: 1_760_100_000,
                initiator,
                proposer_sig: None,
                cosigner_cosigs: cosigs,
            };
            p.proposer_sig = Some(signer.sign(&p.core_digest().unwrap()).to_bytes());
            p
        };

        let raise_q3 = mk_2of3_prop(
            ProposalInitiator::Cosigner { cosigner_index: 0 },
            3,
            vec![s1.clone(), s2.clone(), sg.clone()],
            &g0_mig_sk,
            vec![],
        );
        assert_eq!(
            raise_q3.verify_against_manifest(&aid_2of3, &rev1_2of3),
            Err("cannot alter committee threshold without creator and all cosigners signing")
        );
        // Positive baseline: unanimous signature (Creator + Cosigner(0)) CAN raise threshold 2/3 -> 3/3
        let sig_unanimous_q3 = mk_2of3_prop(
            ProposalInitiator::Creator,
            3,
            vec![s1.clone(), s2.clone(), sg.clone()],
            &creator_mig_sk,
            vec![],
        )
        .core_digest()
        .unwrap();
        let raise_q3_unanimous = mk_2of3_prop(
            ProposalInitiator::Creator,
            3,
            vec![s1.clone(), s2.clone(), sg.clone()],
            &creator_mig_sk,
            vec![CosignerCosig {
                cosigner_index: 0,
                sig: g0_mig_sk.sign(&sig_unanimous_q3).to_bytes(),
            }],
        );
        assert!(raise_q3_unanimous
            .verify_against_manifest(&aid_2of3, &rev1_2of3)
            .is_ok());

        // Creator alone CANNOT raise threshold 2/3 -> 3/3 without cosigner consent
        let creator_raise_q3 = mk_2of3_prop(
            ProposalInitiator::Creator,
            3,
            vec![s1.clone(), s2.clone(), sg.clone()],
            &creator_mig_sk,
            vec![],
        );
        assert_eq!(
            creator_raise_q3.verify_against_manifest(&aid_2of3, &rev1_2of3),
            Err("cannot alter committee threshold without creator and all cosigners signing")
        );

        // Unilateral Cosigner(0) seat packing (expanding own seats 1 -> 3 to seize 3/5 majority) MUST fail
        let (sg2, _, _) = make_server(36, NominatedBy::Cosigner(0));
        let (sg3, _, _) = make_server(37, NominatedBy::Cosigner(0));
        let pack_cosigner = mk_2of3_prop(
            ProposalInitiator::Cosigner { cosigner_index: 0 },
            3,
            vec![s1.clone(), s2.clone(), sg.clone(), sg2, sg3],
            &g0_mig_sk,
            vec![],
        );
        assert_eq!(
            pack_cosigner.verify_against_manifest(&aid_2of3, &rev1_2of3),
            Err("cannot expand nominated seats without creator and all cosigners signing")
        );

        let rev1_3of5 = AnchorManifest {
            revision: 1,
            threshold: 3,
            servers: vec![s1.clone(), s2, sg.clone(), s4.clone(), s5],
            successors: vec![],
            authority: rev1_2of3.authority,
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let aid_3of5 = rev1_3of5.rev1_anchor_id().unwrap();
        let mut collapse_3of5 = MigrationProposal {
            anchor_id: aid_3of5,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 1,
            new_servers: vec![sg.clone()],
            new_successors: vec![],
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        collapse_3of5.proposer_sig = Some(
            creator_mig_sk
                .sign(&collapse_3of5.core_digest().unwrap())
                .to_bytes(),
        );
        collapse_3of5.cosigner_cosigs = vec![CosignerCosig {
            cosigner_index: 0,
            sig: g0_mig_sk
                .sign(&collapse_3of5.core_digest().unwrap())
                .to_bytes(),
        }];
        assert_eq!(
            collapse_3of5.verify_against_manifest(&aid_3of5, &rev1_3of5),
            Err("cannot shrink multi-server committee below threshold 2")
        );

        let mut drop_without_creator = MigrationProposal {
            anchor_id: aid_3of5,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, sg, s4],
            new_successors: vec![],
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Cosigner { cosigner_index: 0 },
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        drop_without_creator.proposer_sig = Some(
            g0_mig_sk
                .sign(&drop_without_creator.core_digest().unwrap())
                .to_bytes(),
        );
        assert_eq!(
            drop_without_creator.verify_against_manifest(&aid_3of5, &rev1_3of5),
            Err("cannot reduce committee threshold without creator and all cosigners signing")
        );
        drop_without_creator.initiator = ProposalInitiator::Creator;
        drop_without_creator.proposer_sig = Some(
            creator_mig_sk
                .sign(&drop_without_creator.core_digest().unwrap())
                .to_bytes(),
        );
        drop_without_creator.cosigner_cosigs = vec![CosignerCosig {
            cosigner_index: 0,
            sig: g0_mig_sk
                .sign(&drop_without_creator.core_digest().unwrap())
                .to_bytes(),
        }];
        assert!(drop_without_creator
            .verify_against_manifest(&aid_3of5, &rev1_3of5)
            .is_ok());
    }

    fn sign_test_receipt(
        sk: &SigningKey,
        anchor_id: [u8; 32],
        q: u16,
        entry: &LockEntry,
        manifest_revision: u64,
    ) -> LockReceipt {
        let lp = sk.verifying_key().to_bytes();
        let mut r = LockReceipt {
            kind: LockReceiptKind::FirstWrite,
            lock_pub: lp,
            bucket: derive_bucket(&anchor_id, &lp),
            slot: entry.slot,
            child_lock: entry.child_lock,
            entry_hash: entry.entry_hash().unwrap(),
            retain_until_quarter: q,
            manifest_revision,
            write_seq: 1,
            bucket_head: [0x66; 32],
            recipient_nonce: [0x77; 32],
            sig: [0; 64],
        };
        r.sig = sk.sign(&r.digest()).to_bytes();
        r
    }

    fn make_conflict_snap_export(
        sk: &SigningKey,
        anchor_id: [u8; 32],
        from_rev: u64,
        q: u16,
        prop_hash: [u8; 32],
        entries: Vec<LockEntry>,
        conflicts: Vec<(u64, ConflictProvenance, Vec<LockEntry>)>,
    ) -> SnapshotExport {
        let state_hash =
            compute_freeze_state_hash(&anchor_id, from_rev, &entries, &conflicts).unwrap();
        let mut snap = FreezeSnapshot {
            anchor_id,
            bucket: derive_bucket(&anchor_id, &sk.verifying_key().to_bytes()),
            from_rev,
            retain_until_quarter: q,
            write_seq: entries.len() as u64,
            bucket_head: [0x55; 32],
            state_hash,
            bound_root_slot: None,
            permanent: true,
            proposal_hash: Some(prop_hash),
            frozen_at: 1_760_100_010,
            expires_at: None,
            lock_pub: sk.verifying_key().to_bytes(),
            sig: [0; 64],
        };
        snap.sig = sk.sign(&snap.digest()).to_bytes();
        SnapshotExport {
            snapshot: snap,
            entries: entries
                .into_iter()
                .map(|e| e.to_wire_hex().unwrap())
                .collect(),
            conflicts: conflicts
                .into_iter()
                .map(|(origin_rev, provenance, group)| ConflictGroupExport {
                    origin_rev,
                    provenance,
                    entries: group
                        .into_iter()
                        .map(|e| e.to_wire_hex().unwrap())
                        .collect(),
                })
                .collect(),
        }
    }

    fn build_two_rev_test_chain(
        threshold_rev1: u8,
        rev1_server_count: usize,
        threshold_rev2: u8,
        seeds: &[u8],
    ) -> ([u8; 32], u16, SigningKey, AnchorManifest, Vec<SigningKey>) {
        let creator_mig_sk = SigningKey::from_bytes(&[241; 32]);
        let mut servers = Vec::with_capacity(seeds.len());
        let mut sks = Vec::with_capacity(seeds.len());
        for &seed in seeds {
            let (s, sk, _) = make_server(seed, NominatedBy::Creator);
            servers.push(s);
            sks.push(sk);
        }
        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: threshold_rev1,
            servers: servers[..rev1_server_count].to_vec(),
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();
        let mut prop_1_to_2 = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: threshold_rev2,
            new_servers: servers.clone(),
            new_successors: vec![],
            retain_until_quarter: q,
            proposed_at: 1_760_050_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        prop_1_to_2.proposer_sig = Some(
            creator_mig_sk
                .sign(&prop_1_to_2.core_digest().unwrap())
                .to_bytes(),
        );
        let old_sk_refs: Vec<&SigningKey> = sks[..rev1_server_count].iter().collect();
        let new_sk_refs: Vec<&SigningKey> = sks.iter().collect();
        let cert_1_to_2 = build_cert(
            anchor_id,
            &rev1,
            &old_sk_refs,
            &new_sk_refs,
            prop_1_to_2,
            compute_import_union_state_hash(&anchor_id, 2, None, &BTreeMap::new()).unwrap(),
        );
        let rev2 = AnchorManifest {
            revision: 2,
            threshold: threshold_rev2,
            servers,
            successors: vec![],
            authority: rev1.authority,
            migration_chain: vec![cert_1_to_2],
            issued_at_ms: 1_760_050_000_000,
            retain_until_quarter: q,
        };
        rev2.verify_anchor_id(&anchor_id).unwrap();
        (anchor_id, q, creator_mig_sk, rev2, sks)
    }

    fn make_signed_creator_prop_2_to_3(
        anchor_id: [u8; 32],
        q: u16,
        new_threshold: u8,
        new_servers: Vec<ServerEntry>,
        creator_mig_sk: &SigningKey,
    ) -> MigrationProposal {
        let mut p = MigrationProposal {
            anchor_id,
            from_rev: 2,
            to_rev: 3,
            new_threshold,
            new_servers,
            new_successors: vec![],
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        p.proposer_sig = Some(creator_mig_sk.sign(&p.core_digest().unwrap()).to_bytes());
        p
    }

    fn make_signed_root_entry_pair(
        anchor_id: [u8; 32],
        creator_mig_sk: &SigningKey,
        slot_seed: u8,
        child_a_byte: u8,
        child_b_byte: u8,
    ) -> (LockEntry, LockEntry) {
        let g_sk = SigningKey::from_bytes(&[slot_seed.wrapping_add(10); 32]);
        let a = make_test_entry(
            anchor_id,
            derive_slot(&anchor_id, &[slot_seed; 32]),
            [0; 32],
            0,
            0,
            child_a_byte,
            &g_sk,
            &SigningKey::from_bytes(&[child_a_byte; 32]),
            None,
            Some(creator_mig_sk),
        );
        let b = make_test_entry(
            anchor_id,
            a.slot,
            [0; 32],
            0,
            0,
            child_b_byte,
            &g_sk,
            &SigningKey::from_bytes(&[child_b_byte; 32]),
            None,
            Some(creator_mig_sk),
        );
        let with_pow = |mut e: LockEntry| -> LockEntry {
            e.pow_nonce = solve_lock_pow(
                &e.slot,
                &e.child_lock,
                0,
                DEFAULT_LOCK_POW_BASE_BITS,
                0,
                500_000,
            )
            .unwrap();
            e
        };
        (with_pow(a), with_pow(b))
    }

    #[test]
    fn test_resolve_import_union_heals_carried_origin_rev1_conflict_and_blocks_rogue_rev1_on_fresh_rev2(
    ) {
        let (anchor_id, q, creator_mig_sk, rev2, sks) =
            build_two_rev_test_chain(2, 3, 2, &[61, 62, 63]);
        let prop_2_to_3 =
            make_signed_creator_prop_2_to_3(anchor_id, q, 2, rev2.servers.clone(), &creator_mig_sk);
        let prop_hash = prop_2_to_3.core_digest().unwrap();

        let (carried_a, carried_b) =
            make_signed_root_entry_pair(anchor_id, &creator_mig_sk, 71, 0x81, 0x99);
        let carried_pair = vec![carried_a.clone(), carried_b];

        let (fresh_a, fresh_b) =
            make_signed_root_entry_pair(anchor_id, &creator_mig_sk, 73, 0x83, 0x9A);
        let fresh_pair = vec![fresh_a.clone(), fresh_b];

        let exp1 = make_conflict_snap_export(
            &sks[0],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![],
            vec![
                (1, ConflictProvenance::RootConflict, carried_pair.clone()),
                (2, ConflictProvenance::RootConflict, fresh_pair.clone()),
            ],
        );
        let exp2 = make_conflict_snap_export(
            &sks[1],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![],
            vec![
                (1, ConflictProvenance::RootConflict, carried_pair),
                (2, ConflictProvenance::RootConflict, fresh_pair),
            ],
        );

        let qc_carried_rev1 = QuorumCertificate {
            slot: carried_a.slot,
            child_lock: carried_a.child_lock,
            receipts: vec![
                sign_test_receipt(&sks[0], anchor_id, q, &carried_a, 1),
                sign_test_receipt(&sks[1], anchor_id, q, &carried_a, 1),
            ],
        };
        let rogue_fresh_rev1 = QuorumCertificate {
            slot: fresh_a.slot,
            child_lock: fresh_a.child_lock,
            receipts: vec![
                sign_test_receipt(&sks[0], anchor_id, q, &fresh_a, 1),
                sign_test_receipt(&sks[1], anchor_id, q, &fresh_a, 1),
            ],
        };

        let union = resolve_import_union(
            &anchor_id,
            &rev2,
            &prop_2_to_3,
            &[exp1, exp2],
            &[qc_carried_rev1, rogue_fresh_rev1],
            DEFAULT_LOCK_POW_BASE_BITS,
        )
        .unwrap();

        assert_eq!(
            union.slots.get(&carried_a.slot),
            Some(&ResolvedSlot::Single(Box::new(carried_a)))
        );
        assert!(matches!(
            union.slots.get(&fresh_a.slot),
            Some(ResolvedSlot::Conflict {
                origin_rev: 2,
                provenance: ConflictProvenance::RootConflict,
                entries,
            }) if entries.len() == 2
        ));
    }

    #[test]
    fn test_resolve_import_union_rejects_1of1_historical_qc_and_tolerates_one_byzantine_origin_vote(
    ) {
        let (anchor_id, q, creator_mig_sk, rev2, sks) =
            build_two_rev_test_chain(1, 1, 3, &[65, 66, 67, 68]);
        let prop_2_to_3 =
            make_signed_creator_prop_2_to_3(anchor_id, q, 3, rev2.servers.clone(), &creator_mig_sk);
        let prop_hash = prop_2_to_3.core_digest().unwrap();

        // 1/1 historical rev1 QC must NEVER resolve even with origin_rev=1
        let (e1_a, e1_b) = make_signed_root_entry_pair(anchor_id, &creator_mig_sk, 75, 0x85, 0xA1);
        let g1 = vec![e1_a.clone(), e1_b];

        // Fresh rev2 conflict where 1 Byzantine server lies origin_rev=1, while 2 honest say 2
        let (e2_a, e2_b) = make_signed_root_entry_pair(anchor_id, &creator_mig_sk, 76, 0x87, 0xA2);
        let g2 = vec![e2_a.clone(), e2_b];

        let exp1 = make_conflict_snap_export(
            &sks[0],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![],
            vec![
                (1, ConflictProvenance::RootConflict, g1.clone()),
                (2, ConflictProvenance::RootConflict, g2.clone()),
            ],
        );
        let exp2 = make_conflict_snap_export(
            &sks[1],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![],
            vec![
                (1, ConflictProvenance::RootConflict, g1.clone()),
                (2, ConflictProvenance::RootConflict, g2.clone()),
            ],
        );
        let exp3 = make_conflict_snap_export(
            &sks[2],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![],
            vec![
                (1, ConflictProvenance::RootConflict, g1),
                (1, ConflictProvenance::RootConflict, g2),
            ],
        );

        let qc_1of1_rev1 = QuorumCertificate {
            slot: e1_a.slot,
            child_lock: e1_a.child_lock,
            receipts: vec![sign_test_receipt(&sks[0], anchor_id, q, &e1_a, 1)],
        };
        let qc_e2_rev1 = QuorumCertificate {
            slot: e2_a.slot,
            child_lock: e2_a.child_lock,
            receipts: vec![sign_test_receipt(&sks[0], anchor_id, q, &e2_a, 1)],
        };

        let union = resolve_import_union(
            &anchor_id,
            &rev2,
            &prop_2_to_3,
            &[exp1, exp2, exp3],
            &[qc_1of1_rev1, qc_e2_rev1],
            DEFAULT_LOCK_POW_BASE_BITS,
        )
        .unwrap();

        assert!(matches!(
            union.slots.get(&e1_a.slot),
            Some(ResolvedSlot::Conflict {
                origin_rev: 1,
                provenance: ConflictProvenance::RootConflict,
                entries,
            }) if entries.len() == 2
        ));
        assert!(matches!(
            union.slots.get(&e2_a.slot),
            Some(ResolvedSlot::Conflict {
                origin_rev: 2,
                provenance: ConflictProvenance::RootConflict,
                entries,
            }) if entries.len() == 2
        ));
    }

    #[test]
    fn test_resolve_import_union_keeps_conflict_when_two_rival_qcs_match_same_rev() {
        let (anchor_id, q, creator_mig_sk, rev2, sks) =
            build_two_rev_test_chain(2, 3, 2, &[71, 72, 73]);
        let prop_2_to_3 =
            make_signed_creator_prop_2_to_3(anchor_id, q, 2, rev2.servers.clone(), &creator_mig_sk);
        let prop_hash = prop_2_to_3.core_digest().unwrap();

        let (ea, eb) = make_signed_root_entry_pair(anchor_id, &creator_mig_sk, 79, 0x89, 0xB1);
        let pair = vec![ea.clone(), eb.clone()];

        let exp1 = make_conflict_snap_export(
            &sks[0],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![],
            vec![(2, ConflictProvenance::RootConflict, pair.clone())],
        );
        let exp2 = make_conflict_snap_export(
            &sks[1],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![],
            vec![(2, ConflictProvenance::RootConflict, pair)],
        );

        let qc_a = QuorumCertificate {
            slot: ea.slot,
            child_lock: ea.child_lock,
            receipts: vec![
                sign_test_receipt(&sks[0], anchor_id, q, &ea, 2),
                sign_test_receipt(&sks[1], anchor_id, q, &ea, 2),
            ],
        };
        let qc_b = QuorumCertificate {
            slot: eb.slot,
            child_lock: eb.child_lock,
            receipts: vec![
                sign_test_receipt(&sks[1], anchor_id, q, &eb, 2),
                sign_test_receipt(&sks[2], anchor_id, q, &eb, 2),
            ],
        };

        let union = resolve_import_union(
            &anchor_id,
            &rev2,
            &prop_2_to_3,
            &[exp1, exp2],
            &[qc_a, qc_b],
            DEFAULT_LOCK_POW_BASE_BITS,
        )
        .unwrap();
        assert!(matches!(
            union.slots.get(&ea.slot),
            Some(ResolvedSlot::Conflict {
                origin_rev: 2,
                provenance: ConflictProvenance::DualQcLocked,
                entries,
            }) if entries.len() == 2
        ));
    }

    #[test]
    fn test_nomination_binding_allows_1of1_cosigner_takeover_and_rejects_1of1_packing() {
        let creator_mig_sk = SigningKey::from_bytes(&[238; 32]);
        let g0_mig_sk = SigningKey::from_bytes(&[239; 32]);
        let (s1, _, _) = make_server(41, NominatedBy::Creator);
        let (sg1, _, _) = make_server(42, NominatedBy::Cosigner(0));
        let (sg2, _, _) = make_server(43, NominatedBy::Cosigner(0));
        let q = encode_quarter(2035, 4).unwrap();
        let rev1_1of1 = AnchorManifest {
            revision: 1,
            threshold: 1,
            servers: vec![s1.clone()],
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![g0_mig_sk.verifying_key().to_bytes()],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let aid = rev1_1of1.rev1_anchor_id().unwrap();

        let mut takeover = MigrationProposal {
            anchor_id: aid,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 1,
            new_servers: vec![sg1.clone()],
            new_successors: vec![],
            retain_until_quarter: q,
            proposed_at: 1_762_700_000,
            initiator: ProposalInitiator::Cosigner { cosigner_index: 0 },
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        takeover.proposer_sig = Some(g0_mig_sk.sign(&takeover.core_digest().unwrap()).to_bytes());
        assert!(takeover.verify_against_manifest(&aid, &rev1_1of1).is_ok());

        let mut pack_1of1 = MigrationProposal {
            anchor_id: aid,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, sg1, sg2],
            new_successors: vec![],
            retain_until_quarter: q,
            proposed_at: 1_762_700_001,
            initiator: ProposalInitiator::Cosigner { cosigner_index: 0 },
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        pack_1of1.proposer_sig = Some(g0_mig_sk.sign(&pack_1of1.core_digest().unwrap()).to_bytes());
        assert_eq!(
            pack_1of1.verify_against_manifest(&aid, &rev1_1of1),
            Err("cannot expand nominated seats without creator and all cosigners signing")
        );
    }

    #[test]
    fn test_emergency_unanimous_cosigner_takeover_on_2of3_allows_threshold_and_rejects_packing() {
        let creator_mig_sk = SigningKey::from_bytes(&[240; 32]);
        let g0_mig_sk = SigningKey::from_bytes(&[241; 32]);
        let (c1, _, _) = make_server(51, NominatedBy::Creator);
        let (g0, _, _) = make_server(52, NominatedBy::Cosigner(0));
        let (c2, _, _) = make_server(53, NominatedBy::Creator);
        let (g0_new, _, _) = make_server(54, NominatedBy::Cosigner(0));
        let (g0_extra, _, _) = make_server(55, NominatedBy::Cosigner(0));
        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![c1.clone(), g0.clone(), c2],
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![g0_mig_sk.verifying_key().to_bytes()],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let aid = rev1.rev1_anchor_id().unwrap();

        let mk_prop = |servers: Vec<ServerEntry>, ts: u64| {
            let mut p = MigrationProposal {
                anchor_id: aid,
                from_rev: 1,
                to_rev: 2,
                new_threshold: 2,
                new_servers: servers,
                new_successors: vec![],
                retain_until_quarter: q,
                proposed_at: ts,
                initiator: ProposalInitiator::Cosigner { cosigner_index: 0 },
                proposer_sig: None,
                cosigner_cosigs: vec![],
            };
            p.proposer_sig = Some(g0_mig_sk.sign(&p.core_digest().unwrap()).to_bytes());
            p
        };

        // (a) [C, G0, C] threshold=2 allows unanimous [G0, G0] takeover
        assert!(mk_prop(vec![g0.clone(), g0_new.clone()], 1_762_700_000)
            .verify_against_manifest(&aid, &rev1)
            .is_ok());
        // (b) Rejects [G0, G0, G0] packing above threshold
        assert_eq!(
            mk_prop(vec![g0.clone(), g0_new.clone(), g0_extra], 1_762_700_001)
                .verify_against_manifest(&aid, &rev1),
            Err("cannot expand nominated seats without creator and all cosigners signing")
        );
        // (b2) Rejects [C, G0, G0] when creator seats remain
        assert_eq!(
            mk_prop(vec![c1, g0, g0_new], 1_762_700_002).verify_against_manifest(&aid, &rev1),
            Err("cannot expand nominated seats without creator and all cosigners signing")
        );
    }

    #[test]
    fn test_emergency_takeover_rejects_unilateral_cosigner_when_second_cosigner_missing() {
        let creator_mig_sk = SigningKey::from_bytes(&[242; 32]);
        let g0_mig_sk = SigningKey::from_bytes(&[243; 32]);
        let g1_mig_sk = SigningKey::from_bytes(&[244; 32]);
        let (c1, _, _) = make_server(61, NominatedBy::Creator);
        let (g0, _, _) = make_server(62, NominatedBy::Cosigner(0));
        let (g1, _, _) = make_server(63, NominatedBy::Cosigner(1));
        let (g0_new, _, _) = make_server(64, NominatedBy::Cosigner(0));
        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![c1, g0.clone(), g1],
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![
                    g0_mig_sk.verifying_key().to_bytes(),
                    g1_mig_sk.verifying_key().to_bytes(),
                ],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let aid = rev1.rev1_anchor_id().unwrap();
        let mut p = MigrationProposal {
            anchor_id: aid,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![g0, g0_new],
            new_successors: vec![],
            retain_until_quarter: q,
            proposed_at: 1_762_700_000,
            initiator: ProposalInitiator::Cosigner { cosigner_index: 0 },
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        p.proposer_sig = Some(g0_mig_sk.sign(&p.core_digest().unwrap()).to_bytes());
        assert_eq!(
            p.verify_against_manifest(&aid, &rev1),
            Err("cannot expand nominated seats without creator and all cosigners signing")
        );
    }

    struct ConflictDescendantFixture {
        anchor_id: [u8; 32],
        q: u16,
        rev1: AnchorManifest,
        prop12: MigrationProposal,
        prop12_hash: [u8; 32],
        sk1: SigningKey,
        sk2: SigningKey,
        sk3: SigningKey,
        sk_2a: SigningKey,
        sk_2b: SigningKey,
        sk_3a: SigningKey,
        sk_leaf: SigningKey,
        slot_r: [u8; 32],
        slot_1: [u8; 32],
        slot_2a: [u8; 32],
        slot_2b: [u8; 32],
        slot_3a: [u8; 32],
        e_root: LockEntry,
        a1: LockEntry,
        b1: LockEntry,
        a2: LockEntry,
        b2: LockEntry,
        a3: LockEntry,
    }

    fn setup_conflict_descendant_fixture() -> ConflictDescendantFixture {
        let creator_mig_sk = SigningKey::from_bytes(&[225; 32]);
        let (s1, sk1, _) = make_server(11, NominatedBy::Creator);
        let (s2, sk2, _) = make_server(12, NominatedBy::Creator);
        let (s3, sk3, _) = make_server(13, NominatedBy::Creator);
        let (s4, _, _) = make_server(14, NominatedBy::Creator);
        let q = encode_quarter(2035, 4).unwrap();
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone(), s3],
            successors: vec![s4.clone()],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let anchor_id = rev1.rev1_anchor_id().unwrap();
        let prop12 = MigrationProposal {
            anchor_id,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, s2, s4],
            new_successors: Vec::new(),
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::HolderStandby,
            proposer_sig: None,
            cosigner_cosigs: Vec::new(),
        };
        let prop12_hash = prop12.core_digest().unwrap();

        let sk_r = SigningKey::from_bytes(&[0x41; 32]);
        let sk_1a = SigningKey::from_bytes(&[0x42; 32]);
        let sk_1b = SigningKey::from_bytes(&[0x43; 32]);
        let sk_2a = SigningKey::from_bytes(&[0x44; 32]);
        let sk_2b = SigningKey::from_bytes(&[0x45; 32]);
        let sk_3a = SigningKey::from_bytes(&[0x46; 32]);
        let sk_leaf = SigningKey::from_bytes(&[0x47; 32]);

        let slot_r = derive_slot(&anchor_id, &[0x90; 32]);
        let slot_1 = derive_slot(&anchor_id, &[0x91; 32]);
        let slot_2a = derive_slot(&anchor_id, &[0x92; 32]);
        let slot_2b = derive_slot(&anchor_id, &[0x93; 32]);
        let slot_3a = derive_slot(&anchor_id, &[0x94; 32]);

        let e_root = make_test_entry(
            anchor_id,
            slot_r,
            [0; 32],
            0,
            0,
            0x10,
            &sk_r,
            &sk_1a,
            Some(&sk_1b),
            Some(&creator_mig_sk),
        );
        let a1 = make_test_entry(
            anchor_id, slot_1, slot_r, 0, 1, 0x21, &sk_1a, &sk_2a, None, None,
        );
        let b1 = make_test_entry(
            anchor_id, slot_1, slot_r, 1, 1, 0x22, &sk_1b, &sk_2b, None, None,
        );
        let a2 = make_test_entry(
            anchor_id, slot_2a, slot_1, 0, 2, 0x23, &sk_2a, &sk_3a, None, None,
        );
        let b2 = make_test_entry(
            anchor_id, slot_2b, slot_1, 0, 2, 0x24, &sk_2b, &sk_leaf, None, None,
        );
        let a3 = make_test_entry(
            anchor_id, slot_3a, slot_2a, 0, 3, 0x25, &sk_3a, &sk_leaf, None, None,
        );

        ConflictDescendantFixture {
            anchor_id,
            q,
            rev1,
            prop12,
            prop12_hash,
            sk1,
            sk2,
            sk3,
            sk_2a,
            sk_2b,
            sk_3a,
            sk_leaf,
            slot_r,
            slot_1,
            slot_2a,
            slot_2b,
            slot_3a,
            e_root,
            a1,
            b1,
            a2,
            b2,
            a3,
        }
    }

    #[test]
    fn resolve_import_union_quarantines_children_of_unresolved_conflict_without_pruning() {
        let f = setup_conflict_descendant_fixture();
        let snap_a = make_test_snap_export(
            f.anchor_id,
            1,
            f.q,
            f.prop12_hash,
            &f.sk1,
            vec![f.e_root.clone(), f.a1.clone(), f.a2.clone(), f.a3.clone()],
        );
        let snap_b = make_test_snap_export(
            f.anchor_id,
            1,
            f.q,
            f.prop12_hash,
            &f.sk3,
            vec![f.e_root.clone(), f.b1.clone(), f.b2.clone()],
        );

        let unresolved = resolve_import_union(
            &f.anchor_id,
            &f.rev1,
            &f.prop12,
            &[snap_a.clone(), snap_b.clone()],
            &[],
            0,
        )
        .unwrap();
        assert_eq!(
            unresolved.slots.get(&f.slot_r),
            Some(&ResolvedSlot::Single(Box::new(f.e_root)))
        );
        assert!(matches!(
            unresolved.slots.get(&f.slot_1),
            Some(ResolvedSlot::Conflict {
                origin_rev: 1,
                provenance: ConflictProvenance::RootConflict,
                entries,
            }) if entries.len() == 2
        ));
        assert_eq!(
            unresolved.slots.get(&f.slot_2a),
            Some(&ResolvedSlot::Conflict {
                origin_rev: 1,
                provenance: ConflictProvenance::DescendantQuarantine,
                entries: vec![f.a2.clone()],
            }),
            "A2 child of unresolved conflict MUST be quarantined as 1-entry Conflict, not Single"
        );
        assert_eq!(
            unresolved.slots.get(&f.slot_2b),
            Some(&ResolvedSlot::Conflict {
                origin_rev: 1,
                provenance: ConflictProvenance::DescendantQuarantine,
                entries: vec![f.b2],
            }),
            "B2 child of unresolved conflict MUST be quarantined as 1-entry Conflict, not Single"
        );
        assert_eq!(
            unresolved.slots.get(&f.slot_3a),
            Some(&ResolvedSlot::Conflict {
                origin_rev: 1,
                provenance: ConflictProvenance::DescendantQuarantine,
                entries: vec![f.a3.clone()],
            }),
            "A3 grandchild of unresolved conflict MUST remain quarantined too"
        );

        let qc_a1 = QuorumCertificate {
            slot: f.a1.slot,
            child_lock: f.a1.child_lock,
            receipts: vec![
                sign_test_receipt(&f.sk1, f.anchor_id, f.q, &f.a1, 1),
                sign_test_receipt(&f.sk2, f.anchor_id, f.q, &f.a1, 1),
            ],
        };
        let resolved = resolve_import_union(
            &f.anchor_id,
            &f.rev1,
            &f.prop12,
            &[snap_a, snap_b],
            &[qc_a1],
            0,
        )
        .unwrap();
        assert_eq!(
            resolved.slots.get(&f.slot_1),
            Some(&ResolvedSlot::Single(Box::new(f.a1)))
        );
        assert_eq!(
            resolved.slots.get(&f.slot_2a),
            Some(&ResolvedSlot::Single(Box::new(f.a2)))
        );
        assert_eq!(
            resolved.slots.get(&f.slot_3a),
            Some(&ResolvedSlot::Single(Box::new(f.a3)))
        );
        assert!(!resolved.slots.contains_key(&f.slot_2b));
    }

    #[test]
    fn resolve_import_union_depth2_collapse_promotes_surviving_entry_to_single() {
        let f = setup_conflict_descendant_fixture();
        let slot_2x = derive_slot(&f.anchor_id, &[0x95; 32]);
        let slot_3x = derive_slot(&f.anchor_id, &[0x96; 32]);
        let x2 = make_test_entry(
            f.anchor_id,
            slot_2x,
            f.slot_1,
            0,
            2,
            0x26,
            &f.sk_2a,
            &f.sk_3a,
            None,
            None,
        );
        let y2 = make_test_entry(
            f.anchor_id,
            slot_2x,
            f.slot_1,
            0,
            2,
            0x27,
            &f.sk_2b,
            &f.sk_leaf,
            None,
            None,
        );
        let x3 = make_test_entry(
            f.anchor_id,
            slot_3x,
            slot_2x,
            0,
            3,
            0x28,
            &f.sk_3a,
            &f.sk_leaf,
            None,
            None,
        );
        let qc_a1 = QuorumCertificate {
            slot: f.a1.slot,
            child_lock: f.a1.child_lock,
            receipts: vec![
                sign_test_receipt(&f.sk1, f.anchor_id, f.q, &f.a1, 1),
                sign_test_receipt(&f.sk2, f.anchor_id, f.q, &f.a1, 1),
            ],
        };
        let exp1 = make_test_snap_export(
            f.anchor_id,
            1,
            f.q,
            f.prop12_hash,
            &f.sk1,
            vec![f.e_root.clone(), f.a1, x2.clone(), x3.clone()],
        );
        let exp2 = make_test_snap_export(
            f.anchor_id,
            1,
            f.q,
            f.prop12_hash,
            &f.sk3,
            vec![f.e_root, f.b1, y2],
        );
        let collapsed =
            resolve_import_union(&f.anchor_id, &f.rev1, &f.prop12, &[exp1, exp2], &[qc_a1], 0)
                .unwrap();
        assert_eq!(
            collapsed.slots.get(&slot_2x),
            Some(&ResolvedSlot::Single(Box::new(x2)))
        );
        assert_eq!(
            collapsed.slots.get(&slot_3x),
            Some(&ResolvedSlot::Single(Box::new(x3)))
        );
    }

    #[test]
    fn migration_cert_verify_step_rev1_to_rev2_allows_legitimate_server_url_relocation() {
        let creator_mig_sk = SigningKey::from_bytes(&[231; 32]);
        let (mut s1, sk1, admin1_sk) = make_server(21, NominatedBy::Creator);
        let (s2, sk2, _) = make_server(22, NominatedBy::Creator);
        let (s3, sk3, _) = make_server(23, NominatedBy::Creator);
        let q = encode_quarter(2035, 4).unwrap();
        let rev1_stale_urls = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2.clone(), s3.clone()],
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let aid = rev1_stale_urls.rev1_anchor_id().unwrap();

        s1.write_url = "https://relocated-s1.example/sync.php".to_string();
        s1.read_url = "https://relocated-s1.example/locks".to_string();
        s1.locator_issued_at += 500;
        let msg = crate::crypto::format_lock_delegate_message(
            &s1.admin_pub,
            &s1.lock_pub,
            &s1.write_url,
            &s1.read_url,
            s1.locator_issued_at,
        );
        s1.locator_sig = admin1_sk.sign(msg.as_bytes()).to_bytes();

        let rev1_relocated = AnchorManifest {
            servers: vec![s1.clone(), s2.clone(), s3.clone()],
            ..rev1_stale_urls.clone()
        };
        assert_eq!(rev1_relocated.rev1_anchor_id().unwrap(), aid);

        let mut prop = MigrationProposal {
            anchor_id: aid,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![s1, s2, s3],
            new_successors: vec![],
            retain_until_quarter: q,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        prop.proposer_sig = Some(creator_mig_sk.sign(&prop.core_digest().unwrap()).to_bytes());
        let sk_refs = [&sk1, &sk2, &sk3];
        let mut cert = build_cert(
            aid,
            &rev1_stale_urls,
            &sk_refs,
            &sk_refs,
            prop,
            compute_import_union_state_hash(&aid, 2, None, &BTreeMap::new()).unwrap(),
        );
        assert!(cert.verify_step(&aid, &rev1_relocated).is_ok());

        let mut bad_genesis = rev1_stale_urls;
        bad_genesis.authority.creator_mig_pub = SigningKey::from_bytes(&[232; 32])
            .verifying_key()
            .to_bytes();
        cert.genesis_manifest = Some(Box::new(bad_genesis));
        assert_eq!(
            cert.verify_step(&aid, &rev1_relocated),
            Err("embedded genesis_manifest anchor_id mismatch")
        );
    }

    #[test]
    fn migration_proposal_verify_against_manifest_rejects_mismatched_prev_manifest_anchor_id() {
        let creator_mig_sk = SigningKey::from_bytes(&[233; 32]);
        let (s1, _, _) = make_server(31, NominatedBy::Creator);
        let (s2, _, _) = make_server(32, NominatedBy::Creator);
        let q = encode_quarter(2035, 4).unwrap();
        let manifest_a = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![s1.clone(), s2],
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: q,
        };
        let mut manifest_b = manifest_a.clone();
        manifest_b.retain_until_quarter = encode_quarter(2036, 1).unwrap();
        let aid_a = manifest_a.rev1_anchor_id().unwrap();
        let aid_b = manifest_b.rev1_anchor_id().unwrap();
        assert_ne!(aid_a, aid_b);

        let mut prop = MigrationProposal {
            anchor_id: aid_a,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: manifest_b.servers.clone(),
            new_successors: vec![],
            retain_until_quarter: manifest_b.retain_until_quarter,
            proposed_at: 1_760_100_000,
            initiator: ProposalInitiator::Creator,
            proposer_sig: None,
            cosigner_cosigs: vec![],
        };
        prop.proposer_sig = Some(creator_mig_sk.sign(&prop.core_digest().unwrap()).to_bytes());
        assert_eq!(
            prop.verify_against_manifest(&aid_a, &manifest_b),
            Err("revision 1 manifest rev1_anchor_id mismatches expected anchor_id")
        );
    }

    #[test]
    fn servers_for_revision_returns_historical_and_active_servers_and_rejects_tampered_chain() {
        let (_aid, _q, creator_mig_sk, mut rev2, sks) =
            build_two_rev_test_chain(2, 2, 2, &[41, 42, 43]);
        assert_eq!(rev2.servers_for_revision(1).unwrap().len(), 2);
        assert_eq!(rev2.servers_for_revision(2).unwrap().len(), 3);
        assert_eq!(
            rev2.servers_for_revision(0),
            Err("manifest_revision out of range")
        );
        assert_eq!(
            rev2.servers_for_revision(3),
            Err("manifest_revision out of range")
        );

        // Tamper rev-1 embedded genesis -> verify_chain_report inside servers_for_revision must reject.
        let genesis = rev2.migration_chain[0]
            .genesis_manifest
            .as_deref_mut()
            .expect("rev 1->2 cert must carry genesis_manifest");
        genesis.authority.creator_mig_pub = SigningKey::from_bytes(&[239; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            rev2.servers_for_revision(1),
            Err("migration cert anchor_id mismatch")
        );
        let _ = (creator_mig_sk, sks);
    }

    #[test]
    fn f3_distinct_competing_child_slots_same_output_branch_quarantined_and_dual_qc_ambiguous() {
        let f = setup_conflict_descendant_fixture();
        let sk_1a = SigningKey::from_bytes(&[0x42; 32]);
        let slot_1a = derive_slot(&f.anchor_id, &[0x81; 32]);
        let slot_1b = derive_slot(&f.anchor_id, &[0x82; 32]);
        let slot_2a = derive_slot(&f.anchor_id, &[0x83; 32]);
        let slot_2b = derive_slot(&f.anchor_id, &[0x84; 32]);

        let a1 = make_test_entry(
            f.anchor_id,
            slot_1a,
            f.slot_r,
            0,
            1,
            0x31,
            &sk_1a,
            &f.sk_2a,
            None,
            None,
        );
        let b1 = make_test_entry(
            f.anchor_id,
            slot_1b,
            f.slot_r,
            0,
            1,
            0x32,
            &sk_1a,
            &f.sk_2b,
            None,
            None,
        );
        let a2 = make_test_entry(
            f.anchor_id,
            slot_2a,
            slot_1a,
            0,
            2,
            0x33,
            &f.sk_2a,
            &f.sk_leaf,
            None,
            None,
        );
        let b2 = make_test_entry(
            f.anchor_id,
            slot_2b,
            slot_1b,
            0,
            2,
            0x34,
            &f.sk_2b,
            &f.sk_leaf,
            None,
            None,
        );

        let snap_a = make_test_snap_export(
            f.anchor_id,
            1,
            f.q,
            f.prop12_hash,
            &f.sk1,
            vec![f.e_root.clone(), a1.clone(), a2.clone()],
        );
        let snap_b = make_test_snap_export(
            f.anchor_id,
            1,
            f.q,
            f.prop12_hash,
            &f.sk3,
            vec![f.e_root, b1.clone(), b2.clone()],
        );

        // Case A: Split-brain without QCs -> all 4 distinct competing slots MUST be quarantined.
        let no_qc = resolve_import_union(
            &f.anchor_id,
            &f.rev1,
            &f.prop12,
            &[snap_a.clone(), snap_b.clone()],
            &[],
            0,
        )
        .unwrap();
        for (label, slot) in [
            ("slot_1a", slot_1a),
            ("slot_1b", slot_1b),
            ("slot_2a", slot_2a),
            ("slot_2b", slot_2b),
        ] {
            assert!(
                matches!(no_qc.slots.get(&slot), Some(ResolvedSlot::Conflict { .. })),
                "F3 Case A: {label} competing on same (parent, ob=0) must be Conflict, got: {:?}",
                no_qc.slots.get(&slot)
            );
        }

        // Case B: Dual-QC ambiguity across distinct slots (S2 equivocated) -> BOTH remain Conflict.
        let qc_a1 = QuorumCertificate {
            slot: a1.slot,
            child_lock: a1.child_lock,
            receipts: vec![
                sign_test_receipt(&f.sk1, f.anchor_id, f.q, &a1, 1),
                sign_test_receipt(&f.sk2, f.anchor_id, f.q, &a1, 1),
            ],
        };
        let qc_b1 = QuorumCertificate {
            slot: b1.slot,
            child_lock: b1.child_lock,
            receipts: vec![
                sign_test_receipt(&f.sk2, f.anchor_id, f.q, &b1, 1),
                sign_test_receipt(&f.sk3, f.anchor_id, f.q, &b1, 1),
            ],
        };
        let dual_qc = resolve_import_union(
            &f.anchor_id,
            &f.rev1,
            &f.prop12,
            &[snap_a.clone(), snap_b.clone()],
            &[qc_a1.clone(), qc_b1],
            0,
        )
        .unwrap();
        assert!(matches!(
            dual_qc.slots.get(&slot_1a),
            Some(ResolvedSlot::Conflict { .. })
        ));
        assert!(matches!(
            dual_qc.slots.get(&slot_1b),
            Some(ResolvedSlot::Conflict { .. })
        ));

        // Case C: Unique QC winner (a1 only) -> slot_1a & slot_2a promote to Single, b1 & b2 pruned.
        let unique_qc = resolve_import_union(
            &f.anchor_id,
            &f.rev1,
            &f.prop12,
            &[snap_a, snap_b],
            &[qc_a1],
            0,
        )
        .unwrap();
        assert_eq!(
            unique_qc.slots.get(&slot_1a),
            Some(&ResolvedSlot::Single(Box::new(a1)))
        );
        assert_eq!(
            unique_qc.slots.get(&slot_2a),
            Some(&ResolvedSlot::Single(Box::new(a2)))
        );
        assert!(!unique_qc.slots.contains_key(&slot_1b));
        assert!(!unique_qc.slots.contains_key(&slot_2b));
    }

    #[test]
    fn test_previous_manifest_reconstructs_predecessor_and_rejects_rev1_or_tamper() {
        let (anchor_id, _q, _creator_mig_sk, rev2, _sks) =
            build_two_rev_test_chain(2, 3, 2, &[91, 92, 93]);
        let prev = rev2.previous_manifest().expect("rev2 must yield rev1");
        assert_eq!(prev.revision, 1);
        assert_eq!(prev.rev1_anchor_id().unwrap(), anchor_id);
        assert_eq!(
            prev.previous_manifest(),
            Err("previous_manifest requires revision >= 2 and non-empty migration_chain")
        );

        let mut tampered = rev2.clone();
        tampered.issued_at_ms += 1_000;
        assert_eq!(
            tampered.previous_manifest(),
            Err("manifest header fields do not match end of verified migration_chain")
        );
    }

    #[test]
    fn test_h3_1_resolve_import_union_assigns_distinct_provenance_and_binds_digests() {
        let f = setup_conflict_descendant_fixture();
        let sk_1a = SigningKey::from_bytes(&[0x42; 32]);
        let sk_p2 = SigningKey::from_bytes(&[129; 32]);
        let sk_gc = SigningKey::from_bytes(&[130; 32]);
        let slot_p2 = derive_slot(&f.anchor_id, &[0x42; 32]);
        let slot_carol = derive_slot(&f.anchor_id, &[0x43; 32]);
        let slot_mallory = derive_slot(&f.anchor_id, &[0x44; 32]);
        let slot_gc = derive_slot(&f.anchor_id, &[0x45; 32]);
        let p_win = make_test_entry(
            f.anchor_id,
            slot_p2,
            f.slot_r,
            0,
            1,
            0x42,
            &sk_1a,
            &sk_p2,
            None,
            None,
        );
        let p_lose = make_test_entry(
            f.anchor_id,
            slot_p2,
            f.slot_r,
            0,
            1,
            0x4F,
            &sk_1a,
            &f.sk_2a,
            None,
            None,
        );
        let carol = make_test_entry(
            f.anchor_id,
            slot_carol,
            slot_p2,
            0,
            2,
            0x51,
            &sk_p2,
            &sk_gc,
            None,
            None,
        );
        let mallory = make_test_entry(
            f.anchor_id,
            slot_mallory,
            slot_p2,
            0,
            2,
            0x52,
            &sk_p2,
            &f.sk_2b,
            None,
            None,
        );
        let gc = make_test_entry(
            f.anchor_id,
            slot_gc,
            slot_carol,
            0,
            3,
            0x53,
            &sk_gc,
            &f.sk_leaf,
            None,
            None,
        );

        let snap1 = make_test_snap_export(
            f.anchor_id,
            1,
            f.q,
            f.prop12_hash,
            &f.sk1,
            vec![f.e_root.clone(), p_win, carol.clone(), gc],
        );
        let snap2 = make_test_snap_export(
            f.anchor_id,
            1,
            f.q,
            f.prop12_hash,
            &f.sk2,
            vec![f.e_root, p_lose, mallory],
        );
        let union = resolve_import_union(&f.anchor_id, &f.rev1, &f.prop12, &[snap1, snap2], &[], 0)
            .unwrap();

        assert!(matches!(
            union.slots.get(&slot_p2),
            Some(ResolvedSlot::Conflict {
                provenance: ConflictProvenance::RootConflict,
                ..
            })
        ));
        assert!(matches!(
            union.slots.get(&slot_carol),
            Some(ResolvedSlot::Conflict {
                provenance: ConflictProvenance::RootConflict,
                ..
            })
        ));
        assert!(matches!(
            union.slots.get(&slot_mallory),
            Some(ResolvedSlot::Conflict {
                provenance: ConflictProvenance::RootConflict,
                ..
            })
        ));
        assert!(matches!(
            union.slots.get(&slot_gc),
            Some(ResolvedSlot::Conflict {
                provenance: ConflictProvenance::DescendantQuarantine,
                ..
            })
        ));

        // Provenance must alter both HUMOCO_IMPORT_STATE_V1 and HUMOCO_FREEZE_STATE_V1 commitments.
        let mut alt_slots = union.slots.clone();
        match alt_slots.get_mut(&slot_gc) {
            Some(ResolvedSlot::Conflict { provenance, .. }) => {
                *provenance = ConflictProvenance::RootConflict;
            }
            other => panic!("expected Conflict at slot_gc, got {other:?}"),
        }
        assert_ne!(
            union.imported_state_hash,
            compute_import_union_state_hash(&f.anchor_id, 2, union.bound_root_slot, &alt_slots)
                .unwrap()
        );
        assert_ne!(
            compute_freeze_state_hash(
                &f.anchor_id,
                2,
                &[],
                &[(1, ConflictProvenance::RootConflict, vec![carol.clone()])]
            )
            .unwrap(),
            compute_freeze_state_hash(
                &f.anchor_id,
                2,
                &[],
                &[(1, ConflictProvenance::DescendantQuarantine, vec![carol])]
            )
            .unwrap()
        );
    }

    #[test]
    fn test_h3_2_dual_qc_locked_inherits_via_byzantine_quorum_and_resists_single_forge() {
        let (anchor_id, q, creator_mig_sk, rev2, sks) =
            build_two_rev_test_chain(3, 4, 3, &[81, 82, 83, 84]);
        let prop_2_to_3 =
            make_signed_creator_prop_2_to_3(anchor_id, q, 3, rev2.servers.clone(), &creator_mig_sk);
        let prop_hash = prop_2_to_3.core_digest().unwrap();
        let sk_r = SigningKey::from_bytes(&[139; 32]);
        let sk_p = SigningKey::from_bytes(&[140; 32]);
        let sk_a = SigningKey::from_bytes(&[141; 32]);
        let sk_b = SigningKey::from_bytes(&[142; 32]);
        let slot_p = derive_slot(&anchor_id, &[0x61; 32]);
        let slot_a = derive_slot(&anchor_id, &[0x62; 32]);
        let slot_b = derive_slot(&anchor_id, &[0x63; 32]);
        let ep = make_test_entry(
            anchor_id,
            slot_p,
            [0; 32],
            0,
            0,
            0x61,
            &sk_r,
            &sk_p,
            None,
            Some(&creator_mig_sk),
        );
        let ea = make_test_entry(
            anchor_id, slot_a, slot_p, 0, 1, 0x62, &sk_p, &sk_a, None, None,
        );
        let eb = make_test_entry(
            anchor_id, slot_b, slot_p, 0, 1, 0x63, &sk_p, &sk_b, None, None,
        );

        // 1) 1 Byzantine server claiming DualQcLocked in 3/4 (f_both=1) does NOT block unique QC healing.
        let exp_hon1 = make_conflict_snap_export(
            &sks[0],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![ep.clone()],
            vec![
                (2, ConflictProvenance::RootConflict, vec![ea.clone()]),
                (2, ConflictProvenance::RootConflict, vec![eb.clone()]),
            ],
        );
        let exp_hon2 = make_conflict_snap_export(
            &sks[1],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![ep.clone()],
            vec![
                (2, ConflictProvenance::RootConflict, vec![ea.clone()]),
                (2, ConflictProvenance::RootConflict, vec![eb.clone()]),
            ],
        );
        let exp_byz = make_conflict_snap_export(
            &sks[2],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![ep.clone()],
            vec![
                (2, ConflictProvenance::DualQcLocked, vec![ea.clone()]),
                (2, ConflictProvenance::DualQcLocked, vec![eb.clone()]),
            ],
        );
        let qc_a = QuorumCertificate {
            slot: ea.slot,
            child_lock: ea.child_lock,
            receipts: [0, 1, 2]
                .iter()
                .map(|&i| sign_test_receipt(&sks[i], anchor_id, q, &ea, 2))
                .collect(),
        };
        let healed = resolve_import_union(
            &anchor_id,
            &rev2,
            &prop_2_to_3,
            &[exp_hon1, exp_hon2, exp_byz],
            std::slice::from_ref(&qc_a),
            0,
        )
        .unwrap();
        assert_eq!(
            healed.slots.get(&slot_a),
            Some(&ResolvedSlot::Single(Box::new(ea.clone())))
        );
        assert!(!healed.slots.contains_key(&slot_b));

        // 2) >= 2 snapshots carrying DualQcLocked (> f_both) block single-QC laundering across Rev 2->3.
        let exp_dq1 = make_conflict_snap_export(
            &sks[0],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![ep.clone()],
            vec![
                (2, ConflictProvenance::DualQcLocked, vec![ea.clone()]),
                (2, ConflictProvenance::DualQcLocked, vec![eb.clone()]),
            ],
        );
        let exp_dq2 = make_conflict_snap_export(
            &sks[1],
            anchor_id,
            2,
            q,
            prop_hash,
            vec![ep.clone()],
            vec![
                (2, ConflictProvenance::DualQcLocked, vec![ea]),
                (2, ConflictProvenance::DualQcLocked, vec![eb]),
            ],
        );
        let exp_dq3 =
            make_conflict_snap_export(&sks[2], anchor_id, 2, q, prop_hash, vec![ep], vec![]);
        let blocked = resolve_import_union(
            &anchor_id,
            &rev2,
            &prop_2_to_3,
            &[exp_dq1, exp_dq2, exp_dq3],
            &[qc_a],
            0,
        )
        .unwrap();
        assert!(matches!(
            blocked.slots.get(&slot_a),
            Some(ResolvedSlot::Conflict {
                provenance: ConflictProvenance::DualQcLocked,
                ..
            })
        ));
        assert!(matches!(
            blocked.slots.get(&slot_b),
            Some(ResolvedSlot::Conflict {
                provenance: ConflictProvenance::DualQcLocked,
                ..
            })
        ));
    }
}
