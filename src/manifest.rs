//! Anchor manifest, server committee entries, and offline genesis tickets (`SPEC.md` §6.3, §6.5).

use crate::crypto::{
    verify_ed25519_strict, ANCHOR_MANIFEST_DOMAIN, GENESIS_TICKET_DOMAIN, MAX_MIGRATION_CHAIN_LEN,
};
use crate::retention::decode_quarter;
use crate::rotation::{verify_anchor_manifest_chain, ChainVerificationReport, MigrationCert};
use crate::types::{
    serde_hex_32, serde_hex_64, serde_hex_opt_32, serde_hex_vec_32, LockCommittee, LockPubKey,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum UTF-8 byte length permitted for a server URL in `ServerEntry`.
pub const MAX_SERVER_URL_LEN: usize = 2048;

/// Maximum number of co-signers supported per voucher anchor manifest.
pub const MAX_COSIGNERS: usize = 32;

/// Role responsible for nominating a committee or successor server (`SPEC.md` §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NominatedBy {
    /// Server slot nominated by the voucher creator.
    Creator,
    /// Server slot nominated by co-signer `index` in `AnchorAuthority::cosigner_mig_pubs`.
    Cosigner(u8),
}

impl NominatedBy {
    /// Encodes `NominatedBy` into its canonical binary byte representation (`0x00` or `0x01 || idx`).
    pub fn write_canonical(&self, out: &mut Vec<u8>) {
        match *self {
            Self::Creator => out.push(0x00),
            Self::Cosigner(idx) => {
                out.push(0x01);
                out.push(idx);
            }
        }
    }
}

/// Public identity and endpoint coordinates of a single Sync Lock server (`SPEC.md` §6.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEntry {
    /// Authenticated write endpoint base URL (e.g., `https://host/sync.php`).
    pub write_url: String,
    /// Unauthenticated public read endpoint base URL for lock files.
    pub read_url: String,
    /// Server administrative Ed25519 public key (reported in `?info`).
    #[serde(with = "serde_hex_32")]
    pub admin_pub: [u8; 32],
    /// Dedicated per-server Lock Channel Ed25519 public key (`S.lock_pub`).
    #[serde(with = "serde_hex_32")]
    pub lock_pub: LockPubKey,
    /// Authority role that nominated this slot.
    pub nominated_by: NominatedBy,
    /// UTC Unix seconds timestamp signed inside `locator_sig` (`HUMOCO-LOCK-DELEGATE-V1`).
    pub locator_issued_at: u64,
    /// Admin-signed Ed25519 delegation signature binding `(write_url, read_url, locator_issued_at)`
    /// to `(admin_pub, lock_pub)`.
    #[serde(with = "serde_hex_64")]
    pub locator_sig: [u8; 64],
}

impl ServerEntry {
    /// Validates URL policies, key encodings, signed locator delegation, and co-signer index bounds.
    pub fn validate(&self, cosigner_count: usize) -> Result<(), &'static str> {
        if !crate::crypto::is_valid_locator_url(&self.write_url) {
            return Err("invalid server write_url locator");
        }
        if !crate::crypto::is_valid_locator_url(&self.read_url) {
            return Err("invalid server read_url locator");
        }
        if self.locator_issued_at == 0 {
            return Err("server locator_issued_at must be positive");
        }
        if VerifyingKey::from_bytes(&self.admin_pub).is_err() {
            return Err("invalid server admin_pub Ed25519 key");
        }
        if VerifyingKey::from_bytes(&self.lock_pub).is_err() {
            return Err("invalid server lock_pub Ed25519 key");
        }
        let delegate_msg = crate::crypto::format_lock_delegate_message(
            &self.admin_pub,
            &self.lock_pub,
            &self.write_url,
            &self.read_url,
            self.locator_issued_at,
        );
        if !verify_ed25519_strict(&self.admin_pub, delegate_msg.as_bytes(), &self.locator_sig) {
            return Err("invalid server locator_sig delegation signature");
        }
        if let NominatedBy::Cosigner(idx) = self.nominated_by {
            if usize::from(idx) >= cosigner_count {
                return Err("cosigner nomination index out of range");
            }
        }
        Ok(())
    }

    /// Returns `true` when two server entries represent the same cryptographic operator identity
    /// (`admin_pub`, `lock_pub`, and `nominated_by`), ignoring mutable locator URLs.
    pub fn same_identity(&self, other: &Self) -> bool {
        self.admin_pub == other.admin_pub
            && self.lock_pub == other.lock_pub
            && self.nominated_by == other.nominated_by
    }

    /// Appends the canonical byte encoding used inside `HUMOCO_ANCHOR_MANIFEST_V1` (`SPEC.md` §6.3).
    ///
    /// Intentionally excludes mutable locator URLs (`write_url`/`read_url`) so server domain
    /// relocations preserve the voucher's immutable `anchor_id`.
    pub fn write_canonical(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.admin_pub);
        out.extend_from_slice(&self.lock_pub);
        self.nominated_by.write_canonical(out);
    }
}

/// Unlinkable per-anchor migration public keys for the creator and optional co-signers (`SPEC.md` §6.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorAuthority {
    /// Creator unlinkable migration key (`creator_mig_pub`).
    #[serde(with = "serde_hex_32")]
    pub creator_mig_pub: [u8; 32],
    /// Per-cosigner unlinkable migration keys, indexed identically to `NominatedBy::Cosigner(idx)`.
    #[serde(with = "serde_hex_vec_32")]
    pub cosigner_mig_pubs: Vec<[u8; 32]>,
}

impl AnchorAuthority {
    /// Validates Ed25519 public key encodings and co-signer count limits.
    pub fn validate(&self) -> Result<(), &'static str> {
        if VerifyingKey::from_bytes(&self.creator_mig_pub).is_err() {
            return Err("invalid creator_mig_pub Ed25519 key");
        }
        if self.cosigner_mig_pubs.len() > MAX_COSIGNERS {
            return Err("too many cosigners");
        }
        for (i, g) in self.cosigner_mig_pubs.iter().enumerate() {
            if VerifyingKey::from_bytes(g).is_err() {
                return Err("invalid cosigner_mig_pub Ed25519 key");
            }
            if *g == self.creator_mig_pub || self.cosigner_mig_pubs[..i].contains(g) {
                return Err("duplicate migration authority key");
            }
        }
        Ok(())
    }
}

/// Voucher-pinned Sync Lock committee manifest (`SPEC.md` §6.3, Concept §4.1–4.2).
///
/// **Architectural Invariant (ADR-001):** Intentionally models only Sync-Lock committees (`1..=5`
/// HTTPS servers) with NO `backend_type` or `version` field. Alternative L2 backends (such as a
/// future HMNN mesh) branch above the manifest via distinct domain tags on `Voucher.layer2_anchor`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorManifest {
    /// Manifest revision (`1` at Genesis; incremented monotonically on rotation).
    pub revision: u64,
    /// Quorum threshold `Q` (`1 <= Q <= N`, `2 * Q > N`).
    pub threshold: u8,
    /// Active Sync Lock committee servers (`1 <= N <= 5`).
    pub servers: Vec<ServerEntry>,
    /// Pre-declared standby successor servers ordered per nominator.
    pub successors: Vec<ServerEntry>,
    /// Creator and co-signer migration authorization public keys.
    pub authority: AnchorAuthority,
    /// Ordered migration certificates linking Genesis Revision 1 to `revision` (empty when `revision == 1`).
    pub migration_chain: Vec<MigrationCert>,
    /// Manifest creation timestamp in UTC Unix milliseconds.
    pub issued_at_ms: u64,
    /// Immutable bucket lock retention quarter (`YYYY-QN` encoded as `year * 4 + (q - 1)`).
    pub retain_until_quarter: u16,
}

impl AnchorManifest {
    /// Validates structural fields, committee bounds, authority keys, URLs, and chain length
    /// without recursing into embedded `migration_chain` certificates.
    pub fn validate_local(&self) -> Result<(), &'static str> {
        if self.revision == 0 {
            return Err("manifest revision must be >= 1");
        }
        if self.migration_chain.len() > MAX_MIGRATION_CHAIN_LEN {
            return Err("migration_chain exceeds maximum length");
        }
        if self.revision == 1 && !self.migration_chain.is_empty() {
            return Err("revision 1 manifest must have empty migration_chain");
        }
        if self.revision > 1 && self.migration_chain.len() != (self.revision - 1) as usize {
            return Err("migration_chain length does not match revision");
        }
        if self.issued_at_ms == 0 {
            return Err("manifest issued_at_ms must be positive");
        }
        decode_quarter(self.retain_until_quarter)?;
        self.authority.validate()?;

        let committee = self.committee()?;
        committee.validate()?;

        let cosigner_count = self.authority.cosigner_mig_pubs.len();
        for server in &self.servers {
            server.validate(cosigner_count)?;
        }
        for (i, succ) in self.successors.iter().enumerate() {
            succ.validate(cosigner_count)?;
            if committee.contains(&succ.lock_pub) {
                return Err("successor lock_pub already active in committee");
            }
            if self.successors[..i]
                .iter()
                .any(|prev| prev.lock_pub == succ.lock_pub)
            {
                return Err("duplicate successor lock_pub");
            }
        }
        Ok(())
    }

    /// Validates all committee, authority, retention, and full cryptographic `migration_chain` invariants.
    pub fn validate(&self) -> Result<(), &'static str> {
        self.verify_chain_report().map(|_| ())
    }

    /// Verifies the manifest structurally and cryptographically from Genesis Rev 1, returning the
    /// full [`ChainVerificationReport`].
    pub fn verify_chain_report(&self) -> Result<ChainVerificationReport, &'static str> {
        self.validate_local()?;
        if self.revision == 1 {
            let anchor_id = self.rev1_anchor_id()?;
            return Ok(ChainVerificationReport {
                anchor_id,
                cosigner_protection_reduced: false,
                historical_committees: vec![self.committee()?],
            });
        }
        let genesis = self
            .migration_chain
            .first()
            .and_then(|cert| cert.genesis_manifest.as_deref())
            .ok_or("multi-revision manifest missing genesis_manifest in migration_chain[0]")?;
        genesis.validate_local()?;
        if genesis.revision != 1 {
            return Err("embedded genesis_manifest must be revision 1");
        }
        let expected_anchor = genesis.rev1_anchor_id()?;
        verify_anchor_manifest_chain(self, &expected_anchor)
    }

    /// Extracts and verifies the immutable Genesis revision-1 `anchor_id` for both
    /// `revision == 1` manifests and multi-revision rotated manifests.
    pub fn effective_anchor_id(&self) -> Result<[u8; 32], &'static str> {
        self.verify_chain_report().map(|r| r.anchor_id)
    }

    /// Verifies that this manifest cryptographically links back to `expected_anchor_id` at Genesis Rev 1.
    pub fn verify_anchor_id(
        &self,
        expected_anchor_id: &[u8; 32],
    ) -> Result<ChainVerificationReport, &'static str> {
        verify_anchor_manifest_chain(self, expected_anchor_id)
    }

    /// Returns all cryptographically verified `LockCommittee` snapshots across `Rev 1..=self.revision`.
    pub fn verified_committees(&self) -> Result<Vec<LockCommittee>, &'static str> {
        self.verify_chain_report().map(|r| r.historical_committees)
    }

    /// Returns the cryptographically verified `LockCommittee` for exact 1-based `revision` (`1..=self.revision`).
    pub fn committee_for_revision(&self, revision: u64) -> Result<LockCommittee, &'static str> {
        if revision == 0 || revision > self.revision {
            return Err("manifest_revision out of range");
        }
        let historical = self.verified_committees()?;
        let idx = usize::try_from(revision - 1).map_err(|_| "manifest_revision overflow")?;
        historical
            .get(idx)
            .cloned()
            .ok_or("manifest_revision out of range")
    }

    /// Returns `true` if any migration along the verified chain reduced co-signer protection.
    pub fn has_reduced_cosigner_protection(&self) -> Result<bool, &'static str> {
        self.verify_chain_report()
            .map(|r| r.cosigner_protection_reduced)
    }

    /// Extracts the `LockCommittee` view (`members`, `threshold`) from `self.servers`.
    pub fn committee(&self) -> Result<LockCommittee, &'static str> {
        let committee = LockCommittee {
            members: self.servers.iter().map(|s| s.lock_pub).collect(),
            threshold: self.threshold,
        };
        committee.validate()?;
        Ok(committee)
    }

    /// Computes the canonical 32-byte `anchor_id` (`HUMOCO_ANCHOR_MANIFEST_V1`) matching
    /// Layer 1 `voucher.layer2_anchor` (`SPEC.md` §6.3).
    ///
    /// Domain separation (`ANCHOR_MANIFEST_DOMAIN`) keeps `Voucher.layer2_anchor` opaque and
    /// allows future L2 backends to introduce separate anchor formats under distinct domain tags
    /// (`ADR-001`) without breaking `AnchorManifest` or Layer 1.
    pub fn rev1_anchor_id(&self) -> Result<[u8; 32], &'static str> {
        if self.revision != 1 {
            return Err("rev1_anchor_id must be computed on revision 1 manifest");
        }
        self.validate_local()?;

        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(ANCHOR_MANIFEST_DOMAIN);
        buf.extend_from_slice(&1u64.to_le_bytes());
        buf.push(self.threshold);
        let server_count = u8::try_from(self.servers.len()).map_err(|_| "server count overflow")?;
        buf.push(server_count);
        for server in &self.servers {
            server.write_canonical(&mut buf);
        }
        let succ_count =
            u16::try_from(self.successors.len()).map_err(|_| "successor count overflow")?;
        buf.extend_from_slice(&succ_count.to_le_bytes());
        for succ in &self.successors {
            succ.write_canonical(&mut buf);
        }
        buf.extend_from_slice(&self.authority.creator_mig_pub);
        let g_count = u8::try_from(self.authority.cosigner_mig_pubs.len())
            .map_err(|_| "cosigner count overflow")?;
        buf.push(g_count);
        for g in &self.authority.cosigner_mig_pubs {
            buf.extend_from_slice(g);
        }
        buf.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        buf.extend_from_slice(&self.retain_until_quarter.to_le_bytes());

        Ok(Sha256::digest(&buf).into())
    }

    /// Returns `true` when two manifests share identical revision, threshold, authority,
    /// retention quarter, and ordered active/successor server identities (`same_identity`),
    /// ignoring mutable server locator URLs and locator signatures.
    pub fn same_identity(&self, other: &Self) -> bool {
        self.revision == other.revision
            && self.threshold == other.threshold
            && self.authority == other.authority
            && self.retain_until_quarter == other.retain_until_quarter
            && self.servers.len() == other.servers.len()
            && self
                .servers
                .iter()
                .zip(&other.servers)
                .all(|(a, b)| a.same_identity(b))
            && self.successors.len() == other.successors.len()
            && self
                .successors
                .iter()
                .zip(&other.successors)
                .all(|(a, b)| a.same_identity(b))
    }

    /// Merges newer signed `(write_url, read_url, locator_issued_at, locator_sig)` locators from
    /// a candidate manifest of identical `revision` and operator/committee identity.
    pub fn merge_same_revision_locators(
        &mut self,
        candidate: &AnchorManifest,
    ) -> Result<bool, &'static str> {
        candidate.validate_local()?;
        if !self.same_identity(candidate)
            || self.issued_at_ms != candidate.issued_at_ms
            || self.migration_chain != candidate.migration_chain
        {
            return Err("candidate manifest does not match local manifest revision history");
        }
        let mut changed = false;
        for cur in self.servers.iter_mut().chain(self.successors.iter_mut()) {
            if let Some(cand) = candidate
                .servers
                .iter()
                .chain(candidate.successors.iter())
                .find(|s| s.lock_pub == cur.lock_pub)
            {
                if cand.locator_issued_at > cur.locator_issued_at {
                    cur.write_url = cand.write_url.clone();
                    cur.read_url = cand.read_url.clone();
                    cur.locator_issued_at = cand.locator_issued_at;
                    cur.locator_sig = cand.locator_sig;
                    changed = true;
                }
            }
        }
        Ok(changed)
    }
}

/// Server-signed offline genesis ticket authorizing initial bucket creation for an anchor set (`SPEC.md` §6.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisTicket {
    /// Canonical 32-byte `anchor_id` authorized by this ticket.
    #[serde(with = "serde_hex_32")]
    pub anchor_id: [u8; 32],
    /// Immutable bucket retention quarter authorized by the server.
    pub retain_until_quarter: u16,
    /// Server issuance timestamp in UTC Unix seconds.
    pub issued_at: u64,
    /// Issuing server's Lock Channel public key (`S.lock_pub`).
    #[serde(with = "serde_hex_32")]
    pub lock_pub: LockPubKey,
    /// Optional single-voucher binding (`derive_slot(anchor_id, init_ds_tag)`); mandatory for co-signed buckets.
    #[serde(default, with = "serde_hex_opt_32")]
    pub bound_root_slot: Option<[u8; 32]>,
    /// Server Ed25519 signature (`S.lock_sk`) over `GenesisTicket::digest()`.
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

impl GenesisTicket {
    /// Computes the canonical `HUMOCO_GENESIS_TICKET_V1` digest signed in `sig` (`SPEC.md` §6.3).
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(GENESIS_TICKET_DOMAIN);
        hasher.update(self.anchor_id);
        hasher.update(self.retain_until_quarter.to_le_bytes());
        hasher.update(self.issued_at.to_le_bytes());
        hasher.update(self.lock_pub);
        match self.bound_root_slot {
            Some(slot) => {
                hasher.update([1u8]);
                hasher.update(slot);
            }
            None => hasher.update([0u8]),
        }
        hasher.finalize().into()
    }

    /// Strictly verifies the server signature, non-zero `bound_root_slot`, and retention quarter validity.
    pub fn verify(&self) -> bool {
        if self.issued_at == 0 || decode_quarter(self.retain_until_quarter).is_err() {
            return false;
        }
        if self.bound_root_slot == Some([0u8; 32]) {
            return false;
        }
        let digest = self.digest();
        verify_ed25519_strict(&self.lock_pub, &digest, &self.sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::encode_quarter;
    use ed25519_dalek::{Signer, SigningKey};

    fn sample_server(seed: u8, role: NominatedBy) -> ServerEntry {
        let admin_sk = SigningKey::from_bytes(&[seed; 32]);
        let admin = admin_sk.verifying_key().to_bytes();
        let lock = SigningKey::from_bytes(&[seed.wrapping_add(100); 32])
            .verifying_key()
            .to_bytes();
        let write_url = format!("https://s{seed}.example/sync.php");
        let read_url = format!("https://s{seed}.example/locks");
        let locator_issued_at = 1_794_916_800;
        let msg = crate::crypto::format_lock_delegate_message(
            &admin,
            &lock,
            &write_url,
            &read_url,
            locator_issued_at,
        );
        let locator_sig = admin_sk.sign(msg.as_bytes()).to_bytes();
        ServerEntry {
            write_url,
            read_url,
            admin_pub: admin,
            lock_pub: lock,
            nominated_by: role,
            locator_issued_at,
            locator_sig,
        }
    }

    fn sample_manifest() -> AnchorManifest {
        let creator_mig_pub = SigningKey::from_bytes(&[201; 32])
            .verifying_key()
            .to_bytes();
        let g0_mig_pub = SigningKey::from_bytes(&[202; 32])
            .verifying_key()
            .to_bytes();
        AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![
                sample_server(1, NominatedBy::Creator),
                sample_server(2, NominatedBy::Cosigner(0)),
                sample_server(3, NominatedBy::Cosigner(0)),
            ],
            successors: vec![sample_server(4, NominatedBy::Cosigner(0))],
            authority: AnchorAuthority {
                creator_mig_pub,
                cosigner_mig_pubs: vec![g0_mig_pub],
            },
            migration_chain: Vec::new(),
            issued_at_ms: 1_794_916_800_000,
            retain_until_quarter: encode_quarter(2031, 2).unwrap(),
        }
    }

    #[test]
    fn test_manifest_anchor_id_is_deterministic_and_sensitive() {
        let m1 = sample_manifest();
        let id1 = m1.rev1_anchor_id().unwrap();
        assert_eq!(id1, m1.rev1_anchor_id().unwrap());

        let mut m2 = m1.clone();
        m2.retain_until_quarter += 1;
        assert_ne!(id1, m2.rev1_anchor_id().unwrap());

        let mut m3 = m1.clone();
        m3.servers[1].nominated_by = NominatedBy::Creator;
        assert_ne!(id1, m3.rev1_anchor_id().unwrap());

        // Invalid threshold / co-signer bounds rejected
        let mut bad_q = m1.clone();
        bad_q.threshold = 1; // 2*1 <= 3
        assert_eq!(
            bad_q.validate().unwrap_err(),
            "committee threshold must satisfy 2 * threshold > members.len()"
        );

        let mut bad_g = m1.clone();
        bad_g.servers[1].nominated_by = NominatedBy::Cosigner(1);
        assert_eq!(
            bad_g.validate().unwrap_err(),
            "cosigner nomination index out of range"
        );

        // JSON roundtrip preserves exact anchor_id
        let json = serde_json::to_string(&m1).unwrap();
        let decoded: AnchorManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.rev1_anchor_id().unwrap(), id1);

        // Relocating locator URLs with identical keys/nomination and valid admin signature preserves anchor_id
        let admin_sk_0 = SigningKey::from_bytes(&[1; 32]);
        let mut relocated = m1.clone();
        relocated.servers[0].write_url = "https://moved-s1.example/sync.php".into();
        relocated.servers[0].read_url = "https://moved-s1.example/d-0001".into();
        relocated.servers[0].locator_issued_at += 10;
        let reloc_msg = crate::crypto::format_lock_delegate_message(
            &relocated.servers[0].admin_pub,
            &relocated.servers[0].lock_pub,
            &relocated.servers[0].write_url,
            &relocated.servers[0].read_url,
            relocated.servers[0].locator_issued_at,
        );
        relocated.servers[0].locator_sig = admin_sk_0.sign(reloc_msg.as_bytes()).to_bytes();
        relocated.validate().unwrap();
        assert_eq!(relocated.rev1_anchor_id().unwrap(), id1);
        assert!(relocated.servers[0].same_identity(&m1.servers[0]));
    }

    #[test]
    fn test_server_entry_locator_signature_and_url_policy() {
        let m1 = sample_manifest();
        let anchor_id = m1.rev1_anchor_id().unwrap();
        m1.validate().unwrap();

        // 1. Unsigned URL tampering (read_url or write_url) must fail both validate() and verify_anchor_id().
        let mut tampered_write = m1.clone();
        tampered_write.servers[0].write_url = "https://evil-proxy.tld/sync.php".into();
        assert_eq!(
            tampered_write.validate(),
            Err("invalid server locator_sig delegation signature")
        );
        assert_eq!(
            tampered_write.verify_anchor_id(&anchor_id),
            Err("invalid server locator_sig delegation signature")
        );

        let mut tampered_read = m1.clone();
        tampered_read.servers[1].read_url = "https://evil-proxy.tld/locks".into();
        assert_eq!(
            tampered_read.validate(),
            Err("invalid server locator_sig delegation signature")
        );
        assert_eq!(
            tampered_read.verify_anchor_id(&anchor_id),
            Err("invalid server locator_sig delegation signature")
        );

        // 2. Non-loopback http://, credentials in URL, whitespace/control chars, and locator_issued_at == 0 rejected even if signed.
        let admin_sk = SigningKey::from_bytes(&[1; 32]);
        for (bad_url, expected_err) in [
            (
                "http://evil.example/sync.php",
                "invalid server write_url locator",
            ),
            (
                "https://user:pass@s1.example/sync.php",
                "invalid server write_url locator",
            ),
            (
                "https://s1.example/sync.php?a=1 2",
                "invalid server write_url locator",
            ),
        ] {
            let mut bad = m1.clone();
            bad.servers[0].write_url = bad_url.into();
            let msg = crate::crypto::format_lock_delegate_message(
                &bad.servers[0].admin_pub,
                &bad.servers[0].lock_pub,
                &bad.servers[0].write_url,
                &bad.servers[0].read_url,
                bad.servers[0].locator_issued_at,
            );
            bad.servers[0].locator_sig = admin_sk.sign(msg.as_bytes()).to_bytes();
            assert_eq!(
                bad.validate(),
                Err(expected_err),
                "invalid locator URL must be rejected: {bad_url}"
            );
        }

        let mut zero_ts = m1.clone();
        zero_ts.servers[0].locator_issued_at = 0;
        let msg0 = crate::crypto::format_lock_delegate_message(
            &zero_ts.servers[0].admin_pub,
            &zero_ts.servers[0].lock_pub,
            &zero_ts.servers[0].write_url,
            &zero_ts.servers[0].read_url,
            0,
        );
        zero_ts.servers[0].locator_sig = admin_sk.sign(msg0.as_bytes()).to_bytes();
        assert_eq!(
            zero_ts.validate(),
            Err("server locator_issued_at must be positive")
        );
    }

    #[test]
    fn test_merge_same_revision_locators_handles_parallel_moves_and_rejects_stale_or_invalid() {
        let mut base = sample_manifest();
        let cand_s1_newer = {
            let mut c = base.clone();
            let admin_sk_1 = SigningKey::from_bytes(&[1; 32]);
            c.servers[0].write_url = "https://moved-1.example/sync.php".into();
            c.servers[0].locator_issued_at += 100;
            let msg = crate::crypto::format_lock_delegate_message(
                &c.servers[0].admin_pub,
                &c.servers[0].lock_pub,
                &c.servers[0].write_url,
                &c.servers[0].read_url,
                c.servers[0].locator_issued_at,
            );
            c.servers[0].locator_sig = admin_sk_1.sign(msg.as_bytes()).to_bytes();
            c
        };
        let cand_s2_newer = {
            let mut c = base.clone();
            let admin_sk_2 = SigningKey::from_bytes(&[2; 32]);
            c.servers[1].write_url = "https://moved-2.example/sync.php".into();
            c.servers[1].locator_issued_at += 50; // Note: smaller than S1's +100, yet newer for S2!
            let msg = crate::crypto::format_lock_delegate_message(
                &c.servers[1].admin_pub,
                &c.servers[1].lock_pub,
                &c.servers[1].write_url,
                &c.servers[1].read_url,
                c.servers[1].locator_issued_at,
            );
            c.servers[1].locator_sig = admin_sk_2.sign(msg.as_bytes()).to_bytes();
            c
        };

        assert!(base.merge_same_revision_locators(&cand_s1_newer).unwrap());
        assert_eq!(
            base.servers[0].write_url,
            "https://moved-1.example/sync.php"
        );

        // Merging cand_s2_newer must update S2 without clobbering S1 back to its older URL!
        assert!(base.merge_same_revision_locators(&cand_s2_newer).unwrap());
        assert_eq!(
            base.servers[0].write_url,
            "https://moved-1.example/sync.php"
        );
        assert_eq!(
            base.servers[1].write_url,
            "https://moved-2.example/sync.php"
        );

        // Re-merging older/identical locators returns Ok(false)
        assert!(!base.merge_same_revision_locators(&cand_s1_newer).unwrap());

        // Unsigned tampered candidate fails Err
        let mut bad = base.clone();
        bad.servers[0].write_url = "https://attacker.tld/sync.php".into();
        assert_eq!(
            base.merge_same_revision_locators(&bad),
            Err("invalid server locator_sig delegation signature")
        );

        // Identity or history (issued_at_ms / migration_chain) mismatch fails Err
        let mut wrong_identity = base.clone();
        wrong_identity.servers[0].nominated_by = NominatedBy::Cosigner(0);
        assert_eq!(
            base.merge_same_revision_locators(&wrong_identity),
            Err("candidate manifest does not match local manifest revision history")
        );
        let mut wrong_issued_at = base.clone();
        wrong_issued_at.issued_at_ms += 1_000;
        assert_eq!(
            base.merge_same_revision_locators(&wrong_issued_at),
            Err("candidate manifest does not match local manifest revision history")
        );
    }

    #[test]
    fn test_genesis_ticket_sign_and_verify() {
        let lock_sk = SigningKey::from_bytes(&[77; 32]);
        let lock_pub = lock_sk.verifying_key().to_bytes();
        let mut ticket = GenesisTicket {
            anchor_id: [0x42; 32],
            retain_until_quarter: encode_quarter(2031, 2).unwrap(),
            issued_at: 1_794_916_800,
            lock_pub,
            bound_root_slot: None,
            sig: [0; 64],
        };
        ticket.sig = lock_sk.sign(&ticket.digest()).to_bytes();
        assert!(ticket.verify());

        let mut forged = ticket.clone();
        forged.retain_until_quarter += 1;
        assert!(!forged.verify());

        let mut bound_forged = ticket.clone();
        bound_forged.bound_root_slot = Some([0x11; 32]);
        assert!(!bound_forged.verify());

        let json = serde_json::to_string(&ticket).unwrap();
        let decoded: GenesisTicket = serde_json::from_str(&json).unwrap();
        assert!(decoded.verify());

        // Bound ticket roundtrip and tampering checks
        let mut bound_ticket = GenesisTicket {
            anchor_id: [0x42; 32],
            retain_until_quarter: encode_quarter(2031, 2).unwrap(),
            issued_at: 1_794_916_800,
            lock_pub,
            bound_root_slot: Some([0x99; 32]),
            sig: [0; 64],
        };
        bound_ticket.sig = lock_sk.sign(&bound_ticket.digest()).to_bytes();
        assert!(bound_ticket.verify());

        let mut stripped = bound_ticket.clone();
        stripped.bound_root_slot = None;
        assert!(!stripped.verify());

        let mut swapped = bound_ticket.clone();
        swapped.bound_root_slot = Some([0x98; 32]);
        assert!(!swapped.verify());

        let mut zero_bound = bound_ticket.clone();
        zero_bound.bound_root_slot = Some([0u8; 32]);
        zero_bound.sig = lock_sk.sign(&zero_bound.digest()).to_bytes();
        assert!(!zero_bound.verify());

        let bound_json = serde_json::to_string(&bound_ticket).unwrap();
        let bound_decoded: GenesisTicket = serde_json::from_str(&bound_json).unwrap();
        assert_eq!(bound_decoded.bound_root_slot, Some([0x99; 32]));
        assert!(bound_decoded.verify());
    }
}
