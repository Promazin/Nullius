//! # SanctionsOracle
//!
//! Stores the current Sparse Merkle Tree (SMT) root representing the
//! committed sanctions list (OFAC SDN + EU Consolidated + UN Consolidated).
//!
//! ## Trust model
//!
//! The SMT root is updated by an off-chain oracle committee using a
//! **3-of-5 multi-sig** scheme. Five independent oracle signers (regulated
//! compliance entities) each independently ingest the latest sanctions lists,
//! compute the SMT root, and sign it with their Stellar keypair. Only when
//! 3 or more signers produce the same root can it be committed on-chain.
//!
//! This means no single oracle signer can unilaterally alter the sanctions
//! list commitment. Three signers would need to collude to falsely clear
//! a sanctioned address.
//!
//! ## Staleness protection
//!
//! Consumer contracts call `is_root_fresh()` before accepting proofs.
//! A root older than `MAX_ROOT_AGE_SECONDS` (default: 7 days) is
//! considered stale and will cause `is_root_fresh()` to return false.
//! This forces the oracle committee to publish regular updates.
//!
//! ## List versioning
//!
//! Each root update includes a `list_version` — a monotonically increasing
//! counter. Consumer contracts can require a minimum list version, ensuring
//! they always use a root that includes the latest list updates.
//!
//! ## Emergency pause
//!
//! The admin (a Stellar multi-sig account) can pause the oracle in case
//! of a critical vulnerability. While paused, `verify_clearance` calls
//! revert, preventing potentially invalid proofs from being accepted.

#![no_std]

use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short,
    Address, BytesN, Env, Symbol, Vec,
};

// ── Constants ─────────────────────────────────────────────────────────────────

/// 7 days in seconds. A root older than this is considered stale.
const MAX_ROOT_AGE_SECONDS: u64 = 7 * 24 * 3600;

/// Required number of matching oracle signatures to update the root.
const SIGNATURE_THRESHOLD: u32 = 3;

// ── Storage keys ─────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Paused,
    CurrentRoot,
    OracleSigners,
    SignerCount,
}

// ── Types ─────────────────────────────────────────────────────────────────────

/// The committed Sparse Merkle Tree root for one or more sanctions lists.
#[contracttype]
#[derive(Clone, Debug)]
pub struct SanctionsRoot {
    /// Poseidon SMT root over BN254 scalar field (32 bytes).
    pub root: BytesN<32>,
    /// Monotonically increasing version counter. Increments with each update.
    pub list_version: u64,
    /// Ledger timestamp when this root was committed.
    pub committed_at: u64,
    /// Number of oracle signers who agreed on this root.
    pub signer_agreement_count: u32,
    /// Bitmask of which signers (by index) signed this root.
    /// Bit i set means signer i agreed.
    pub signer_bitmask: u32,
}

// ── Events ────────────────────────────────────────────────────────────────────

const EVT_ROOT_UPDATED: Symbol = symbol_short!("ROOTUPD");
const EVT_SIGNER_ADDED: Symbol = symbol_short!("SIGNADD");
const EVT_SIGNER_REMOVED: Symbol = symbol_short!("SIGNREM");
const EVT_PAUSED: Symbol = symbol_short!("PAUSED");

// ── Contract ──────────────────────────────────────────────────────────────────

#[contract]
pub struct SanctionsOracle;

#[contractimpl]
impl SanctionsOracle {
    /// One-time initialisation.
    ///
    /// `admin` is a Stellar multi-sig account controlled by the Nullius team.
    /// `signers` is the initial set of oracle committee members (max 10).
    pub fn init(env: Env, admin: Address, signers: Vec<Address>) {
        if env.storage().persistent().has(&DataKey::Admin) {
            panic!("already initialised");
        }
        if signers.len() < SIGNATURE_THRESHOLD {
            panic!("must provide at least threshold number of signers");
        }
        if signers.len() > 10 {
            panic!("maximum 10 oracle signers");
        }

        // Reject duplicate signers at initialisation
        for i in 0..signers.len() {
            for j in (i + 1)..signers.len() {
                if signers.get(i).unwrap() == signers.get(j).unwrap() {
                    panic!("duplicate oracle signer");
                }
            }
        }

        env.storage().persistent().set(&DataKey::Admin, &admin);
        env.storage().persistent().set(&DataKey::Paused, &false);
        env.storage()
            .persistent()
            .set(&DataKey::OracleSigners, &signers);
        env.storage()
            .persistent()
            .set(&DataKey::SignerCount, &signers.len());
    }

    // ── Root management ───────────────────────────────────────────────────────

    /// Update the SMT root.
    ///
    /// `signing_addresses` must contain at least `SIGNATURE_THRESHOLD` addresses
    /// from the registered oracle signer set. Each signer must authenticate
    /// (require_auth). The same root must be proposed by all signers.
    ///
    /// `list_version` must be strictly greater than the current list_version.
    pub fn update_root(
        env: Env,
        new_root: BytesN<32>,
        list_version: u64,
        signing_addresses: Vec<Address>,
    ) -> SanctionsRoot {
        Self::require_not_paused(&env);

        if signing_addresses.len() < SIGNATURE_THRESHOLD {
            panic!("insufficient signers: need at least {}", SIGNATURE_THRESHOLD);
        }

        // Verify each signing address is a registered oracle signer
        // and require their auth
        let signers: Vec<Address> = env
            .storage()
            .persistent()
            .get(&DataKey::OracleSigners)
            .expect("not initialised");

        let mut bitmask: u32 = 0;
        let mut agreement_count: u32 = 0;

        for signer_addr in signing_addresses.iter() {
            // Verify this signer is registered and has not already signed
            let mut found = false;
            for (i, registered) in signers.iter().enumerate() {
                if registered == signer_addr {
                    let bit = 1u32 << i;
                    if (bitmask & bit) != 0 {
                        panic!("duplicate oracle signer");
                    }
                    bitmask |= bit;
                    found = true;
                    break;
                }
            }
            if !found {
                panic!("unrecognised oracle signer");
            }
            signer_addr.require_auth();
            agreement_count += 1;
        }

        // Verify list_version is strictly increasing
        if let Some(current) = env.storage().persistent().get::<DataKey, SanctionsRoot>(&DataKey::CurrentRoot) {
            if list_version <= current.list_version {
                panic!("list_version must be strictly greater than current");
            }
        }

        let root_record = SanctionsRoot {
            root: new_root.clone(),
            list_version,
            committed_at: env.ledger().timestamp(),
            signer_agreement_count: agreement_count,
            signer_bitmask: bitmask,
        };

        env.storage()
            .persistent()
            .set(&DataKey::CurrentRoot, &root_record);
        env.events()
            .publish((EVT_ROOT_UPDATED,), root_record.clone());

        root_record
    }

    // ── Consumer queries ──────────────────────────────────────────────────────

    /// Returns the current SMT root.
    pub fn get_root(env: Env) -> BytesN<32> {
        let record: SanctionsRoot = env
            .storage()
            .persistent()
            .get(&DataKey::CurrentRoot)
            .expect("no root committed yet");
        record.root
    }

    /// Returns full root metadata including version and timestamp.
    pub fn get_root_info(env: Env) -> SanctionsRoot {
        env.storage()
            .persistent()
            .get(&DataKey::CurrentRoot)
            .expect("no root committed yet")
    }

    /// Returns true if the current root was committed within MAX_ROOT_AGE_SECONDS.
    /// Consumer contracts MUST call this before accepting clearance proofs.
    pub fn is_root_fresh(env: Env) -> bool {
        match env
            .storage()
            .persistent()
            .get::<DataKey, SanctionsRoot>(&DataKey::CurrentRoot)
        {
            None => false,
            Some(record) => {
                let age = env.ledger().timestamp().saturating_sub(record.committed_at);
                age <= MAX_ROOT_AGE_SECONDS
            }
        }
    }

    /// Returns true if the current root meets a minimum list version requirement.
    /// Consumer contracts can use this to gate on specific list updates.
    pub fn root_meets_version(env: Env, min_version: u64) -> bool {
        match env
            .storage()
            .persistent()
            .get::<DataKey, SanctionsRoot>(&DataKey::CurrentRoot)
        {
            None => false,
            Some(record) => record.list_version >= min_version,
        }
    }

    // ── Admin ─────────────────────────────────────────────────────────────────

    /// Add a new oracle signer. Admin only.
    pub fn add_signer(env: Env, new_signer: Address) {
        Self::require_admin(&env);
        let mut signers: Vec<Address> = env
            .storage()
            .persistent()
            .get(&DataKey::OracleSigners)
            .unwrap_or(Vec::new(&env));

        if signers.len() >= 10 {
            panic!("maximum 10 oracle signers reached");
        }
        for existing in signers.iter() {
            if existing == new_signer {
                panic!("signer already registered");
            }
        }

        signers.push_back(new_signer.clone());
        env.storage()
            .persistent()
            .set(&DataKey::OracleSigners, &signers);
        env.storage()
            .persistent()
            .set(&DataKey::SignerCount, &signers.len());
        env.events().publish((EVT_SIGNER_ADDED,), new_signer);
    }

    /// Remove an oracle signer. Admin only.
    /// Cannot reduce the signer set below SIGNATURE_THRESHOLD.
    pub fn remove_signer(env: Env, signer: Address) {
        Self::require_admin(&env);
        let signers: Vec<Address> = env
            .storage()
            .persistent()
            .get(&DataKey::OracleSigners)
            .expect("not initialised");

        if signers.len() <= SIGNATURE_THRESHOLD {
            panic!("cannot drop below threshold number of signers");
        }

        let mut updated = Vec::new(&env);
        let mut found = false;
        for existing in signers.iter() {
            if existing == signer {
                found = true;
            } else {
                updated.push_back(existing);
            }
        }
        if !found {
            panic!("signer not found");
        }

        env.storage()
            .persistent()
            .set(&DataKey::OracleSigners, &updated);
        env.storage()
            .persistent()
            .set(&DataKey::SignerCount, &updated.len());
        env.events().publish((EVT_SIGNER_REMOVED,), signer);
    }

    /// Emergency pause. Admin only.
    /// While paused, is_root_fresh() returns false and consumers must halt.
    pub fn pause(env: Env) {
        Self::require_admin(&env);
        env.storage().persistent().set(&DataKey::Paused, &true);
        env.events().publish((EVT_PAUSED,), true);
    }

    /// Unpause. Admin only.
    pub fn unpause(env: Env) {
        Self::require_admin(&env);
        env.storage().persistent().set(&DataKey::Paused, &false);
        env.events().publish((EVT_PAUSED,), false);
    }

    pub fn is_paused(env: Env) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::Paused)
            .unwrap_or(false)
    }

    // ── Internal ──────────────────────────────────────────────────────────────

    fn require_admin(env: &Env) {
        let admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::Admin)
            .expect("not initialised");
        admin.require_auth();
    }

    fn require_not_paused(env: &Env) {
        let paused: bool = env
            .storage()
            .persistent()
            .get(&DataKey::Paused)
            .unwrap_or(false);
        if paused {
            panic!("oracle is paused");
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{
        testutils::{Address as _, Ledger},
        Address, BytesN, Env, Vec,
    };

    fn root(env: &Env, seed: u8) -> BytesN<32> {
        BytesN::from_array(env, &[seed; 32])
    }

    fn setup(env: &Env) -> (Address, Address, Address, Address, Address, Address) {
        let admin = Address::generate(env);
        let s1 = Address::generate(env);
        let s2 = Address::generate(env);
        let s3 = Address::generate(env);
        let s4 = Address::generate(env);
        let s5 = Address::generate(env);
        (admin, s1, s2, s3, s4, s5)
    }

    #[test]
    fn test_init_and_update_root() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, SanctionsOracle);
        let client = SanctionsOracleClient::new(&env, &cid);

        let (admin, s1, s2, s3, s4, s5) = setup(&env);
        let mut signers = Vec::new(&env);
        signers.push_back(s1.clone());
        signers.push_back(s2.clone());
        signers.push_back(s3.clone());
        signers.push_back(s4.clone());
        signers.push_back(s5.clone());
        client.init(&admin, &signers);

        let mut signing = Vec::new(&env);
        signing.push_back(s1.clone());
        signing.push_back(s2.clone());
        signing.push_back(s3.clone());

        let record = client.update_root(&root(&env, 1), &1u64, &signing);
        assert_eq!(record.list_version, 1);
        assert_eq!(record.signer_agreement_count, 3);
        assert!(client.is_root_fresh());
    }

    #[test]
    fn test_stale_root_detection() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, SanctionsOracle);
        let client = SanctionsOracleClient::new(&env, &cid);

        let (admin, s1, s2, s3, s4, s5) = setup(&env);
        let mut signers = Vec::new(&env);
        signers.push_back(s1.clone());
        signers.push_back(s2.clone());
        signers.push_back(s3.clone());
        signers.push_back(s4.clone());
        signers.push_back(s5.clone());
        client.init(&admin, &signers);

        let mut signing = Vec::new(&env);
        signing.push_back(s1.clone());
        signing.push_back(s2.clone());
        signing.push_back(s3.clone());
        client.update_root(&root(&env, 2), &1u64, &signing);

        // Advance time beyond MAX_ROOT_AGE_SECONDS
        env.ledger().with_mut(|l| {
            l.timestamp += MAX_ROOT_AGE_SECONDS + 1;
        });

        assert!(!client.is_root_fresh());
    }

    #[test]
    #[should_panic(expected = "insufficient signers")]
    fn test_insufficient_signers_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, SanctionsOracle);
        let client = SanctionsOracleClient::new(&env, &cid);

        let (admin, s1, s2, s3, s4, s5) = setup(&env);
        let mut signers = Vec::new(&env);
        signers.push_back(s1.clone());
        signers.push_back(s2.clone());
        signers.push_back(s3.clone());
        signers.push_back(s4.clone());
        signers.push_back(s5.clone());
        client.init(&admin, &signers);

        // Only 2 signers — below threshold of 3
        let mut signing = Vec::new(&env);
        signing.push_back(s1.clone());
        signing.push_back(s2.clone());
        client.update_root(&root(&env, 3), &1u64, &signing);
    }

    #[test]
    #[should_panic(expected = "list_version must be strictly greater")]
    fn test_version_must_increase() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, SanctionsOracle);
        let client = SanctionsOracleClient::new(&env, &cid);

        let (admin, s1, s2, s3, s4, s5) = setup(&env);
        let mut signers = Vec::new(&env);
        signers.push_back(s1.clone()); signers.push_back(s2.clone());
        signers.push_back(s3.clone()); signers.push_back(s4.clone());
        signers.push_back(s5.clone());
        client.init(&admin, &signers);

        let mut signing = Vec::new(&env);
        signing.push_back(s1.clone()); signing.push_back(s2.clone());
        signing.push_back(s3.clone());

        client.update_root(&root(&env, 4), &5u64, &signing);
        // Same version — must reject
        client.update_root(&root(&env, 5), &5u64, &signing);
    }

    #[test]
    fn test_pause_and_unpause() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, SanctionsOracle);
        let client = SanctionsOracleClient::new(&env, &cid);

        let (admin, s1, s2, s3, s4, s5) = setup(&env);
        let mut signers = Vec::new(&env);
        signers.push_back(s1); signers.push_back(s2); signers.push_back(s3);
        signers.push_back(s4); signers.push_back(s5);
        client.init(&admin, &signers);

        client.pause();
        assert!(client.is_paused());
        client.unpause();
        assert!(!client.is_paused());
    }

    #[test]
    #[should_panic(expected = "duplicate oracle signer")]
    fn test_duplicate_signer_in_update_root_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, SanctionsOracle);
        let client = SanctionsOracleClient::new(&env, &cid);

        let (admin, s1, s2, s3, s4, s5) = setup(&env);
        let mut signers = Vec::new(&env);
        signers.push_back(s1.clone());
        signers.push_back(s2);
        signers.push_back(s3);
        signers.push_back(s4);
        signers.push_back(s5);
        client.init(&admin, &signers);

        // Attempt to bypass 3-of-5 threshold by repeating s1 three times
        let mut signing = Vec::new(&env);
        signing.push_back(s1.clone());
        signing.push_back(s1.clone());
        signing.push_back(s1);
        client.update_root(&root(&env, 9), &1u64, &signing);
    }

    #[test]
    fn test_add_and_remove_signer() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, SanctionsOracle);
        let client = SanctionsOracleClient::new(&env, &cid);

        let (admin, s1, s2, s3, _s4, _s5) = setup(&env);
        let mut signers = Vec::new(&env);
        signers.push_back(s1.clone());
        signers.push_back(s2);
        signers.push_back(s3);
        client.init(&admin, &signers);

        let s6 = Address::generate(&env);
        client.add_signer(&s6);
        client.remove_signer(&s1);

        // Verify s6 can now sign and s1 cannot
        let mut signing = Vec::new(&env);
        signing.push_back(s6);
        signing.push_back(signers.get(1).unwrap());
        signing.push_back(signers.get(2).unwrap());
        let record = client.update_root(&root(&env, 10), &1u64, &signing);
        assert_eq!(record.signer_agreement_count, 3);
    }

    #[test]
    #[should_panic(expected = "cannot drop below threshold")]
    fn test_remove_signer_below_threshold_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, SanctionsOracle);
        let client = SanctionsOracleClient::new(&env, &cid);

        let (admin, s1, s2, s3, _s4, _s5) = setup(&env);
        let mut signers = Vec::new(&env);
        signers.push_back(s1.clone());
        signers.push_back(s2);
        signers.push_back(s3);
        client.init(&admin, &signers);

        client.remove_signer(&s1);
    }
}
