//! # IssuerRegistry
//!
//! Tracks authorised Stellar SEP-12 anchors and their registered Grumpkin
//! Schnorr public keys, and publishes the depth-16 Merkle root (`issuer_root`)
//! verified inside the Nullius Noir circuit.

#![no_std]

use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short,
    Address, BytesN, Env, Symbol,
};

// ── Storage keys ─────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Paused,
    ApprovedAnchor(Address),
    Issuer(u64),
    CurrentRoot,
}

// ── Types ─────────────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerRecord {
    pub anchor: Address,
    pub pk_x: BytesN<32>,
    pub pk_y: BytesN<32>,
    pub active: bool,
    pub registered_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerRootRecord {
    pub root: BytesN<32>,
    pub version: u64,
    pub updated_at: u64,
}

// ── Events ────────────────────────────────────────────────────────────────────

const EVT_ANCHOR: Symbol = symbol_short!("ANCHOR");
const EVT_ISSUER_REG: Symbol = symbol_short!("ISSREG");
const EVT_ISSUER_REV: Symbol = symbol_short!("ISSREV");
const EVT_ROOT: Symbol = symbol_short!("ISSROOT");
const EVT_PAUSED: Symbol = symbol_short!("PAUSED");

// ── Contract ──────────────────────────────────────────────────────────────────

#[contract]
pub struct IssuerRegistry;

#[contractimpl]
impl IssuerRegistry {
    pub fn init(env: Env, admin: Address) {
        if env.storage().persistent().has(&DataKey::Admin) {
            panic!("already initialised");
        }
        env.storage().persistent().set(&DataKey::Admin, &admin);
        env.storage().persistent().set(&DataKey::Paused, &false);
    }

    pub fn approve_anchor(env: Env, anchor: Address) {
        Self::require_admin(&env);
        env.storage()
            .persistent()
            .set(&DataKey::ApprovedAnchor(anchor.clone()), &true);
        env.events().publish((EVT_ANCHOR, true), anchor);
    }

    pub fn revoke_anchor(env: Env, anchor: Address) {
        Self::require_admin(&env);
        env.storage()
            .persistent()
            .remove(&DataKey::ApprovedAnchor(anchor.clone()));
        env.events().publish((EVT_ANCHOR, false), anchor);
    }

    pub fn is_anchor_approved(env: Env, anchor: Address) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::ApprovedAnchor(anchor))
            .unwrap_or(false)
    }

    pub fn register_issuer_key(
        env: Env,
        issuer_id: u64,
        anchor: Address,
        pk_x: BytesN<32>,
        pk_y: BytesN<32>,
    ) -> IssuerRecord {
        Self::require_not_paused(&env);
        anchor.require_auth();

        if !Self::is_anchor_approved(env.clone(), anchor.clone()) {
            panic!("anchor is not approved");
        }

        if let Some(existing) = env
            .storage()
            .persistent()
            .get::<DataKey, IssuerRecord>(&DataKey::Issuer(issuer_id))
        {
            if existing.active {
                panic!("issuer_id already active");
            }
        }

        let record = IssuerRecord {
            anchor: anchor.clone(),
            pk_x,
            pk_y,
            active: true,
            registered_at: env.ledger().timestamp(),
        };
        env.storage()
            .persistent()
            .set(&DataKey::Issuer(issuer_id), &record);
        env.events().publish((EVT_ISSUER_REG, issuer_id), anchor);
        record
    }

    pub fn revoke_issuer_key(env: Env, issuer_id: u64, caller: Address) {
        caller.require_auth();
        let mut record: IssuerRecord = env
            .storage()
            .persistent()
            .get(&DataKey::Issuer(issuer_id))
            .expect("issuer not found");

        let admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::Admin)
            .expect("not initialised");

        if caller != admin && caller != record.anchor {
            panic!("unauthorised caller");
        }

        record.active = false;
        env.storage()
            .persistent()
            .set(&DataKey::Issuer(issuer_id), &record);
        env.events().publish((EVT_ISSUER_REV, issuer_id), caller);
    }

    pub fn update_issuer_root(env: Env, new_root: BytesN<32>, version: u64) -> IssuerRootRecord {
        Self::require_admin(&env);
        Self::require_not_paused(&env);

        if let Some(current) = env
            .storage()
            .persistent()
            .get::<DataKey, IssuerRootRecord>(&DataKey::CurrentRoot)
        {
            if version <= current.version {
                panic!("version must be strictly greater than current");
            }
        }

        let record = IssuerRootRecord {
            root: new_root,
            version,
            updated_at: env.ledger().timestamp(),
        };
        env.storage()
            .persistent()
            .set(&DataKey::CurrentRoot, &record);
        env.events().publish((EVT_ROOT,), record.clone());
        record
    }

    pub fn get_issuer_root(env: Env) -> BytesN<32> {
        let record: IssuerRootRecord = env
            .storage()
            .persistent()
            .get(&DataKey::CurrentRoot)
            .expect("no issuer root committed yet");
        record.root
    }

    pub fn get_issuer_root_info(env: Env) -> IssuerRootRecord {
        env.storage()
            .persistent()
            .get(&DataKey::CurrentRoot)
            .expect("no issuer root committed yet")
    }

    pub fn get_issuer(env: Env, issuer_id: u64) -> Option<IssuerRecord> {
        env.storage().persistent().get(&DataKey::Issuer(issuer_id))
    }

    pub fn pause(env: Env) {
        Self::require_admin(&env);
        env.storage().persistent().set(&DataKey::Paused, &true);
        env.events().publish((EVT_PAUSED,), true);
    }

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

    fn require_admin(env: &Env) {
        let admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::Admin)
            .expect("not initialised");
        admin.require_auth();
    }

    fn require_not_paused(env: &Env) {
        if Self::is_paused(env.clone()) {
            panic!("issuer registry is paused");
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{testutils::Address as _, Address, BytesN, Env};

    fn b32(env: &Env, seed: u8) -> BytesN<32> {
        BytesN::from_array(env, &[seed; 32])
    }

    #[test]
    fn test_anchor_and_issuer_lifecycle() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register(IssuerRegistry, ());
        let client = IssuerRegistryClient::new(&env, &cid);

        let admin = Address::generate(&env);
        let anchor = Address::generate(&env);
        client.init(&admin);

        assert!(!client.is_anchor_approved(&anchor));
        client.approve_anchor(&anchor);
        assert!(client.is_anchor_approved(&anchor));

        let rec = client.register_issuer_key(&1u64, &anchor, &b32(&env, 10), &b32(&env, 20));
        assert!(rec.active);
        assert_eq!(rec.anchor, anchor);

        let root_rec = client.update_issuer_root(&b32(&env, 0x77), &1u64);
        assert_eq!(root_rec.version, 1);
        assert_eq!(client.get_issuer_root(), b32(&env, 0x77));

        client.revoke_issuer_key(&1u64, &anchor);
        let revoked = client.get_issuer(&1u64).unwrap();
        assert!(!revoked.active);

        client.revoke_anchor(&anchor);
        assert!(!client.is_anchor_approved(&anchor));
    }

    #[test]
    #[should_panic(expected = "anchor is not approved")]
    fn test_unapproved_anchor_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register(IssuerRegistry, ());
        let client = IssuerRegistryClient::new(&env, &cid);
        let admin = Address::generate(&env);
        let anchor = Address::generate(&env);
        client.init(&admin);

        client.register_issuer_key(&1u64, &anchor, &b32(&env, 1), &b32(&env, 2));
    }

    #[test]
    #[should_panic(expected = "version must be strictly greater")]
    fn test_root_version_must_increase() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register(IssuerRegistry, ());
        let client = IssuerRegistryClient::new(&env, &cid);
        let admin = Address::generate(&env);
        client.init(&admin);

        client.update_issuer_root(&b32(&env, 1), &2u64);
        client.update_issuer_root(&b32(&env, 2), &2u64);
    }

    #[test]
    #[should_panic(expected = "issuer registry is paused")]
    fn test_pause_blocks_registration_and_root_updates() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register(IssuerRegistry, ());
        let client = IssuerRegistryClient::new(&env, &cid);
        let admin = Address::generate(&env);
        client.init(&admin);
        client.pause();
        assert!(client.is_paused());

        client.update_issuer_root(&b32(&env, 1), &1u64);
    }
}
