//! # NullifierRegistry
//!
//! Prevents ZK proof replay attacks by tracking consumed nullifiers.
//!
//! ## Why nullifiers are necessary
//!
//! A ZK non-membership proof proves that an identity is not in a sanctions
//! set at a specific root. Without nullifier tracking, the same proof could
//! be submitted to multiple consumer contracts (e.g. a DEX and a stablecoin
//! contract) or to the same contract multiple times.
//!
//! The nullifier is computed inside the ZK circuit as:
//!   `nullifier = Poseidon(nullifier_secret, context)`
//!   `context   = Poseidon(consumer_contract_address, week_number)`
//!
//! This binds each nullifier to exactly one consumer contract and one
//! calendar week. Nullifiers from different weeks or different contracts
//! are distinct, so a weekly refresh is a natural requirement.
//!
//! ## Storage TTL
//!
//! Nullifiers expire after `NULLIFIER_TTL_LEDGERS` (approximately 2 weeks
//! in Stellar's ~5 second ledger cadence). After expiry, the nullifier
//! can be garbage-collected and the same week's context nullifier cannot
//! be replayed because the week has ended and new proofs use a different
//! week_number in their context.
//!
//! ## Authorised consumers
//!
//! Only contracts registered as authorised consumers can call `consume()`.
//! This prevents arbitrary contracts from poisoning the registry with
//! fabricated nullifiers to block legitimate users.

#![no_std]

use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short,
    Address, BytesN, Env, Symbol,
};

// ── Constants ─────────────────────────────────────────────────────────────────

/// ~2 weeks at ~5s per ledger = 2 * 7 * 24 * 3600 / 5 = 241,920 ledgers
const NULLIFIER_TTL_LEDGERS: u32 = 241_920;

// ── Storage keys ─────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    AuthorisedConsumer(Address),
    Nullifier(BytesN<32>),
}

// ── Types ─────────────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone, Debug)]
pub struct NullifierRecord {
    /// The consumer contract that consumed this nullifier.
    pub consumer: Address,
    /// Ledger sequence number when it was consumed.
    pub consumed_at_ledger: u32,
    /// Unix timestamp when it was consumed.
    pub consumed_at_timestamp: u64,
}

// ── Events ────────────────────────────────────────────────────────────────────

const EVT_CONSUMED: Symbol = symbol_short!("CONSUMED");
const EVT_CONSUMER: Symbol = symbol_short!("CONSUMER");

// ── Contract ──────────────────────────────────────────────────────────────────

#[contract]
pub struct NullifierRegistry;

#[contractimpl]
impl NullifierRegistry {
    pub fn init(env: Env, admin: Address) {
        if env.storage().persistent().has(&DataKey::Admin) {
            panic!("already initialised");
        }
        env.storage().persistent().set(&DataKey::Admin, &admin);
    }

    /// Register a contract as an authorised nullifier consumer.
    /// Only the admin can call this.
    pub fn register_consumer(env: Env, consumer: Address) {
        Self::require_admin(&env);
        env.storage()
            .persistent()
            .set(&DataKey::AuthorisedConsumer(consumer.clone()), &true);
        env.events().publish((EVT_CONSUMER,), consumer);
    }

    /// Deregister a consumer. Only admin.
    pub fn deregister_consumer(env: Env, consumer: Address) {
        Self::require_admin(&env);
        env.storage()
            .persistent()
            .remove(&DataKey::AuthorisedConsumer(consumer));
    }

    /// Check if a nullifier has already been consumed.
    ///
    /// Returns false if not consumed or if the TTL has expired (storage removed).
    pub fn is_consumed(env: Env, nullifier: BytesN<32>) -> bool {
        env.storage()
            .temporary()
            .has(&DataKey::Nullifier(nullifier))
    }

    /// Mark a nullifier as consumed.
    ///
    /// Must be called by an authorised consumer contract immediately after
    /// `NoirVerifier.verify_proof()` returns `Valid`.
    ///
    /// Uses **temporary storage** (not persistent) so nullifiers are
    /// automatically garbage-collected after `NULLIFIER_TTL_LEDGERS`.
    pub fn consume(env: Env, nullifier: BytesN<32>, consumer: Address) -> NullifierRecord {
        consumer.require_auth();

        // Verify caller is a registered consumer
        if !env
            .storage()
            .persistent()
            .has(&DataKey::AuthorisedConsumer(consumer.clone()))
        {
            panic!("caller is not a registered consumer");
        }

        // Check nullifier is not already consumed
        if env
            .storage()
            .temporary()
            .has(&DataKey::Nullifier(nullifier.clone()))
        {
            panic!("nullifier already consumed");
        }

        let record = NullifierRecord {
            consumer: consumer.clone(),
            consumed_at_ledger: env.ledger().sequence(),
            consumed_at_timestamp: env.ledger().timestamp(),
        };

        // Store with TTL — temporary storage expires automatically
        env.storage().temporary().set(&DataKey::Nullifier(nullifier.clone()), &record);
        env.storage()
            .temporary()
            .extend_ttl(&DataKey::Nullifier(nullifier.clone()), NULLIFIER_TTL_LEDGERS, NULLIFIER_TTL_LEDGERS);

        env.events()
            .publish((EVT_CONSUMED, nullifier), record.clone());
        record
    }

    /// Get the record for a consumed nullifier (for audit purposes).
    pub fn get_record(env: Env, nullifier: BytesN<32>) -> Option<NullifierRecord> {
        env.storage()
            .temporary()
            .get(&DataKey::Nullifier(nullifier))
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
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{testutils::Address as _, Address, BytesN, Env};

    fn nul(env: &Env, seed: u8) -> BytesN<32> {
        BytesN::from_array(env, &[seed; 32])
    }

    #[test]
    fn test_consume_and_check() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, NullifierRegistry);
        let client = NullifierRegistryClient::new(&env, &cid);
        let admin = Address::generate(&env);
        client.init(&admin);

        let consumer = Address::generate(&env);
        client.register_consumer(&consumer);

        let nullifier = nul(&env, 1);
        assert!(!client.is_consumed(&nullifier));

        client.consume(&nullifier, &consumer);
        assert!(client.is_consumed(&nullifier));
    }

    #[test]
    #[should_panic(expected = "nullifier already consumed")]
    fn test_double_consume_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, NullifierRegistry);
        let client = NullifierRegistryClient::new(&env, &cid);
        let admin = Address::generate(&env);
        client.init(&admin);

        let consumer = Address::generate(&env);
        client.register_consumer(&consumer);

        let nullifier = nul(&env, 2);
        client.consume(&nullifier, &consumer);
        client.consume(&nullifier, &consumer); // must panic
    }

    #[test]
    #[should_panic(expected = "caller is not a registered consumer")]
    fn test_unregistered_consumer_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, NullifierRegistry);
        let client = NullifierRegistryClient::new(&env, &cid);
        let admin = Address::generate(&env);
        client.init(&admin);

        let unknown = Address::generate(&env);
        client.consume(&nul(&env, 3), &unknown); // not registered
    }

    #[test]
    fn test_consumer_registration_and_deregistration() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register_contract(None, NullifierRegistry);
        let client = NullifierRegistryClient::new(&env, &cid);
        let admin = Address::generate(&env);
        client.init(&admin);

        let consumer = Address::generate(&env);
        client.register_consumer(&consumer);
        client.deregister_consumer(&consumer);
    }

    #[test]
    #[should_panic(expected = "caller is not a registered consumer")]
    fn test_deregistered_consumer_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register(NullifierRegistry, ());
        let client = NullifierRegistryClient::new(&env, &cid);
        let admin = Address::generate(&env);
        client.init(&admin);

        let consumer = Address::generate(&env);
        client.register_consumer(&consumer);
        client.deregister_consumer(&consumer);

        client.consume(&nul(&env, 4), &consumer);
    }

    #[test]
    fn test_get_record_returns_consumption_metadata() {
        let env = Env::default();
        env.mock_all_auths();

        let cid = env.register(NullifierRegistry, ());
        let client = NullifierRegistryClient::new(&env, &cid);
        let admin = Address::generate(&env);
        client.init(&admin);

        let consumer = Address::generate(&env);
        client.register_consumer(&consumer);

        let nullifier = nul(&env, 5);
        assert!(client.get_record(&nullifier).is_none());

        let record = client.consume(&nullifier, &consumer);
        let fetched = client.get_record(&nullifier).expect("record should exist");
        assert_eq!(fetched.consumer, consumer);
        assert_eq!(fetched.consumed_at_ledger, record.consumed_at_ledger);
        assert_eq!(fetched.consumed_at_timestamp, record.consumed_at_timestamp);
    }
}
