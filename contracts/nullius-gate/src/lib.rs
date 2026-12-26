//! # NulliusGate
//!
//! Single atomic Soroban entrypoint (`verify_and_clear`) that:
//! 1. Verifies the UltraHonk proof via `NoirVerifier`
//! 2. Consumes the context-bound nullifier in `NullifierRegistry`
//! 3. Grants a TTL'd `ClearancePass` for `(consumer, caller)`
//!
//! Consumer contracts (DEX, stablecoin, RWA pool) simply call:
//! `nullius_gate.require_cleared(&caller, &env.current_contract_address());`

#![no_std]

use soroban_sdk::{
    contract, contractclient, contractimpl, contracttype, symbol_short,
    Address, Bytes, BytesN, Env, Symbol,
};

#[contracttype]
#[derive(Clone, Debug)]
pub struct PublicInputs {
    pub smt_root: BytesN<32>,
    pub issuer_root: BytesN<32>,
    pub nullifier: BytesN<32>,
    pub context: BytesN<32>,
    pub proof_expiry: u64,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerificationResult {
    Valid,
    InvalidProof,
    StaleSMTRoot,
    InvalidIssuerRoot,
    ExpiredProof,
    OraclePaused,
    IssuerRegistryPaused,
}

#[contractclient(name = "NoirVerifierClient")]
pub trait NoirVerifierInterface {
    fn verify_proof(env: Env, proof: Bytes, public_inputs: PublicInputs) -> VerificationResult;
}

#[contractclient(name = "NullifierRegistryClient")]
pub trait NullifierRegistryInterface {
    fn consume(env: Env, nullifier: BytesN<32>, consumer: Address);
}

// ── Constants ─────────────────────────────────────────────────────────────────

/// ~7 days at ~5s per ledger = 7 * 24 * 3600 / 5 = 120,960 ledgers
const MAX_CLEARANCE_TTL_LEDGERS: u32 = 120_960;

// ── Storage keys ─────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    VerifierAddress,
    NullifierRegistryAddress,
    Clearance(Address, Address),
}

// ── Types ─────────────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearancePass {
    pub consumer: Address,
    pub caller: Address,
    pub nullifier: BytesN<32>,
    pub granted_at: u64,
    pub cleared_until: u64,
}

// ── Events ────────────────────────────────────────────────────────────────────

const EVT_CLEARED: Symbol = symbol_short!("CLEARED");

// ── Contract ──────────────────────────────────────────────────────────────────

#[contract]
pub struct NulliusGate;

#[contractimpl]
impl NulliusGate {
    pub fn init(env: Env, admin: Address, verifier: Address, nullifier_registry: Address) {
        if env.storage().persistent().has(&DataKey::Admin) {
            panic!("already initialised");
        }
        env.storage().persistent().set(&DataKey::Admin, &admin);
        env.storage()
            .persistent()
            .set(&DataKey::VerifierAddress, &verifier);
        env.storage()
            .persistent()
            .set(&DataKey::NullifierRegistryAddress, &nullifier_registry);
    }

    /// Atomically verify a ZK sanctions clearance proof, consume its nullifier,
    /// and record a temporary `ClearancePass` for `(consumer, caller)`.
    ///
    /// Note: `NulliusGate` must be registered as an authorised consumer in
    /// `NullifierRegistry` so it can call `consume(..., current_contract_address)`.
    pub fn verify_and_clear(
        env: Env,
        caller: Address,
        consumer: Address,
        proof: Bytes,
        public_inputs: PublicInputs,
    ) -> ClearancePass {
        caller.require_auth();

        let verifier_addr: Address = env
            .storage()
            .persistent()
            .get(&DataKey::VerifierAddress)
            .expect("not initialised");
        let registry_addr: Address = env
            .storage()
            .persistent()
            .get(&DataKey::NullifierRegistryAddress)
            .expect("not initialised");

        let verifier = NoirVerifierClient::new(&env, &verifier_addr);
        let res = verifier.verify_proof(&proof, &public_inputs);
        if res != VerificationResult::Valid {
            panic!("nullius: proof verification failed");
        }

        let registry = NullifierRegistryClient::new(&env, &registry_addr);
        registry.consume(&public_inputs.nullifier, &env.current_contract_address());

        let now = env.ledger().timestamp();
        let pass = ClearancePass {
            consumer: consumer.clone(),
            caller: caller.clone(),
            nullifier: public_inputs.nullifier.clone(),
            granted_at: now,
            cleared_until: public_inputs.proof_expiry,
        };

        let key = DataKey::Clearance(consumer.clone(), caller.clone());
        let remaining_secs = public_inputs.proof_expiry.saturating_sub(now);
        let ttl_ledgers = ((remaining_secs / 5).min(MAX_CLEARANCE_TTL_LEDGERS as u64)).max(1) as u32;

        env.storage().temporary().set(&key, &pass);
        env.storage()
            .temporary()
            .extend_ttl(&key, ttl_ledgers, ttl_ledgers);

        env.events().publish((EVT_CLEARED, consumer, caller), pass.clone());
        pass
    }

    /// Returns true if `caller` holds a valid, unexpired clearance for `consumer`.
    pub fn is_cleared(env: Env, caller: Address, consumer: Address) -> bool {
        match env
            .storage()
            .temporary()
            .get::<DataKey, ClearancePass>(&DataKey::Clearance(consumer, caller))
        {
            None => false,
            Some(pass) => env.ledger().timestamp() <= pass.cleared_until,
        }
    }

    pub fn get_clearance(env: Env, caller: Address, consumer: Address) -> Option<ClearancePass> {
        env.storage()
            .temporary()
            .get(&DataKey::Clearance(consumer, caller))
    }

    /// One-line gate for consumer contracts.
    pub fn require_cleared(env: Env, caller: Address, consumer: Address) {
        if !Self::is_cleared(env, caller, consumer) {
            panic!("nullius: clearance required");
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use issuer_registry::{IssuerRegistry, IssuerRegistryClient};
    use noir_verifier::{NoirVerifier, NoirVerifierClient};
    use nullifier_registry::{NullifierRegistry, NullifierRegistryClient};
    use sanctions_oracle::{SanctionsOracle, SanctionsOracleClient};
    use soroban_sdk::{
        testutils::{Address as _, Ledger},
        Address, Bytes, BytesN, Env, Vec,
    };

    const SIMPLE_VK: &[u8] = include_bytes!("../../noir-verifier/tests/fixtures/simple_vk");

    fn b32(env: &Env, seed: u8) -> BytesN<32> {
        BytesN::from_array(env, &[seed; 32])
    }

    fn setup_gate(
        env: &Env,
    ) -> (
        NulliusGateClient<'_>,
        Address,
        BytesN<32>,
        BytesN<32>,
    ) {
        let admin = Address::generate(env);
        let s1 = Address::generate(env);
        let s2 = Address::generate(env);
        let s3 = Address::generate(env);

        let oracle_id = env.register(SanctionsOracle, ());
        let oracle = SanctionsOracleClient::new(env, &oracle_id);
        let mut signers = Vec::new(env);
        signers.push_back(s1);
        signers.push_back(s2);
        signers.push_back(s3);
        oracle.init(&admin, &signers);
        let smt_root = b32(env, 0xaa);
        oracle.update_root(&smt_root, &1u64, &signers);

        let issuer_id = env.register(IssuerRegistry, ());
        let issuers = IssuerRegistryClient::new(env, &issuer_id);
        issuers.init(&admin);
        let issuer_root = b32(env, 0x55);
        issuers.update_issuer_root(&issuer_root, &1u64);

        let verifier_id = env.register(NoirVerifier, ());
        let verifier = NoirVerifierClient::new(env, &verifier_id);
        verifier.init(
            &admin,
            &Bytes::from_slice(env, SIMPLE_VK),
            &oracle_id,
            &issuer_id,
        );

        let reg_id = env.register(NullifierRegistry, ());
        let reg = NullifierRegistryClient::new(env, &reg_id);
        reg.init(&admin);

        let gate_id = env.register(NulliusGate, ());
        let gate = NulliusGateClient::new(env, &gate_id);
        gate.init(&admin, &verifier_id, &reg_id);
        reg.register_consumer(&gate_id);

        let consumer = Address::generate(env);
        (gate, consumer, smt_root, issuer_root)
    }

    #[test]
    #[should_panic(expected = "nullius: clearance required")]
    fn test_require_cleared_panics_without_pass() {
        let env = Env::default();
        env.mock_all_auths();
        let (gate, consumer, _smt, _iss) = setup_gate(&env);
        let caller = Address::generate(&env);
        assert!(!gate.is_cleared(&caller, &consumer));
        gate.require_cleared(&caller, &consumer);
    }

    #[test]
    #[should_panic(expected = "nullius: proof verification failed")]
    fn test_verify_and_clear_rejects_invalid_proof() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|l| l.timestamp = 1_700_000_000);

        let (gate, consumer, smt_root, issuer_root) = setup_gate(&env);
        let caller = Address::generate(&env);
        let bad_proof = Bytes::from_slice(&env, &[0u8; 512]);
        let inputs = PublicInputs {
            smt_root,
            issuer_root,
            nullifier: b32(&env, 9),
            context: b32(&env, 8),
            proof_expiry: 1_700_100_000,
        };

        gate.verify_and_clear(&caller, &consumer, &bad_proof, &inputs);
    }
}
