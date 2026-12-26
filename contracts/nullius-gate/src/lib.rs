//! # NulliusGate
//!
//! Single atomic Soroban entrypoint (`verify_and_clear` / `verify_and_clear_agent`) that:
//! 1. Verifies `public_inputs.context` on-chain using Soroban's native BN254 Poseidon2 host fn
//! 2. Verifies the UltraHonk ZK proof via `NoirVerifier`
//! 3. Consumes the context-bound nullifier in `NullifierRegistry`
//! 4. Grants a TTL'd `ClearancePass` for `(consumer, caller_or_agent)`

#![no_std]

mod poseidon2;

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
    fn consume(env: Env, nullifier: BytesN<32>, consumer: Address) -> soroban_sdk::Val;
}

// ── Constants ─────────────────────────────────────────────────────────────────

/// ~7 days at ~5s per ledger = 7 * 24 * 3600 / 5 = 120,960 ledgers
const MAX_CLEARANCE_TTL_LEDGERS: u32 = 120_960;
const WEEK_SECONDS: u64 = 7 * 24 * 3600;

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
    pub is_delegated_agent: bool,
}

// ── Events ────────────────────────────────────────────────────────────────────

const EVT_CLEARED: Symbol = symbol_short!("CLEARED");
const EVT_AGENT_CLEARED: Symbol = symbol_short!("AGTCLEAR");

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

    pub fn expected_context(env: Env, consumer: Address, caller: Address) -> BytesN<32> {
        let week = env.ledger().timestamp() / WEEK_SECONDS;
        poseidon2::compute_context(&env, &consumer, &caller, week)
    }

    pub fn expected_agent_context(env: Env, consumer: Address, agent: Address) -> BytesN<32> {
        let week = env.ledger().timestamp() / WEEK_SECONDS;
        poseidon2::compute_agent_context(&env, &consumer, &agent, week)
    }

    /// Atomically verify a ZK sanctions clearance proof for `caller`, enforce
    /// on-chain context binding, consume its nullifier, and record a `ClearancePass`.
    pub fn verify_and_clear(
        env: Env,
        caller: Address,
        consumer: Address,
        proof: Bytes,
        public_inputs: PublicInputs,
    ) -> ClearancePass {
        caller.require_auth();

        let expected = Self::expected_context(env.clone(), consumer.clone(), caller.clone());
        if public_inputs.context != expected {
            panic!("nullius: context mismatch");
        }

        Self::execute_clear(&env, caller, consumer, proof, public_inputs, false)
    }

    /// Delegated clearance for AI agent wallets (`x402` / `MPP`):
    /// A KYC'd human principal generates a proof scoped to `(consumer, agent, week)`
    /// and any `submitter` (relayer, Smart Account, or agent) can submit it on-chain
    /// without linking the principal's wallet address.
    pub fn verify_and_clear_agent(
        env: Env,
        submitter: Address,
        agent: Address,
        consumer: Address,
        proof: Bytes,
        public_inputs: PublicInputs,
    ) -> ClearancePass {
        submitter.require_auth();

        let expected = Self::expected_agent_context(env.clone(), consumer.clone(), agent.clone());
        if public_inputs.context != expected {
            panic!("nullius: agent context mismatch");
        }

        Self::execute_clear(&env, agent, consumer, proof, public_inputs, true)
    }

    fn execute_clear(
        env: &Env,
        subject: Address,
        consumer: Address,
        proof: Bytes,
        public_inputs: PublicInputs,
        is_delegated_agent: bool,
    ) -> ClearancePass {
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

        let verifier = NoirVerifierClient::new(env, &verifier_addr);
        let res = verifier.verify_proof(&proof, &public_inputs);
        if res != VerificationResult::Valid {
            panic!("nullius: proof verification failed");
        }

        let registry = NullifierRegistryClient::new(env, &registry_addr);
        registry.consume(&public_inputs.nullifier, &env.current_contract_address());

        let now = env.ledger().timestamp();
        let pass = ClearancePass {
            consumer: consumer.clone(),
            caller: subject.clone(),
            nullifier: public_inputs.nullifier.clone(),
            granted_at: now,
            cleared_until: public_inputs.proof_expiry,
            is_delegated_agent,
        };

        let key = DataKey::Clearance(consumer.clone(), subject.clone());
        let remaining_secs = public_inputs.proof_expiry.saturating_sub(now);
        let ttl_ledgers = ((remaining_secs / 5).min(MAX_CLEARANCE_TTL_LEDGERS as u64)).max(1) as u32;

        env.storage().temporary().set(&key, &pass);
        env.storage()
            .temporary()
            .extend_ttl(&key, ttl_ledgers, ttl_ledgers);

        let evt = if is_delegated_agent { EVT_AGENT_CLEARED } else { EVT_CLEARED };
        env.events().publish((evt, consumer, subject), pass.clone());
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

    /// Returns true if `caller` holds a valid clearance granted via `verify_and_clear_agent`.
    pub fn is_delegated_agent(env: Env, caller: Address, consumer: Address) -> bool {
        match env
            .storage()
            .temporary()
            .get::<DataKey, ClearancePass>(&DataKey::Clearance(consumer, caller))
        {
            None => false,
            Some(pass) => pass.is_delegated_agent && env.ledger().timestamp() <= pass.cleared_until,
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
        Address, Bytes, BytesN, Env, Vec, U256,
    };

    const SIMPLE_VK: &[u8] = include_bytes!("../../noir-verifier/tests/fixtures/simple_vk");

    fn b32(env: &Env, seed: u8) -> BytesN<32> {
        BytesN::from_array(env, &[seed; 32])
    }

    #[contract]
    pub struct MockAlwaysValidVerifier;

    #[contractimpl]
    impl MockAlwaysValidVerifier {
        pub fn verify_proof(
            _env: Env,
            _proof: Bytes,
            _public_inputs: PublicInputs,
        ) -> VerificationResult {
            VerificationResult::Valid
        }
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
    fn test_soroban_host_poseidon2_matches_noir_go_ts_golden_vectors() {
        let env = Env::default();

        let h00 = poseidon2::poseidon2_hash(
            &env,
            &[U256::from_u32(&env, 0), U256::from_u32(&env, 0)],
        );
        let want00 = U256::from_be_bytes(
            &env,
            &Bytes::from_slice(
                &env,
                &[
                    0x0b, 0x63, 0xa5, 0x37, 0x87, 0x02, 0x1a, 0x4a, 0x96, 0x2a, 0x45, 0x2c, 0x29, 0x21, 0xb3, 0x66,
                    0x3a, 0xff, 0x1f, 0xfd, 0x8d, 0x55, 0x10, 0x54, 0x0f, 0x8e, 0x65, 0x9e, 0x78, 0x29, 0x56, 0xf1,
                ],
            ),
        );
        assert_eq!(h00, want00);

        let h12 = poseidon2::poseidon2_hash(
            &env,
            &[U256::from_u32(&env, 1), U256::from_u32(&env, 2)],
        );
        let want12 = U256::from_be_bytes(
            &env,
            &Bytes::from_slice(
                &env,
                &[
                    0x03, 0x86, 0x82, 0xaa, 0x1c, 0xb5, 0xae, 0x4e, 0x0a, 0x3f, 0x13, 0xda, 0x43, 0x2a, 0x95, 0xc7,
                    0x7c, 0x5c, 0x11, 0x1f, 0x6f, 0x03, 0x0f, 0xaf, 0x9c, 0xad, 0x64, 0x1c, 0xe1, 0xed, 0x73, 0x83,
                ],
            ),
        );
        assert_eq!(h12, want12);

        let h5 = poseidon2::poseidon2_hash(
            &env,
            &[
                U256::from_u32(&env, 1),
                U256::from_u32(&env, 2),
                U256::from_u32(&env, 3),
                U256::from_u32(&env, 4),
                U256::from_u32(&env, 5),
            ],
        );
        let want5 = U256::from_be_bytes(
            &env,
            &Bytes::from_slice(
                &env,
                &[
                    0x22, 0x47, 0xbe, 0x70, 0x14, 0xa5, 0x4d, 0x17, 0x34, 0x2a, 0x7e, 0xf6, 0x77, 0xf5, 0x8d, 0x28,
                    0x87, 0x77, 0x80, 0xd2, 0x03, 0x86, 0x03, 0x96, 0x96, 0x7f, 0x5d, 0x0a, 0x18, 0xd2, 0x59, 0xdb,
                ],
            ),
        );
        assert_eq!(h5, want5);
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
    #[should_panic(expected = "nullius: context mismatch")]
    fn test_verify_and_clear_rejects_context_mismatch() {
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
            context: b32(&env, 8), // wrong context
            proof_expiry: 1_700_100_000,
        };

        gate.verify_and_clear(&caller, &consumer, &bad_proof, &inputs);
    }

    #[test]
    #[should_panic(expected = "nullius: agent context mismatch")]
    fn test_verify_and_clear_agent_rejects_context_mismatch() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|l| l.timestamp = 1_700_000_000);

        let (gate, consumer, smt_root, issuer_root) = setup_gate(&env);
        let submitter = Address::generate(&env);
        let agent = Address::generate(&env);
        let bad_proof = Bytes::from_slice(&env, &[0u8; 512]);
        // Supplying human context instead of agent context must fail
        let human_ctx = gate.expected_context(&consumer, &agent);
        let inputs = PublicInputs {
            smt_root,
            issuer_root,
            nullifier: b32(&env, 9),
            context: human_ctx,
            proof_expiry: 1_700_100_000,
        };

        gate.verify_and_clear_agent(&submitter, &agent, &consumer, &bad_proof, &inputs);
    }

    #[test]
    #[should_panic(expected = "nullius: proof verification failed")]
    fn test_verify_and_clear_rejects_invalid_proof_with_valid_context() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|l| l.timestamp = 1_700_000_000);

        let (gate, consumer, smt_root, issuer_root) = setup_gate(&env);
        let caller = Address::generate(&env);
        let bad_proof = Bytes::from_slice(&env, &[0u8; 512]);
        let ctx = gate.expected_context(&consumer, &caller);
        let inputs = PublicInputs {
            smt_root,
            issuer_root,
            nullifier: b32(&env, 9),
            context: ctx,
            proof_expiry: 1_700_100_000,
        };

        gate.verify_and_clear(&caller, &consumer, &bad_proof, &inputs);
    }

    #[test]
    fn test_verify_and_clear_and_agent_delegation_end_to_end() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|l| l.timestamp = 1_700_000_000);

        let admin = Address::generate(&env);
        let verifier_id = env.register(MockAlwaysValidVerifier, ());
        let reg_id = env.register(NullifierRegistry, ());
        let reg = NullifierRegistryClient::new(&env, &reg_id);
        reg.init(&admin);

        let gate_id = env.register(NulliusGate, ());
        let gate = NulliusGateClient::new(&env, &gate_id);
        gate.init(&admin, &verifier_id, &reg_id);
        reg.register_consumer(&gate_id);

        let consumer = Address::generate(&env);
        let human = Address::generate(&env);
        let agent = Address::generate(&env);
        let relayer = Address::generate(&env);
        let proof = Bytes::from_slice(&env, &[1u8; 64]);

        // 1. Human clearance
        let human_ctx = gate.expected_context(&consumer, &human);
        let pass = gate.verify_and_clear(
            &human,
            &consumer,
            &proof,
            &PublicInputs {
                smt_root: b32(&env, 1),
                issuer_root: b32(&env, 2),
                nullifier: b32(&env, 10),
                context: human_ctx,
                proof_expiry: 1_700_100_000,
            },
        );
        assert!(!pass.is_delegated_agent);
        assert!(gate.is_cleared(&human, &consumer));
        assert!(!gate.is_delegated_agent(&human, &consumer));

        // 2. Delegated AI agent clearance submitted by a relayer
        let agent_ctx = gate.expected_agent_context(&consumer, &agent);
        let agent_pass = gate.verify_and_clear_agent(
            &relayer,
            &agent,
            &consumer,
            &proof,
            &PublicInputs {
                smt_root: b32(&env, 1),
                issuer_root: b32(&env, 2),
                nullifier: b32(&env, 11),
                context: agent_ctx,
                proof_expiry: 1_700_100_000,
            },
        );
        assert!(agent_pass.is_delegated_agent);
        assert!(gate.is_cleared(&agent, &consumer));
        assert!(gate.is_delegated_agent(&agent, &consumer));
        gate.require_cleared(&agent, &consumer);

        // 3. Advancing past proof_expiry expires clearance
        env.ledger().with_mut(|l| l.timestamp = 1_700_100_001);
        assert!(!gate.is_cleared(&human, &consumer));
        assert!(!gate.is_cleared(&agent, &consumer));
        assert!(!gate.is_delegated_agent(&agent, &consumer));
    }
}
