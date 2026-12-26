//! # DemoRwaPool
//!
//! Example Soroban consumer contract demonstrating the 1-line Nullius
//! sanctions clearance gate: `gate.require_cleared(&depositor, &env.current_contract_address())`.

#![no_std]

use soroban_sdk::{
    contract, contractclient, contractimpl, contracttype,
    Address, Env,
};

#[contractclient(name = "NulliusGateClient")]
pub trait NulliusGateInterface {
    fn require_cleared(env: Env, caller: Address, consumer: Address);
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    NulliusGate,
    Balance(Address),
}

#[contract]
pub struct DemoRwaPool;

#[contractimpl]
impl DemoRwaPool {
    pub fn init(env: Env, admin: Address, nullius_gate: Address) {
        if env.storage().persistent().has(&DataKey::Admin) {
            panic!("already initialised");
        }
        env.storage().persistent().set(&DataKey::Admin, &admin);
        env.storage().persistent().set(&DataKey::NulliusGate, &nullius_gate);
    }

    /// Deposit into the RWA pool — gated by Nullius sanctions clearance.
    pub fn deposit(env: Env, depositor: Address, amount: i128) -> i128 {
        depositor.require_auth();
        if amount <= 0 {
            panic!("amount must be positive");
        }

        let gate_addr: Address = env
            .storage()
            .persistent()
            .get(&DataKey::NulliusGate)
            .expect("not initialised");
        let gate = NulliusGateClient::new(&env, &gate_addr);
        gate.require_cleared(&depositor, &env.current_contract_address());

        let key = DataKey::Balance(depositor);
        let prev: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let next = prev + amount;
        env.storage().persistent().set(&key, &next);
        next
    }

    pub fn balance_of(env: Env, user: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Balance(user))
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{testutils::Address as _, Address, Env};

    #[contract]
    pub struct MockGate;

    #[contractimpl]
    impl MockGate {
        pub fn set_cleared(env: Env, caller: Address, consumer: Address, cleared: bool) {
            env.storage().temporary().set(&(caller, consumer), &cleared);
        }

        pub fn require_cleared(env: Env, caller: Address, consumer: Address) {
            let ok: bool = env
                .storage()
                .temporary()
                .get(&(caller, consumer))
                .unwrap_or(false);
            if !ok {
                panic!("nullius: clearance required");
            }
        }
    }

    #[test]
    #[should_panic(expected = "nullius: clearance required")]
    fn test_uncleared_depositor_rejected() {
        let env = Env::default();
        env.mock_all_auths();

        let gate_id = env.register(MockGate, ());
        let pool_id = env.register(DemoRwaPool, ());
        let pool = DemoRwaPoolClient::new(&env, &pool_id);
        pool.init(&Address::generate(&env), &gate_id);

        let user = Address::generate(&env);
        pool.deposit(&user, &1_000);
    }

    #[test]
    fn test_cleared_depositor_succeeds() {
        let env = Env::default();
        env.mock_all_auths();

        let gate_id = env.register(MockGate, ());
        let gate = MockGateClient::new(&env, &gate_id);
        let pool_id = env.register(DemoRwaPool, ());
        let pool = DemoRwaPoolClient::new(&env, &pool_id);
        pool.init(&Address::generate(&env), &gate_id);

        let user = Address::generate(&env);
        gate.set_cleared(&user, &pool_id, &true);

        let bal = pool.deposit(&user, &1_500);
        assert_eq!(bal, 1_500);
        assert_eq!(pool.balance_of(&user), 1_500);
    }
}
