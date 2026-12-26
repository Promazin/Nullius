//! # RwaCompliantToken
//!
//! OpenZeppelin-compatible SEP-41 fungible token with a 1-line Nullius
//! sanctions compliance hook on `mint`, `transfer`, and `transfer_from`, plus
//! configurable policy (`allow_agents`) for delegated AI agent wallets (`x402`/`MPP`).

#![no_std]

use soroban_sdk::{
    contract, contractclient, contractimpl, contracttype, symbol_short,
    Address, Env, String, Symbol,
};

#[contractclient(name = "NulliusGateClient")]
pub trait NulliusGateInterface {
    fn require_cleared(env: Env, caller: Address, consumer: Address);
    fn is_delegated_agent(env: Env, caller: Address, consumer: Address) -> bool;
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    NulliusGate,
    AllowAgents,
    Name,
    Symbol,
    Decimals,
    Balance(Address),
    Allowance(Address, Address),
}

const EVT_TRANSFER: Symbol = symbol_short!("transfer");
const EVT_APPROVE: Symbol = symbol_short!("approve");
const EVT_MINT: Symbol = symbol_short!("mint");
const EVT_BURN: Symbol = symbol_short!("burn");

#[contract]
pub struct RwaCompliantToken;

#[contractimpl]
impl RwaCompliantToken {
    pub fn init(
        env: Env,
        admin: Address,
        nullius_gate: Address,
        name: String,
        symbol: String,
        decimals: u32,
        allow_agents: bool,
    ) {
        if env.storage().persistent().has(&DataKey::Admin) {
            panic!("already initialised");
        }
        env.storage().persistent().set(&DataKey::Admin, &admin);
        env.storage()
            .persistent()
            .set(&DataKey::NulliusGate, &nullius_gate);
        env.storage()
            .persistent()
            .set(&DataKey::AllowAgents, &allow_agents);
        env.storage().persistent().set(&DataKey::Name, &name);
        env.storage().persistent().set(&DataKey::Symbol, &symbol);
        env.storage().persistent().set(&DataKey::Decimals, &decimals);
    }

    pub fn set_allow_agents(env: Env, allow: bool) {
        let admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::Admin)
            .expect("not initialised");
        admin.require_auth();
        env.storage().persistent().set(&DataKey::AllowAgents, &allow);
    }

    pub fn allow_agents(env: Env) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::AllowAgents)
            .unwrap_or(false)
    }

    // ── SEP-41 Metadata ───────────────────────────────────────────────────────

    pub fn name(env: Env) -> String {
        env.storage()
            .persistent()
            .get(&DataKey::Name)
            .expect("not initialised")
    }

    pub fn symbol(env: Env) -> String {
        env.storage()
            .persistent()
            .get(&DataKey::Symbol)
            .expect("not initialised")
    }

    pub fn decimals(env: Env) -> u32 {
        env.storage()
            .persistent()
            .get(&DataKey::Decimals)
            .expect("not initialised")
    }

    // ── SEP-41 Core ───────────────────────────────────────────────────────────

    pub fn balance(env: Env, id: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Balance(id))
            .unwrap_or(0)
    }

    pub fn allowance(env: Env, from: Address, spender: Address) -> i128 {
        env.storage()
            .temporary()
            .get(&DataKey::Allowance(from, spender))
            .unwrap_or(0)
    }

    pub fn approve(env: Env, from: Address, spender: Address, amount: i128, _expiration_ledger: u32) {
        from.require_auth();
        if amount < 0 {
            panic!("amount must be non-negative");
        }
        env.storage()
            .temporary()
            .set(&DataKey::Allowance(from.clone(), spender.clone()), &amount);
        env.events().publish((EVT_APPROVE, from, spender), amount);
    }

    pub fn mint(env: Env, to: Address, amount: i128) {
        let admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::Admin)
            .expect("not initialised");
        admin.require_auth();
        if amount <= 0 {
            panic!("amount must be positive");
        }

        Self::require_compliant(&env, &to);

        let bal = Self::balance(env.clone(), to.clone()) + amount;
        env.storage()
            .persistent()
            .set(&DataKey::Balance(to.clone()), &bal);
        env.events().publish((EVT_MINT, admin, to), amount);
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        Self::do_transfer(&env, &from, &to, amount);
    }

    pub fn transfer_from(env: Env, spender: Address, from: Address, to: Address, amount: i128) {
        spender.require_auth();
        let allow = Self::allowance(env.clone(), from.clone(), spender.clone());
        if allow < amount {
            panic!("insufficient allowance");
        }
        env.storage()
            .temporary()
            .set(&DataKey::Allowance(from.clone(), spender), &(allow - amount));
        Self::do_transfer(&env, &from, &to, amount);
    }

    pub fn burn(env: Env, from: Address, amount: i128) {
        from.require_auth();
        Self::do_burn(&env, &from, amount);
    }

    pub fn burn_from(env: Env, spender: Address, from: Address, amount: i128) {
        spender.require_auth();
        let allow = Self::allowance(env.clone(), from.clone(), spender.clone());
        if allow < amount {
            panic!("insufficient allowance");
        }
        env.storage()
            .temporary()
            .set(&DataKey::Allowance(from.clone(), spender), &(allow - amount));
        Self::do_burn(&env, &from, amount);
    }

    // ── Internal compliance & ledger helpers ──────────────────────────────────

    fn require_compliant(env: &Env, party: &Address) {
        let gate_addr: Address = env
            .storage()
            .persistent()
            .get(&DataKey::NulliusGate)
            .expect("not initialised");
        let gate = NulliusGateClient::new(env, &gate_addr);
        let this = env.current_contract_address();

        gate.require_cleared(party, &this);

        if !Self::allow_agents(env.clone()) && gate.is_delegated_agent(party, &this) {
            panic!("rwa: delegated agents disabled");
        }
    }

    fn do_transfer(env: &Env, from: &Address, to: &Address, amount: i128) {
        if amount <= 0 {
            panic!("amount must be positive");
        }
        Self::require_compliant(env, from);
        Self::require_compliant(env, to);

        let from_bal = Self::balance(env.clone(), from.clone());
        if from_bal < amount {
            panic!("insufficient balance");
        }
        let to_bal = Self::balance(env.clone(), to.clone());

        env.storage()
            .persistent()
            .set(&DataKey::Balance(from.clone()), &(from_bal - amount));
        env.storage()
            .persistent()
            .set(&DataKey::Balance(to.clone()), &(to_bal + amount));
        env.events()
            .publish((EVT_TRANSFER, from.clone(), to.clone()), amount);
    }

    fn do_burn(env: &Env, from: &Address, amount: i128) {
        if amount <= 0 {
            panic!("amount must be positive");
        }
        let from_bal = Self::balance(env.clone(), from.clone());
        if from_bal < amount {
            panic!("insufficient balance");
        }
        env.storage()
            .persistent()
            .set(&DataKey::Balance(from.clone()), &(from_bal - amount));
        env.events().publish((EVT_BURN, from.clone()), amount);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{testutils::Address as _, Address, Env, String};

    #[contract]
    pub struct MockGate;

    #[contractimpl]
    impl MockGate {
        pub fn set_pass(env: Env, caller: Address, consumer: Address, cleared: bool, is_agent: bool) {
            env.storage()
                .temporary()
                .set(&(caller, consumer), &(cleared, is_agent));
        }

        pub fn require_cleared(env: Env, caller: Address, consumer: Address) {
            let (ok, _): (bool, bool) = env
                .storage()
                .temporary()
                .get(&(caller, consumer))
                .unwrap_or((false, false));
            if !ok {
                panic!("nullius: clearance required");
            }
        }

        pub fn is_delegated_agent(env: Env, caller: Address, consumer: Address) -> bool {
            let (ok, is_agent): (bool, bool) = env
                .storage()
                .temporary()
                .get(&(caller, consumer))
                .unwrap_or((false, false));
            ok && is_agent
        }
    }

    fn setup_token(env: &Env, allow_agents: bool) -> (RwaCompliantTokenClient<'_>, MockGateClient<'_>, Address) {
        let admin = Address::generate(env);
        let gate_id = env.register(MockGate, ());
        let gate = MockGateClient::new(env, &gate_id);
        let token_id = env.register(RwaCompliantToken, ());
        let token = RwaCompliantTokenClient::new(env, &token_id);
        token.init(
            &admin,
            &gate_id,
            &String::from_str(env, "Nullius Treasury Bill"),
            &String::from_str(env, "nTBILL"),
            &7u32,
            &allow_agents,
        );
        (token, gate, token_id)
    }

    #[test]
    #[should_panic(expected = "nullius: clearance required")]
    fn test_mint_to_uncleared_user_fails() {
        let env = Env::default();
        env.mock_all_auths();
        let (token, _gate, _id) = setup_token(&env, true);
        let user = Address::generate(&env);
        token.mint(&user, &1_000);
    }

    #[test]
    fn test_compliant_mint_and_transfer_succeeds() {
        let env = Env::default();
        env.mock_all_auths();
        let (token, gate, token_id) = setup_token(&env, true);
        let alice = Address::generate(&env);
        let bob = Address::generate(&env);

        gate.set_pass(&alice, &token_id, &true, &false);
        gate.set_pass(&bob, &token_id, &true, &false);

        token.mint(&alice, &1_000);
        token.transfer(&alice, &bob, &400);
        assert_eq!(token.balance(&alice), 600);
        assert_eq!(token.balance(&bob), 400);
    }

    #[test]
    #[should_panic(expected = "nullius: clearance required")]
    fn test_transfer_to_uncleared_recipient_fails() {
        let env = Env::default();
        env.mock_all_auths();
        let (token, gate, token_id) = setup_token(&env, true);
        let alice = Address::generate(&env);
        let bob = Address::generate(&env);

        gate.set_pass(&alice, &token_id, &true, &false);
        token.mint(&alice, &1_000);
        token.transfer(&alice, &bob, &100);
    }

    #[test]
    #[should_panic(expected = "rwa: delegated agents disabled")]
    fn test_delegated_agent_blocked_when_disabled() {
        let env = Env::default();
        env.mock_all_auths();
        let (token, gate, token_id) = setup_token(&env, false);
        let agent = Address::generate(&env);

        gate.set_pass(&agent, &token_id, &true, &true);
        token.mint(&agent, &500);
    }

    #[test]
    fn test_delegated_agent_allowed_when_enabled() {
        let env = Env::default();
        env.mock_all_auths();
        let (token, gate, token_id) = setup_token(&env, true);
        let agent = Address::generate(&env);

        gate.set_pass(&agent, &token_id, &true, &true);
        token.mint(&agent, &500);
        assert_eq!(token.balance(&agent), 500);
    }
}
