# Security Policy

## Reporting a vulnerability

**Do not open a public issue for security vulnerabilities.**

Email: security@nullius.dev

We acknowledge receipt within 48 hours and aim to publish a fix within 14 days for critical issues.

## Scope

In scope:
- All three Soroban contracts (SanctionsOracle, NoirVerifier, NullifierRegistry)
- The Noir ZK circuit
- The Go oracle backend
- The TypeScript SDK
- The oracle multi-sig update mechanism

## Critical categories

The following classes of issue are treated as critical regardless of CVSS:

- **False clearance**: any vulnerability allowing a sanctioned identity to generate a valid clearance proof
- **Nullifier bypass**: any vulnerability allowing a proof to be replayed across different consumer contracts or time windows
- **Oracle root manipulation**: any vulnerability allowing the SMT root to be updated without the required 3-of-5 multi-sig threshold
- **Identity deanonymisation**: any vulnerability leaking the user's identity hash or identity from an on-chain proof

## Cryptographic assumptions

Nullius relies on the soundness of the UltraHonk proof system (Aztec Barretenberg), the collision resistance of Poseidon over BN254, and the security of Stellar's BN254 host functions (Protocol 25 / X-Ray). Vulnerabilities in these underlying primitives are out of scope for this repository but should be reported to their respective maintainers.
