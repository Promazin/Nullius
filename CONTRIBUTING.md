# Contributing to Nullius

## Getting started

1. Fork and create a branch from `main`.
2. Read [docs/guides/development-setup.md](docs/guides/development-setup.md).
3. Make focused commits following the conventions below.
4. Open a pull request against `main`.

## Commit conventions

```
<type>(scope): <summary>
```

Types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`

Scopes: `contracts`, `circuit`, `oracle`, `sdk`, `docs`, `scripts`

## Code style

- **Rust**: `cargo fmt` + `cargo clippy` — zero warnings.
- **Go**: `gofmt` + `golangci-lint`.
- **TypeScript**: `eslint` + `prettier`.
- **Noir**: `nargo fmt`.

## Security-sensitive contributions

Any change to the Noir circuit, the SMT root update logic, or the nullifier mechanism requires two independent reviewer approvals and a note in the PR explaining the cryptographic reasoning.

## Legal note

Sanctions screening is a regulated activity in many jurisdictions. Contributors are responsible for understanding the legal context of any changes they make to the oracle ingestion logic or list coverage.
