# Cable post-quantum account prototype

This isolated research package combines a CREATE2 account factory, ERC-4337 EntryPoint v0.8, a fixed 2-of-3 role policy and Quip's Keccak 256s verifier pair. The demo uses an in-process Foundry EVM with public test keys and simulated funds. Cable's license decision is pending for distribution and deployment of the integrated build. See the [dependency review](docs/dependency-review.md).

## Reproduce locally

Use Linux with Git, Foundry 1.7.1, Node.js 24.15.0, npm and Rust 1.95 or later. Foundry selects Solidity 0.8.36. Run these commands from the repository root.

```bash
cd packages/smart-accounts
./scripts/install-dependencies.sh
npm ci
cargo build --manifest-path signer/Cargo.toml --release --locked
npm run typecheck
npm test
forge test -vv
npm run demo
npm run inventory
```

The demo uses TypeScript for derivation, UserOperation construction and co-signing. Each stateful signature is produced by the pinned Rust signer after a durable leaf reservation. The Solidity test checks the SDK hash against EntryPoint, verifies the CREATE2 prediction, funds the address with local ETH and ERC-20 tokens, submits a deliberately invalid duplicate-role operation, then sends the valid first and subsequent operations through `handleOps`. It simulates validation with the pinned upstream EntryPoint simulation contract, restores the pre-simulation state and includes the operation using EntryPoint. It then rotates keys through four recovery paths and completes another transfer.

`npm run demo` saves a public `demo-output/descriptor.json`. `npm run inventory` generates 100 descriptors twice from the same demo seed convention and verifies that the two exports match. It saves `demo-output/inventory.json` and exercises idempotent resolver allocation and exhaustion. Each demo run uses temporary SQLite databases and removes them at exit. Keep real role roots in independent security domains. The demo roots are public.

The SDK's `submitToBundler` method accepts a caller-provided ERC-7769 transport and checks canonical size and gas limits. The tested first spend needs more than the canonical verification-gas limit. The recovery operations exceed both the size and gas limits. The demo includes those transactions through direct EntryPoint submission. The SDK builds the same self-funded call data with `directEntryPointTransaction`. Public inclusion of the largest recovery operations remains unverified. See the [benchmarks](docs/benchmarks.md).

## Experimental verifier measurements

```bash
FOUNDRY_PROFILE=128s-q18 forge test -vv
FOUNDRY_PROFILE=128s-q20 forge test -vv
```

These profiles run separate raw-verifier harnesses. The account factory and SDK select Keccak 256s.

## Optional WASM signer

The Node SDK can use the raw Keccak 256s WASM bindings from the pinned Quip source. With the WASM target and upstream's matching wasm-bindgen CLI installed, build the selected profile and pass the absolute path to the generated CommonJS module.

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.100 --locked
(
  cd vendor/hashsigs-rs
  cargo rustc --locked --release --target wasm32-unknown-unknown \
    --no-default-features --features wasm-bindings,profile-256s --lib \
    --crate-type cdylib --crate-type rlib
  wasm-bindgen target/wasm32-unknown-unknown/release/hashsigs_rs.wasm \
    --target nodejs --out-dir ../../demo-output/wasm
)
CABLE_WASM_MODULE="$PWD/demo-output/wasm/hashsigs_rs.js" npm run demo
```

The checked local run used the native Rust backend. See the [handoff](docs/handoff.md) for verification status and remaining gates.

- [Architecture and wire formats](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Pinned dependencies and review](docs/dependency-review.md)
- [Benchmarks](docs/benchmarks.md)
- [Handoff](docs/handoff.md)
