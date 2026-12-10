# Prototype handoff

The isolated package implements immutable-version counterfactual accounts, a fixed three-role policy, threshold execution, recovery and key rotation, raw ERC-7913 dispatch, durable leaf reservation, the Node SDK and a public-only descriptor inventory. The real EntryPoint v0.8 local run verified Rust signatures against the pinned Solidity contracts, checked the exact UserOperation hash and direct submission calldata, rejected a duplicate-role first spend, included the valid one and recovered through both operational roles with stateful and stateless variants.

The exact revisions are in [dependencies.lock](../dependencies.lock), [signer/Cargo.lock](../signer/Cargo.lock) and [package-lock.json](../package-lock.json). See the [dependency review](dependency-review.md) for Oak's audit boundary and Cable's distribution gate. See the [benchmark table](benchmarks.md) for measured gas, signature sizes and signing latency.

## Local verification

| Command | Result |
| --- | --- |
| `npm run typecheck` | Passed. |
| `npm test` | Eight passing SDK and journal tests. Includes competing reservations, crash, lost acknowledgement, backup rollback, leaf exhaustion, retransmission and fee hash changes. |
| `cargo build --manifest-path signer/Cargo.toml --release --locked` | Passed offline against locally available crates and the pinned Rust sources. |
| `forge test -vv` | Fifteen tests, including two fuzz tests with 256 cases each. Uses local Solidity 0.8.36. |
| `FOUNDRY_PROFILE=128s-q18 forge test -vv` and `FOUNDRY_PROFILE=128s-q20 forge test -vv` | Two passing raw verifier tests in each experimental profile. |
| `npm run demo` | Passed with the upstream EntryPoint simulation and `handleOps`. Tested ETH and ERC-20 prefunding, first and late ERC-20 transfers, exact rebroadcast, four recovery routes, stateful rotation and the ECDSA baseline. |
| `npm run inventory` | Reproduced 100/100 addresses and descriptors, with 200 distinct stateful identities and 300 distinct standalone stateless roots. The mock resolver assigned each entry once and rejected allocation after exhaustion. |

The workspace's Git and registry networking was restricted. Local builds used the stated locally available compiler and dependency objects materialized from pinned sources or matching local caches. CI is configured for clean network-enabled checkout and installation. The hosted workflow has yet to run.

## Open gates

- **Testnet deployment and external bundler.** Local funds were used for all execution. The workspace provided no testnet RPC, bundler credentials or funded testnet deployer and local TCP listeners were restricted. The 256s canonical-limit findings apply independently of those environment constraints. The two-stateless path also exceeds Geth's normal transaction-pool size limit. Sepolia or Base Sepolia should only be used after the isolated integration's licensing is cleared and the direct or alternate inclusion route is agreed.
- **Operational signing.** Replace the SQLite demo anchor with independent rollback-resistant storage on the device and server. Define independent root backups, an offline user workflow, Cable service approval policy, signing quotas and operational recovery exercises. Run cross-process and backup/restore drills against the actual persistence backend.
- **WASM and public AA.** Exercise the pinned WASM build and measure latency and memory. Test a real bundler for deployed-account paths with candidate gas limits and trace validation, including fee replacement. Version and benchmark an independently reviewed verifier or transport before making first spend and recovery depend on a public mempool.
- **Verifier agility and production review.** V1 rotates keys within a pinned verifier pair. An upgrade to new verifier code requires account migration and a late-deposit plan. ERC-7579 modules, mutable verifier directories, sponsorship, ENS resolution and leanSPHINCS remain future work. Require independent cryptographic and contract review of the integrated revisions and a Cable licensing decision.
