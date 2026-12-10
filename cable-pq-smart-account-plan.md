# Cable — Post-quantum smart accounts
## Implementation plan and development-agent handoff

**Date:** 10 December 2026  
**Status:** Approved direction for a testnet prototype; not production authorization  
**Objective:** Build counterfactual, cryptographically agile Ethereum smart accounts using existing ERC-7913 hash-based signature verifiers, with a practical path to stealth receiving accounts and future native Ethereum account abstraction.

## 1. Instructions to the implementing agent

Inspect the existing Cable repository first. Reuse its conventions, wallet SDK, test infrastructure and deployment scripts where appropriate. If no suitable account package exists, create an isolated `packages/smart-accounts` prototype. Do not replace unrelated wallet or privacy-pool code. Work in a feature branch and use small, reviewable commits. Pin dependency versions and commit hashes, record decisions in ADRs, and report actual test results rather than assuming upstream examples work.

Deliver a reproducible local demo and, if testnet credentials and funds are available, a Sepolia or Base Sepolia demo. Do not deploy to mainnet or use real funds. Do not invent cryptographic primitives or modify upstream cryptographic internals to make tests pass. Escalate unresolved security, licensing or compatibility issues in the handoff.

## 2. Decisions and scope

- **Security target:** approximately 128-bit classical security initially, with documented quantum security assumptions, usage limits and a migration path to stronger parameters. This is not a requirement for 128-bit quantum attack complexity.
- **Initial verifier:** Quip `SHRINCS256sKeccak` as the reference prototype, despite its higher nominal parameter target, because upstream designates the 128s profiles experimental. Benchmark 128s-q18/q20 separately, testnet/local only; do not silently promote them to a production default.
- **Account standards:** ERC-4337 for execution, ERC-7913 for individual signature verification, ERC-7579 where compatible with the chosen account foundation. Use OpenZeppelin's account/multisig building blocks rather than writing a generic wallet from scratch.
- **Custody direction:** independent device, Cable service and offline user recovery signers, rather than threshold MPC. Target 2-of-3 authorization, with distinct key material per receiving account. Exact recovery policy is a proposed design, not yet a final production decision.
- **Receiving accounts:** deterministic CREATE2 addresses, undeployed until first spend. Pre-generated public configurations are the first iteration of Cable's fresh-address receiving system; not a claim of trustless non-interactive PQ stealth addressing.
- **Agility:** immutable verifier contracts and user-authorized signer changes; do not introduce a global unrestricted upgrade key. Investigate bounded fleet-wide emergency controls separately.
- **Future:** leanSPHINCS adapter and native Ethereum AA/aggregation support when stable. Do not depend on any unactivated EIP for the MVP.

Out of scope: rebuilding Tacit's privacy pool, proof aggregation implementation, MPC, custom PQ stealth cryptography, full ENS deployment, passkey-provider implementation, live banking integrations, and mainnet launch. Provide integration interfaces for these where useful, without implementing them now.

## 3. Upstream sources and dependency gates

| Dependency | Purpose | Reference |
|---|---|---|
| Quip Solidity | Shared hash-based verifiers, examples, test vectors | https://github.com/QuipNetwork/hashsigs-solidity |
| Quip Rust/WASM | Key generation, signing, encoding | https://github.com/QuipNetwork/hashsigs-rs |
| Quip signing guide | Stateful slot management | https://developers.quip.network/docs/guides/post-quantum-signatures-for-blockchains |
| Quip security | Audit scope and reviewed revisions | https://developers.quip.network/docs/quipswap/security |
| OpenZeppelin Accounts | Modular account, factory and validators | https://github.com/OpenZeppelin/openzeppelin-accounts |
| OpenZeppelin multisig | ERC-7913 threshold primitives | https://docs.openzeppelin.com/contracts/5.x/multisig |
| Ethereum leanSPHINCS | Future stateless adapter | https://github.com/ethereum/lean-sphincs |
| Standards | Execution, verification, validation constraints | https://eips.ethereum.org/EIPS/eip-4337 ; https://ercs.ethereum.org/ERCS/erc-7913 ; https://eips.ethereum.org/EIPS/eip-7579 ; https://eips.ethereum.org/EIPS/eip-7562 ; https://eips.ethereum.org/EIPS/eip-1271 |

**Gate 0:** Review licences (Quip Solidity is AGPL-3.0), audit findings/remediations and exact dependency revisions. Quip's security page identifies `90df8e9ba7` as the audited hashsigs-solidity revision; later revisions are not automatically covered. Inspect the audit itself, relevant fixes, Rust/WASM compatibility and the actual selected profile. Record whether the code can be distributed under Cable's intended licensing model. If not, keep it as an isolated research benchmark and evaluate a compatible alternative. Upstream leanSPHINCS currently warns against production use while under audit. Pin the normative spec and reference code together; do not assume drafts use identical key/message encodings.

## 4. Proposed architecture

```text
Wallet / TypeScript SDK (Rust/WASM signing)
  |-- device key source + durable state journal
  |-- Cable co-signer API (separate key source + journal)
  |-- offline recovery tool (independent user key source)
  |-- address derivation / public account descriptors
  v
ERC-4337 bundler -> EntryPoint
  |-- CREATE2 factory (first spend only)
  v
Cable account (fixed, versioned implementation)
  |-- threshold and recovery policy
  |-- stateful leaf consumption, epoch, nonce checks
  |-- ERC-7913 dispatch: verifier address || opaque key
  |     |-- immutable SHRINCS stateful verifier
  |     `-- immutable SPHINCS+C stateless verifier
  `-- authorized batch execution / future privacy-pool adapter
```

A common verifier is shared across all accounts. Signer keys, signing state and policy belong to individual accounts. A directory of available verifier versions is informational by default; it must not be a mutable root of spending authority.

### Contracts (proposed names)

- `CableAccount` / selected OpenZeppelin account: ERC-4337 validation, authorized execution and policy management. Compare `MultiSignerERC7913` inheritance with an ERC-7579 multisig validator module; select one clean integration, not both unnecessarily. Avoid arbitrary executor or module-installation paths that bypass policy.
- `CableAccountFactory`: deterministic prediction and idempotent initialization. Commit to implementation version, initial signer keys/verifier addresses, policy and salt. A third party may deploy the exact intended account but must not change ownership, reinitialize or redirect deposits.
- `CablePQValidator` (if needed): adapter around upstream verifier calls, threshold accounting, authenticated leaf decoding, monotonic key epoch, state consumption and fail-closed parsing. Do not fork the cryptographic core. Verify ERC-7913 success magic `0x024ad318`; treat reverts and non-magic responses as failure.
- `CableRecovery` or account-local recovery logic: stateless authorization of explicit key replacement/epoch changes, with separate user-owned recovery material. Recovery is subject to the account's explicit policy; it is not an administrator backdoor.
- Optional `VerifierDirectory`: append-only metadata and code hashes. No automatic verifier substitution in MVP.

Use one pinned ERC-4337 EntryPoint revision and matching SDK/bundler. Verify that the real bundler accepts the validation trace under ERC-7562; do not rely only on a permissive local mock.

## 5. Authorization and stateful key safety (critical)

Quip's raw SHRINCS ERC-7913 path checks a signature against a bundle commitment and supplied digest. It does **not** enforce application nonces, key epochs, action restrictions or leaf-use tracking. Its stateful `verify` and stateless `verifyStateless` are distinct surfaces; use the pinned standalone SPHINCS+C verifier for generic ERC-7913 recovery if compatible. Confirm exact key/envelope encoding against pinned source and cross-language vectors. Do not assume an ordinary OpenZeppelin multisig alone makes stateful signing safe.

Proposed prototype policy:

| Action | Required authorization |
|---|---|
| Normal spending | Device + Cable (stateful signers) |
| Lost device | Cable + offline user recovery |
| Cable unavailable | Device + offline user recovery |
| Replace keys / validators | Explicit threshold-authorized action, committing to new policy and keys; surviving safe signers only |

Use independent, domain-separated signing material for the three roles. Assess a stateless fallback for each operational role (including loss of the device's state journal) and test recovery without Cable. A device + recovery path that depends on an exhausted or uncertain stateful key is not a credible independent exit. Any fallback must be bound to the same role, not counted as another signer. If this policy cannot be implemented safely, stop at a simpler test-only single-signer demonstration and document the blocker.

**Required invariants:**

1. Bind authorization to the chain, EntryPoint/account, full UserOperation digest (including execution and fee fields as specified by the pinned EntryPoint), key epoch and explicit action or policy context. Use one documented encoding across Solidity and SDK. Never sign merely a payment amount or unbound challenge.
2. Count distinct registered roles once, even if multiple signatures, modes or encodings are supplied. Reject malformed envelopes, stale epochs, wrong profiles and unauthorized calls.
3. Track the verified stateful leaf index and enforce a bounded consumption policy on-chain. Prefer monotonically increasing accepted indices with skipped leaves allowed, subject to upstream semantics. Update state during successful account validation, before execution, so a reverted execution does not permit reuse; test full-bundle reverts separately. A complete transaction revert or chain reorg can undo on-chain state, but it cannot make a previously exposed signature secret again.
4. **Reserve and durably burn each leaf before signing or exposing a signature.** Use transactional, serialized allocation per key/epoch, fail closed on uncertain persistence and keep an immutable mapping of signed digest to signed envelope for exact retransmission. If a crash occurs after reservation, discard the leaf. For fee replacements or changed operations use a fresh leaf. Never derive the next available leaf from the chain nonce alone.
5. Do not share a stateful private key across unsynchronized devices. Device signing state must resist backup rollback; browser storage alone is not sufficient to guarantee this. After restore or uncertain state, refuse stateful signing and use the authorized stateless recovery path to rotate to fresh keys. Cable server allocations require atomic durable storage, concurrent-request tests and anti-rollback operational procedures.
6. Keep the raw ERC-7913 verifier stateless. Stateful signatures must not be exposed through a generic ERC-1271 `isValidSignature` or arbitrary off-chain message-signing endpoint in the MVP. Use an explicitly scoped stateless path for ERC-1271 only if separately implemented and tested; otherwise reject it. Ensure module management and execution cannot bypass the stateful validator.
7. Neither a compromised Cable co-signer nor a Cable administrator can independently spend user funds or replace ownership policy. Recovery keys and their derivation must not be controlled by Cable.

## 6. Counterfactual receiving accounts and SDK

Use public account descriptors with chain ID, account version, factory, salt, ordered signer configuration, policy and predicted address. Bind every relevant initialization parameter to CREATE2 init code or salt, and validate the deployment on-chain. Derive independent account seeds via a documented, domain-separated KDF and the upstream key-generation API (do not assume public child derivation works for hash-based keys). Include role, account index, chain, profile and epoch domains. Use independent root secrets per role. Maintain recoverable public descriptors and account indexes; verify they reproduce addresses without a Cable server. No shared public recovery keys or account identifiers on-chain across receiving accounts.

SDK tasks: key generation, public commitment extraction, signer encoding, signature envelope encoding/decoding, deterministic prediction, UserOperation construction, signing/reservation, co-signing, submission, key rotation and recovery. Export a public-only receiving descriptor inventory; no secret material on the eventual ENS gateway. A mock resolver can allocate addresses from this inventory. Do not claim unique ENS resolutions universally: caching, retries, address exhaustion and malicious resolution require separate design. Avoid publicly consolidating multiple receiving accounts in the demo; acknowledge timing, funding, co-signer and gateway linkability.

## 7. Work packages and exit criteria

| Phase | Implementation | Exit criterion |
|---|---|---|
| 0 — Dependency spike | Pin versions; read audit and code; select OZ composition; confirm licensing and profile | ADR with selected commits, compatible tooling, known findings and no unacknowledged blockers |
| 1 — Verifier baseline | Build upstream verifier; Rust/WASM vectors; Foundry harness; measure 256s and optional experimental 128s | Valid vectors pass; corrupted/wrong-key/wrong-hash/malformed vectors fail; raw gas and size measured |
| 2 — Single-account AA | Account + factory + one validator; local EntryPoint/bundler; receive ETH/ERC-20 before deployment | Predicted address matches deployed address; funded undeployed account spends in first UserOperation; no unauthorized init |
| 3 — Threshold and recovery | Three distinct roles; leaf tracking; durable signing journal; stateless recovery; rotations | All three allowed signer combinations and recovery scenarios work; single signer and duplicates rejected |
| 4 — Receiving SDK | Generate at least 100 unique descriptors; public inventory; recovery and first-spend flows | Deterministic reconstruction from backup data, no secrets exported, distinct accounts and keys; late deposits recoverable |
| 5 — Integration and benchmarking | Test real bundler, optional sponsorship, testnet demo, fuzz/invariant suite | Reproducible commands, measured costs and documented failures/limitations; no mainnet deployment |
| 6 — Future verifier spike (optional) | leanSPHINCS ERC-7913 adapter using exact normative encoding | Reference vectors and account migration demo, clearly labelled experimental; no blocking dependency on future EIPs |

## 8. Required tests and measurements

- Factory: altered initialization, salt/address collision handling, repeated deployment, front-running, unauthorized initialization, ETH and ERC-20 deposits before deployment, subsequent deposits after first sweep.
- Authorization: wrong hash, key, account, chain, nonce, epoch, EntryPoint, verifier or calldata; duplicate signers, insufficient threshold, malformed envelopes, verifier reverts, direct execution and module-installation bypass attempts.
- Stateful: reuse, out-of-order and skipped leaves, exhaustion, concurrent signing, crash during reservation, dropped operation, fee replacement, exact rebroadcast, reverted execution, reverted bundle, reorg and old-backup restoration. Assert no different digests signed by the same leaf in simulated failure cases.
- Recovery: lost device, unavailable Cable server, lost or uncertain signing journal, stale recovery signatures, wrong replacement keys, old keys invalid after rotation, no administrator-only recovery. Test every permitted recovery route with the normal signer unavailable as applicable.
- Fuzz/invariants: only policy-authorized actions change balances or signer configuration; signer roles cannot be double-counted; consumed leaves cannot reauthorize new operations; verifier failures fail closed; account isolation.
- ERC-4337: genuine simulation and inclusion, nonce and fee replacement behavior, validation scope, gas estimation for large signatures and insufficient prefund. Test sponsored path if available; retain self-funded/direct path independent of Cable infrastructure.

Benchmark raw verification gas, full validation gas, account deployment, first and subsequent ERC-20 transfers, 2-of-3 validation, key rotation, stateless recovery, calldata/signature sizes, key-generation and signing latency, WASM memory use, and estimated L2 data fees. Report toolchain/optimizer settings, chain, profile, leaf index, input size and whether the measurement includes calldata. Compare with conventional ECDSA account as a baseline. No arbitrary gas target is a reason to weaken cryptography.

## 9. Deliverables and definition of done

- Source code and pinned lockfiles; reproducible Foundry and SDK commands; automated tests in CI.
- README with a fresh checkout demo: generate keys, predict address, fund it, submit a signed UserOperation, recover/rotate keys, demonstrate rejected unauthorized operation.
- `docs/architecture.md`, `docs/threat-model.md`, `docs/dependency-review.md`, `docs/benchmarks.md`, and `docs/handoff.md` (actual paths may follow repo conventions).
- Threat model explicitly covers verifier compromise, seed/backup compromise, state rollback, recovery, malicious bundler/co-signer, counterfactual deployment, privacy leakage, shared code bugs, and non-PQ underlying chain/issuer risks.
- Testnet addresses and transaction hashes if deployed; otherwise clear local reproduction instructions and the deployment blocker.
- Final report lists implemented vs proposed features, exact revisions, commands/results, gas and latency table, residual risks and recommended next steps. Never label the prototype audited or production-ready.

**Production gate (separate project):** independent cryptographic and smart-contract review of the exact integrated revisions and parameter choices, licensing approval, stateful device/backup safety review, operational recovery exercises, full bundler compatibility, and verified incident-response and migration policies. The protocol cannot protect against all underlying Ethereum/L2 consensus or asset issuer failures.

## 10. Subsequent roadmap

1. Compare reviewed 128-bit profiles and stronger parameter sets using the same benchmark harness; prefer standardized or independently reviewed schemes.
2. Add immutable verifier versions and user-authorized policy migration. Evaluate narrowly scoped global disable controls and precommitted fallback keys, with explicit analysis of denial-of-service and ERC-7562 shared-state restrictions. Do not grant a global arbitrary verifier replacement power.
3. Integrate the `cbl.name` CCIP-Read resolver with authenticated, public-only receiving inventories and robust allocation/recovery.
4. Integrate independent sweeps into a reviewed hash-based confidential pool. Assess post-quantum note encryption and recovery independently from wallet signatures.
5. Explore ERC-7766 aggregation only after direct verification costs are measured; final on-chain proof must avoid curve-based wrappers. Track EIP-8141/EIP-8288; native migration is conditional on actual specifications and support.

**Guiding principle:** global security coordination, local ownership, independently secured recovery.
