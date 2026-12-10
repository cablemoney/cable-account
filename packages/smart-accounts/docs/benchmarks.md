# Benchmarks

Measurements used Foundry 1.7.1, Solidity 0.8.36, Cancun, via IR, optimizer runs 200 and stripped compiler metadata. The account demo ran on Foundry chain ID 31337 using EntryPoint v0.8 compiled from the pinned source. SDK timings include native signer process startup, key reconstruction and SQLite writes where applicable. The system used Node 24.15.0 and Rust 1.100.0. Wall time varies by machine and signature input.

## Raw ERC-7913 verification

Cold-call gas is measured at the verifier caller and includes call and ABI preparation where executed in the measured interval. It excludes transaction calldata pricing. Stateful measurements use leaf 1 of a four-leaf test key. Stateless measurements use the pinned Rust-origin vectors.

| Keccak profile | Mode | Cold-call gas | ABI signature bytes | Verifier runtime bytes |
| --- | --- | ---: | ---: | ---: |
| 256s | SHRINCS stateful | 206,862 | 2,784 | 3,362 |
| 256s | SPHINCS+C stateless | 1,564,623 | 91,200 | 3,199 |
| 128s-q18, experimental | SHRINCS stateful | 89,724 | 1,760 | 3,458 |
| 128s-q18, experimental | SPHINCS+C stateless | 191,428 | 18,016 | 3,269 |
| 128s-q20, experimental | SHRINCS stateful | 88,498 | 1,760 | 3,458 |
| 128s-q20, experimental | SPHINCS+C stateless | 191,266 | 18,016 | 3,269 |

## Account operations

Validation gas is the pinned EntryPoint simulation's `preOpGas` minus the supplied `preVerificationGas`. Charged gas comes from the actual local EntryPoint `UserOperationEvent` and includes that supplied pre-verification estimate and any unused gas penalty. Calldata units apply the zero/nonzero byte schedule to uncompressed `handleOps` input for a one-operation bundle. The table gives a same-input data-cost scenario at 1 gwei per calldata unit. Live L2 fees depend on network-specific compression, fee scalars and current L1 prices.

| Operation | Validation gas | Charged gas | Packed UserOp bytes | Calldata units | Data at 1 gwei (ETH) | Signing ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First ERC-20 transfer and account deployment | 759,473 | 979,403 | 6,880 | 88,472 | 0.000088472 | 255 |
| Late ERC-20 transfer | 325,701 | 525,978 | 6,496 | 83,216 | 0.000083216 | 259 |
| Cable stateful and offline recovery | 2,301,836 | 3,996,691 | 94,976 | 791,724 | 0.000791724 | 1,799 |
| Device stateful and offline recovery | 2,298,806 | 3,993,662 | 94,912 | 790,748 | 0.000790748 | 1,855 |
| Device stateless and offline recovery | 4,433,833 | 7,678,430 | 183,328 | 1,495,856 | 0.001495856 | 1,818 |
| Cable stateless and offline recovery | 4,433,980 | 7,678,577 | 183,328 | 1,495,856 | 0.001495856 | 1,853 |
| ERC-20 transfer after recovery | 364,566 | 564,843 | 6,432 | 82,168 | 0.000082168 | 294 |
| Device and Cable stateful key rotation | 325,779 | 530,879 | 6,560 | 86,844 | 0.000086844 | 272 |
| Deployed ECDSA account, ERC-20 transfer | 61,107 | 140,002 | 672 | 4,888 | 0.000004888 | — |

The standalone factory deployment and initialization call consumed 346,921 gas. Genesis key generation for all three roles took 139 ms, with five independent key generations in parallel. Generating 100 public descriptors with the native backend and four concurrent accounts took 11,018 ms. The two stateful proofs use leaves 1 and 2 for the first and late transfers respectively, with 5,589 and 5,653 total signature bytes. The two-stateless recovery envelope is 182,421 bytes. The ECDSA baseline signature is 65 bytes and uses Forge's test signer.

## Bundler and WASM results

ERC-7562 caps a packed UserOperation at 8,192 bytes and its verification gas limit below 500,000, with required estimation slack. In the measured sample, a deployed account's ordinary 2-of-3 transfer and stateful rotation fit both numerical limits. First-spend account creation exceeds the gas limit. Every recovery case exceeds both limits. Local validation and direct inclusion were exercised. An external bundler's trace acceptance, estimation, fee-replacement handling and optional sponsorship remain unverified. [ERC-7562 limits](https://eips.ethereum.org/EIPS/eip-7562#limitations)

The two-stateless recovery operation exceeds 128 KiB before the outer transaction envelope. Geth's ordinary transaction pool caps transactions at 128 KiB, so those operations also need a smaller transport or an inclusion path with a larger transaction limit. Local direct inclusion establishes the execution path. Public propagation of these recovery operations remains open. [Geth transaction pool size check](https://github.com/ethereum/go-ethereum/blob/a136837b399c6a120d2c36a6d486a33603493ead/core/txpool/legacypool/legacypool.go)

The native Rust backend was used for the integration and inventory timings. The WASM target and matching wasm-bindgen binary were unavailable in the workspace, so WASM latency and linear memory measurements remain pending.
