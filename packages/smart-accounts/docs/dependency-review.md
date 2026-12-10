# Dependency review

The exact research revisions are in [dependencies.lock](../dependencies.lock).

| Dependency | Decision |
| --- | --- |
| OpenZeppelin Contracts v5.4.0 | MIT. Use `Account` and ERC-7913 `SignatureChecker`. |
| EntryPoint v0.8.0 | The core is GPL-3.0 and the account interfaces are MIT. Pin the deployed version and test with the real EntryPoint. |
| Quip Solidity | AGPL-3.0-or-later. Reference pin is the fix-review revision below. |
| Quip Rust/WASM | AGPL-3.0-or-later. Source pin requires cross-language testing with the chosen Solidity revision. The Solidity audit does not establish coverage of this signer. |
| Forge Std | Pinned test dependency. |
| leanSPHINCS | Deferred. Upstream marks the implementation under audit. A future adapter needs a spec revision and matching implementation vectors. |

## Oak review

Oak Security's 24 September 2026 report lists the original verifier revision `90df8e9ba79ee6964ebd03b6ac04d1435978ec3d` and verifier fix-review revision `0e89278f573a29f8341e1f5697ea73e0f8988d51`. Pin the latter. The report lists 48 findings across the verifier, Quip wallet and swap repositories. The tabular conclusion records 41 resolved, two partially resolved and five acknowledged. Its prose describes all nine major findings as resolved, while the severity table records eight resolved and one partially resolved in the swap contract.

For the verifier, review items 10–12 concern address tweaks, public-key binding and failure handling. Items 27–28 concern profile and bundle binding. The report marks these resolved at fix review. Items 8–9 in Quip's wallet concern cross-chain key reuse and resetting consumed leaves. Item 23 remains acknowledged and is directly relevant to Cable's reservation design. On-chain leaf state records inclusion. Local signing must consume the leaf before invoking the signer. Item 24 also remains acknowledged. The prototype bounds the maximum stateful signing range. Oak reviewed upstream code. Cable's account composition, signer state, parameters and integration require their own review.

Sources are the [Oak report](https://github.com/oak-security/audit-reports/blob/main/Quip/2026-09-24%20Audit%20Report%20-%20Quip%20v1.0.pdf), [Quip security notes](https://developers.quip.network/docs/quipswap/security) and [fix-review revision](https://github.com/QuipNetwork/hashsigs-solidity/commit/0e89278f573a29f8341e1f5697ea73e0f8988d51).

## Distribution gate

The workspace contains no Cable licensing policy or approval for distributing an AGPL-integrated application. Run Quip integration as an isolated research benchmark with separately fetched dependencies. Review combined-work and corresponding-source obligations with Cable before sharing integrated builds, exposing a signing service or deploying the integration. A compatible production alternative remains open. See [Quip's license](https://github.com/QuipNetwork/hashsigs-solidity/blob/0e89278f573a29f8341e1f5697ea73e0f8988d51/COPYING) and [EntryPoint's release notes](https://github.com/eth-infinitism/account-abstraction/releases/tag/v0.8.0).
