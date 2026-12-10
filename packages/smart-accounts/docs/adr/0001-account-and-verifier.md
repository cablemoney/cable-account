# 0001 · Fixed account with pinned hash-signature verifiers

The prototype uses OpenZeppelin Contracts 5.4.0 `Account` and `SignatureChecker`. Role policy and leaf consumption are account-local. `MultiSignerERC7913` supplies generic signature-set validation, while Cable needs two modes per role and state writes during ERC-4337 validation. ERC-7579 validator and executor installation would expand the authorization surface and is deferred. Execution uses a fixed call-only interface.

The factory uses EntryPoint v0.8 and accepts deployment through its SenderCreator. Factory inputs and account creation bytecode determine the CREATE2 address. The constructor installs the policy atomically. Use a single EntryPoint version through construction, hashing and submission.

The isolated Quip benchmark pins Oak's fix-review revision `0e89278f573a29f8341e1f5697ea73e0f8988d51`. It uses the Keccak 256s profile and its standalone SPHINCS+C sibling. Both Quip dependencies are AGPL-3.0-or-later. Keep upstream code outside the tracked Cable source tree. Public distribution or integrated deployment requires Cable's license decision. See the [dependency review](../dependency-review.md).
