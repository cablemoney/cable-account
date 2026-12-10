# Architecture

`CableAccountFactory` deploys a single fixed OpenZeppelin `Account` implementation with immutable EntryPoint and verifier references. Each address is an EIP-1167 clone. The CREATE2 salt is `keccak256(abi.encode(uint32(1), userSalt, orderedRoleKeys))`. The clone init code pins the implementation address. The factory exposes the same prediction to the chain and the SDK reconstructs it offline. EntryPoint v0.8's SenderCreator is the only caller that can deploy through the factory. The clone's initializer accepts one call from its factory and runs during deployment. A repeat call by SenderCreator returns the same address.

The clone supports an atomic batch of external calls and a separate key-rotation action. EntryPoint authorizes both paths. Each action includes its expected key epoch in calldata. A call validated earlier in a bundle fails execution if a preceding action has since rotated the keys. A call failure leaves successfully validated leaves consumed when the bundle itself succeeds. ERC-1271 returns the failure value and there is no module installation or delegate execution.

| Role | Normal spending | Rotation |
| --- | --- | --- |
| Device | SHRINCS stateful, paired with Cable | Stateful with Cable or offline recovery. Stateless with offline recovery. |
| Cable | SHRINCS stateful, paired with device | Stateful with device or offline recovery. Stateless with offline recovery. |
| Offline user | No spending authorization | Standalone SPHINCS+C with one operational role. |

Changing the key configuration increments the epoch. An unchanged operational key keeps its accepted leaf watermark. A retired stateful key cannot be installed again. The installed stateful identity hashes its public seed and tree root. This prevents a rotation from reopening the same tree under a different hybrid commitment. The fixed account version pins one verifier pair and one role policy. Verifier or policy migration requires threshold-authorized transfers to a new version, with a plan for inevitable late deposits to the old address.

## UserOperation authorization

EntryPoint v0.8 produces the EIP-712 UserOperation hash. The TypeScript SDK constructs the same hash with pinned viem. Each role signs this Keccak-256 hash of ABI-encoded values.

```text
keccak256(abi.encode(
  keccak256("CableAuthorizationV1(uint256 chainId,address entryPoint,address account,bytes32 userOpHash,uint64 epoch,bytes4 action,uint8 role,uint8 mode)"),
  chainId, entryPoint, account, userOpHash, epoch, actionSelector, role, mode
))
```

The outer signature is `version:u8 || epoch:u64 || proof0 || proof1`. Each proof is `role:u8 || mode:u8 || length:u32 || signature:length`. All integers use big-endian byte order. Role order is device 0, Cable 1, recovery 2. Mode 0 is stateful and mode 1 is stateless. The two roles must be strictly increasing.

The inner wire format is the pinned Quip ERC-7913 ABI. For SHRINCS, the opaque key is the 32-byte hybrid commitment and the proof is ABI-encoded `(PublicKey, Signature)`. The verified UXMSS leaf is the authenticated path length. Cable checks canonical framing, the installed tree identity, the fixed 16-leaf key budget and a monotonic leaf index. For standalone SPHINCS+C, the opaque key is `publicSeed || hypertreeRoot` and the proof is ABI-encoded `(Signature)`. The accepted-use counter is per key. Both paths use OpenZeppelin's ERC-7913 checker, which accepts the verifier's `0x024ad318` magic value and rejects failed calls.

## Receiving and signing state

Each role has its own independent 32-byte root secret. HKDF-SHA-256 uses the UTF-8 salt `Cable PQ account keys v1` and a JSON array of UTF-8 strings as its info. Role info includes `role`, profile, decimal chain ID, lowercase EntryPoint, lowercase factory, decimal account index, decimal role, decimal key epoch and the scheme purpose. Salt derivation uses the user recovery root and its own `salt` purpose with profile, chain, EntryPoint, factory and index. The KDF yields 32-byte inputs to upstream key generation. Each operational role uses separate derivation domains for the hybrid and standalone keys. Backups preserve each role's root and key-generation context, plus the public descriptor inventory and any post-deployment key-generation indexes.

The SDK takes the intended current role configuration and operation from the caller. A co-signer must independently verify that configuration and authorize the full action and fee fields before invoking `signOperationPart`. The package includes a local co-signing flow. The deployment of a separately hosted policy service and offline signing interface is pending.

SQLite allocates a leaf in a serialized transaction, advances an independent monotonic anchor with compare-and-set, commits and only then calls the signer. Signatures are stored against the exact digest before release. A repeated request returns the stored bytes. An ambiguous reservation burns the leaf and requires a distinct authorized request. A mismatch between the journal and anchor closes the stateful path. The included SQLite anchor models a separate rollback domain. A real device or service needs an independently protected anchor.
