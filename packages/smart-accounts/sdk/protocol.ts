import {
  concatHex, encodeAbiParameters, encodeFunctionData, getAddress, getCreate2Address, isHex,
  keccak256, parseAbi, parseAbiParameters, size, sliceHex, toHex,
} from "viem";
import type { Address, Hex } from "viem";

export const PROFILE = "shrincs-256s-keccak";
export const POLICY = "cable-2-of-3-v1";
export const ACCOUNT_VERSION = 1;
export const LEAF_LIMIT = 16;
export const STATELESS_USE_LIMIT = 1_048_576;
export const STATEFUL_SIGNATURE_HEAD_SIZE = 2752;
export const STATELESS_SIGNATURE_SIZE = 91_200;
export const ZERO_KEY = toHex(0, { size: 32 });

export type Role = 0 | 1 | 2;
export type Mode = 0 | 1;

export type RoleKeys = {
  statefulKeyId: Hex;
  statefulCommitment: Hex;
  statelessSeed: Hex;
  statelessRoot: Hex;
};
export type Roles = readonly [RoleKeys, RoleKeys, RoleKeys];

export type Installation = {
  chainId: number;
  entryPoint: Address;
  factory: Address;
  implementation: Address;
  statefulVerifier: Address;
  statelessVerifier: Address;
};
export type Descriptor = Installation & {
  version: 1;
  profile: typeof PROFILE;
  policy: typeof POLICY;
  salt: Hex;
  keys: Roles;
  address: Address;
};

export const factoryAbi = parseAbi([
  "struct RoleKeys { bytes32 statefulKeyId; bytes32 statefulCommitment; bytes32 statelessSeed; bytes32 statelessRoot; }",
  "function createAccount(bytes32 salt, RoleKeys[3] keys) returns (address)",
  "function predict(bytes32 salt, RoleKeys[3] keys) view returns (address)",
  "function implementation() view returns (address)",
]);
export const accountAbi = parseAbi([
  "struct RoleKeys { bytes32 statefulKeyId; bytes32 statefulCommitment; bytes32 statelessSeed; bytes32 statelessRoot; }",
  "struct Call { address target; uint256 value; bytes data; }",
  "function execute(uint64 expectedEpoch, Call[] calls)",
  "function rotate(uint64 expectedEpoch, RoleKeys[3] keys)",
  "function epoch() view returns (uint64)",
  "function roleKeys(uint8 role) view returns (RoleKeys)",
  "function lastLeaf(bytes32 keyId) view returns (uint32)",
  "function statelessUses(bytes32 keyId) view returns (uint32)",
  "function authorizationDigest(bytes32 userOpHash, uint64 expectedEpoch, bytes4 action, uint8 role, uint8 mode) view returns (bytes32)",
]);

const factorySaltTypes = parseAbiParameters(
  "uint32, bytes32, (bytes32 statefulKeyId, bytes32 statefulCommitment, bytes32 statelessSeed, bytes32 statelessRoot)[3]",
);

export function requireHex(value: unknown, length?: number): Hex {
  if (
    typeof value !== "string" || !isHex(value, { strict: true }) || value.length % 2 !== 0
    || (length !== undefined && size(value) !== length)
  ) throw new Error("Invalid hex length or encoding");
  return value.toLowerCase() as Hex;
}

export function validateRoles(keys: Roles): Roles {
  if (!Array.isArray(keys) || keys.length !== 3) throw new Error("Expected three ordered roles");
  const result = keys.map((role, index) => {
    const key = {
      statefulKeyId: requireHex(role.statefulKeyId, 32),
      statefulCommitment: requireHex(role.statefulCommitment, 32),
      statelessSeed: requireHex(role.statelessSeed, 32),
      statelessRoot: requireHex(role.statelessRoot, 32),
    };
    if (
      (key.statefulKeyId === ZERO_KEY) !== (index === 2)
      || (key.statefulCommitment === ZERO_KEY) !== (index === 2)
      || key.statelessSeed === ZERO_KEY || key.statelessRoot === ZERO_KEY
    ) throw new Error("Missing or unexpected signing key");
    return key;
  }) as [RoleKeys, RoleKeys, RoleKeys];
  if (
    result[0].statefulKeyId === result[1].statefulKeyId
    || result[0].statefulCommitment === result[1].statefulCommitment
    || new Set(result.map(role => role.statelessSeed)).size !== 3
    || new Set(result.map(role => role.statelessRoot)).size !== 3
  ) throw new Error("Roles must use distinct keys");
  return result;
}

export function createDescriptor(installation: Installation, salt: Hex, keys: Roles): Descriptor {
  if (!Number.isSafeInteger(installation.chainId) || installation.chainId <= 0) throw new Error("Invalid chain ID");
  const factory = getAddress(installation.factory);
  const implementation = getAddress(installation.implementation);
  const statefulVerifier = getAddress(installation.statefulVerifier);
  const statelessVerifier = getAddress(installation.statelessVerifier);
  const entryPoint = getAddress(installation.entryPoint);
  if (statefulVerifier === statelessVerifier) throw new Error("Expected distinct verifier contracts");
  keys = validateRoles(keys);
  salt = requireHex(salt, 32);
  const deploymentSalt = keccak256(encodeAbiParameters(factorySaltTypes, [ACCOUNT_VERSION, salt, keys]));
  // OpenZeppelin Clones.cloneDeterministic uses EIP-1167 creation bytecode.
  const bytecode = concatHex([
    "0x3d602d80600a3d3981f3363d3d373d3d3d363d73",
    implementation,
    "0x5af43d82803e903d91602b57fd5bf3",
  ]);
  return {
    chainId: installation.chainId,
    factory, implementation, statefulVerifier, statelessVerifier, entryPoint,
    version: ACCOUNT_VERSION, profile: PROFILE, policy: POLICY, salt, keys,
    address: getCreate2Address({ from: factory, salt: deploymentSalt, bytecode }),
  };
}

export function validateDescriptor(descriptor: Descriptor): Descriptor {
  if (descriptor.version !== ACCOUNT_VERSION || descriptor.profile !== PROFILE || descriptor.policy !== POLICY) {
    throw new Error("Unsupported account version or policy");
  }
  const normalized = createDescriptor(descriptor, descriptor.salt, descriptor.keys);
  if (normalized.address !== getAddress(descriptor.address)) throw new Error("Predicted address mismatch");
  return normalized;
}

export function factoryData(descriptor: Descriptor): Hex {
  return encodeFunctionData({ abi: factoryAbi, functionName: "createAccount", args: [descriptor.salt, descriptor.keys] });
}

export function encodeSigner(verifier: Address, opaqueKey: Hex): Hex {
  const key = requireHex(opaqueKey);
  if (size(key) !== 32 && size(key) !== 64) throw new Error("Unsupported opaque key length");
  return concatHex([getAddress(verifier), key]);
}

export type Proof = { role: Role; mode: Mode; signature: Hex };

function validateProof(proof: Proof): Proof {
  if (![0, 1, 2].includes(proof.role) || ![0, 1].includes(proof.mode) || (proof.role === 2 && proof.mode === 0)) {
    throw new Error("Unknown role or signature mode");
  }
  const signature = requireHex(proof.signature);
  const length = size(signature);
  if (proof.mode === 0) {
    if (length <= STATEFUL_SIGNATURE_HEAD_SIZE || length > STATEFUL_SIGNATURE_HEAD_SIZE + LEAF_LIMIT * 32
      || (length - STATEFUL_SIGNATURE_HEAD_SIZE) % 32 !== 0) {
      throw new Error("Invalid stateful signature size");
    }
  } else if (length !== STATELESS_SIGNATURE_SIZE) {
    throw new Error("Invalid stateless signature size");
  }
  return { role: proof.role, mode: proof.mode, signature };
}

export function encodeEnvelope(epoch: bigint, entries: readonly [Proof, Proof]): Hex {
  if (epoch <= 0n || epoch >= 1n << 64n) throw new Error("Invalid epoch");
  if (entries.length !== 2 || entries[0].role >= entries[1].role) throw new Error("Expected two distinct roles in order");
  return concatHex([
    "0x01", toHex(epoch, { size: 8 }),
    ...entries.map(entry => {
      const proof = validateProof(entry);
      return concatHex([
        toHex(proof.role, { size: 1 }), toHex(proof.mode, { size: 1 }),
        toHex(size(proof.signature), { size: 4 }), proof.signature,
      ]);
    }),
  ]);
}

export function decodeEnvelope(envelope: Hex): { epoch: bigint; entries: [Proof, Proof] } {
  envelope = requireHex(envelope);
  if (size(envelope) < 21 || sliceHex(envelope, 0, 1) !== "0x01") throw new Error("Invalid envelope");
  const epoch = BigInt(sliceHex(envelope, 1, 9));
  let offset = 9;
  const entries = [0, 1].map(() => {
    if (size(envelope) - offset < 6) throw new Error("Truncated proof header");
    const role = Number(sliceHex(envelope, offset, offset + 1)) as Role;
    const mode = Number(sliceHex(envelope, offset + 1, offset + 2)) as Mode;
    const end = offset + 6 + Number(sliceHex(envelope, offset + 2, offset + 6));
    if (end > size(envelope)) throw new Error("Truncated proof");
    const proof = { role, mode, signature: sliceHex(envelope, offset + 6, end) };
    offset = end;
    return proof;
  }) as [Proof, Proof];
  if (offset !== size(envelope) || encodeEnvelope(epoch, entries) !== envelope) throw new Error("Noncanonical envelope");
  return { epoch, entries };
}
