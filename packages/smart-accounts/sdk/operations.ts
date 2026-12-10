import {
  decodeFunctionData, encodeAbiParameters, encodeFunctionData, getAddress,
  keccak256, parseAbiParameters, size, sliceHex, stringToHex,
} from "viem";
import type { Address, Hex } from "viem";
import { entryPoint08Abi, getUserOperationHash, toPackedUserOperation } from "viem/account-abstraction";
import type { UserOperation } from "viem/account-abstraction";
import { matchStatefulProof, secretForMode } from "./keys.ts";
import type { RoleSecrets, SignerBackend } from "./keys.ts";
import type { LeafJournal } from "./journal.ts";
import {
  accountAbi, decodeEnvelope, encodeEnvelope, factoryData, requireHex, validateDescriptor, validateRoles,
} from "./protocol.ts";
import type { Descriptor, Mode, Proof, Role, Roles } from "./protocol.ts";

export type Operation = UserOperation<"0.8">;
export type Call = { target: Address; value: bigint; data: Hex };
export type Action =
  | { kind: "execute"; calls: readonly Call[] }
  | { kind: "rotate"; keys: Roles };
export type Gas = Pick<Operation, "callGasLimit" | "verificationGasLimit" | "preVerificationGas" | "maxFeePerGas" | "maxPriorityFeePerGas">;
export type PolicyState = { epoch: bigint; keys: Roles; deployed: boolean };

type Intent = {
  userOpHash: Hex;
  epoch: bigint;
  action: Action;
  selector: Hex;
  digest: Hex;
};
export type Approval = Intent & { operation: Readonly<Operation>; role: Role; mode: Mode };
export type SignedPart = Proof & { userOpHash: Hex; epoch: bigint };

const authorizationType = keccak256(stringToHex(
  "CableAuthorizationV1(uint256 chainId,address entryPoint,address account,bytes32 userOpHash,uint64 epoch,bytes4 action,uint8 role,uint8 mode)",
));
const authorizationTypes = parseAbiParameters("bytes32, uint256, address, address, bytes32, uint64, bytes4, uint8, uint8");
const packedTypes = parseAbiParameters(
  "(address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature)",
);

function bounded(value: bigint, bits: bigint, field: string): void {
  if (typeof value !== "bigint" || value < 0n || value >= 1n << bits) throw new Error(`Invalid ${field}`);
}

function validateGas(gas: Gas): void {
  bounded(gas.callGasLimit, 120n, "call gas limit");
  bounded(gas.verificationGasLimit, 120n, "verification gas limit");
  bounded(gas.preVerificationGas, 120n, "pre-verification gas");
  bounded(gas.maxFeePerGas, 120n, "max fee");
  bounded(gas.maxPriorityFeePerGas, 120n, "priority fee");
  if (
    gas.maxPriorityFeePerGas > gas.maxFeePerGas || gas.callGasLimit === 0n
    || gas.verificationGasLimit === 0n || gas.preVerificationGas === 0n
  ) throw new Error("Invalid operation gas or fees");
}

function encodeAction(descriptor: Descriptor, epoch: bigint, action: Action): Hex {
  bounded(epoch, 64n, "epoch");
  if (epoch === 0n) throw new Error("Invalid epoch");
  if (action.kind === "rotate") {
    return encodeFunctionData({ abi: accountAbi, functionName: "rotate", args: [epoch, validateRoles(action.keys)] });
  }
  if (action.calls.length === 0) throw new Error("Expected at least one call");
  const calls = action.calls.map(call => {
    bounded(call.value, 256n, "call value");
    const target = getAddress(call.target);
    if (target === descriptor.address || BigInt(target) === 0n) throw new Error("Invalid call target");
    return { target, value: call.value, data: requireHex(call.data) };
  });
  return encodeFunctionData({ abi: accountAbi, functionName: "execute", args: [epoch, calls] });
}

export function buildOperation(
  descriptor: Descriptor, state: PolicyState, nonce: bigint, action: Action, gas: Gas,
): Operation {
  descriptor = validateDescriptor(descriptor);
  bounded(nonce, 256n, "nonce");
  validateGas(gas);
  return {
    sender: descriptor.address,
    nonce,
    callData: encodeAction(descriptor, state.epoch, action),
    callGasLimit: gas.callGasLimit,
    verificationGasLimit: gas.verificationGasLimit,
    preVerificationGas: gas.preVerificationGas,
    maxFeePerGas: gas.maxFeePerGas,
    maxPriorityFeePerGas: gas.maxPriorityFeePerGas,
    signature: "0x",
    ...(state.deployed ? {} : { factory: descriptor.factory, factoryData: factoryData(descriptor) }),
  };
}

export function userOpHash(descriptor: Descriptor, operation: Operation): Hex {
  return getUserOperationHash({
    userOperation: operation, entryPointVersion: "0.8",
    entryPointAddress: descriptor.entryPoint, chainId: descriptor.chainId,
  });
}

function inspect(descriptor: Descriptor, state: PolicyState, operation: Operation, role: Role, mode: Mode): Intent {
  if (![0, 1, 2].includes(role) || ![0, 1].includes(mode) || (role === 2 && mode !== 1)) {
    throw new Error("Invalid signing role or mode");
  }
  if (getAddress(operation.sender) !== descriptor.address || operation.signature !== "0x") {
    throw new Error("Unexpected operation sender or signature");
  }
  if (
    operation.authorization !== undefined || operation.paymaster !== undefined || operation.paymasterData !== undefined
    || operation.paymasterVerificationGasLimit !== undefined || operation.paymasterPostOpGasLimit !== undefined
  ) throw new Error("Unsupported operation authorization or sponsorship");
  if (state.deployed) {
    if (operation.factory !== undefined || operation.factoryData !== undefined) throw new Error("Unexpected factory data");
  } else if (
    state.epoch !== 1n || !operation.factory || getAddress(operation.factory) !== descriptor.factory
    || operation.factoryData !== factoryData(descriptor)
    || JSON.stringify(validateRoles(state.keys)) !== JSON.stringify(descriptor.keys)
  ) throw new Error("Counterfactual policy or factory data mismatch");

  bounded(operation.nonce, 256n, "nonce");
  validateGas(operation);
  const decoded = decodeFunctionData({ abi: accountAbi, data: requireHex(operation.callData) });
  let action: Action;
  if (decoded.functionName === "execute") {
    if (role === 2 || mode === 1) throw new Error("Stateless recovery can authorize rotation only");
    action = { kind: "execute", calls: decoded.args[1] };
  } else if (decoded.functionName === "rotate") {
    const keys = validateRoles(decoded.args[1]);
    if (JSON.stringify(keys) === JSON.stringify(state.keys)) throw new Error("Rotation requires changed keys");
    for (const [index, key] of keys.entries()) {
      const previous = state.keys[index];
      if (key.statefulKeyId === previous.statefulKeyId && key.statefulCommitment !== previous.statefulCommitment) {
        throw new Error("A stateful commitment change requires a fresh key");
      }
    }
    action = { kind: "rotate", keys };
  } else {
    throw new Error("Unsupported account action");
  }
  if (decoded.args[0] !== state.epoch || encodeAction(descriptor, state.epoch, action) !== operation.callData.toLowerCase()) {
    throw new Error("Epoch mismatch or noncanonical action");
  }

  const hash = userOpHash(descriptor, operation);
  const selector = sliceHex(operation.callData, 0, 4);
  const digest = keccak256(encodeAbiParameters(authorizationTypes, [
    authorizationType, BigInt(descriptor.chainId), descriptor.entryPoint, descriptor.address, hash,
    state.epoch, selector, role, mode,
  ]));
  return { userOpHash: hash, epoch: state.epoch, action, selector, digest };
}

export async function signOperationPart(options: {
  descriptor: Descriptor;
  state: PolicyState;
  operation: Operation;
  role: Role;
  mode: Mode;
  secrets: RoleSecrets;
  backend: SignerBackend;
  journal?: LeafJournal;
  approve: (intent: Approval) => boolean | Promise<boolean>;
}): Promise<SignedPart> {
  const { role, mode, backend, journal } = options;
  const descriptor = validateDescriptor(options.descriptor);
  const state = { ...options.state, keys: validateRoles(options.state.keys) };
  const operation = structuredClone(options.operation);
  const intent = inspect(descriptor, state, operation, role, mode);
  const expected = state.keys[role];
  const seed = requireHex(secretForMode(options.secrets, mode), 32);
  if (!await options.approve(structuredClone({ ...intent, role, mode, operation }))) {
    throw new Error("Role declined to authorize operation");
  }

  let signature: Hex;
  if (mode === 0) {
    if (!journal) throw new Error("Stateful signing requires an active leaf journal");
    signature = await journal.sign(
      expected.statefulKeyId,
      intent.digest,
      leaf => backend.signStateful(seed, intent.digest, leaf),
      (signature, leaf) => matchStatefulProof(signature, expected, leaf),
    );
  } else {
    const publicKey = await backend.statelessKey(seed);
    if (publicKey.seed !== expected.statelessSeed || publicKey.root !== expected.statelessRoot) {
      throw new Error("Stateless key does not match the authorized role");
    }
    signature = await backend.signStateless(seed, intent.digest);
  }
  return { role, mode, signature, userOpHash: intent.userOpHash, epoch: intent.epoch };
}

export function combineOperationParts(
  descriptor: Descriptor, state: PolicyState, operation: Operation, parts: readonly [SignedPart, SignedPart],
): Operation {
  descriptor = validateDescriptor(descriptor);
  const first = parts[0].role < parts[1].role ? parts[0] : parts[1];
  const second = first === parts[0] ? parts[1] : parts[0];
  const intent = inspect(descriptor, state, operation, first.role, first.mode);
  for (const part of [first, second]) {
    if (part.epoch !== intent.epoch || part.userOpHash !== intent.userOpHash) {
      throw new Error("Signature does not match the operation");
    }
  }
  const normal = first.role === 0 && first.mode === 0 && second.role === 1 && second.mode === 0;
  const recovery = first.role < 2 && second.role === 2 && second.mode === 1 && intent.action.kind === "rotate";
  if (!normal && !recovery) throw new Error("Unauthorized signer combination");
  return { ...operation, signature: encodeEnvelope(intent.epoch, [first, second]) };
}

export function canonicalMempoolLimits(operation: Operation): { bytes: number; issues: string[] } {
  const bytes = size(encodeAbiParameters(packedTypes, [toPackedUserOperation(operation)]));
  const issues: string[] = [];
  if (bytes > 8192) issues.push("Packed UserOperation exceeds 8192 bytes");
  if (operation.verificationGasLimit >= 500_000n) issues.push("Verification gas limit must be below 500000");
  return { bytes, issues };
}

export function directEntryPointTransaction(
  descriptor: Descriptor, operation: Operation, beneficiary: Address,
): { to: Address; data: Hex } {
  descriptor = validateDescriptor(descriptor);
  if (getAddress(operation.sender) !== descriptor.address) throw new Error("Unexpected operation sender");
  if (BigInt(getAddress(beneficiary)) === 0n) throw new Error("EntryPoint beneficiary is required");
  decodeEnvelope(operation.signature);
  return {
    to: descriptor.entryPoint,
    data: encodeFunctionData({
      abi: entryPoint08Abi, functionName: "handleOps", args: [[toPackedUserOperation(operation)], beneficiary],
    }),
  };
}

export async function submitToBundler(
  rpc: { request(parameters: { method: string; params: readonly unknown[] }): Promise<unknown> },
  descriptor: Descriptor,
  operation: Operation,
): Promise<Hex> {
  const { issues } = canonicalMempoolLimits(operation);
  if (issues.length) throw new Error(issues.join(". "));
  const data = Object.fromEntries(
    Object.entries(operation).flatMap(([key, value]) => {
      if (value === undefined) return [];
      return [[key, typeof value === "bigint" ? `0x${value.toString(16)}` : value]];
    }),
  );
  return requireHex(await rpc.request({ method: "eth_sendUserOperation", params: [data, descriptor.entryPoint] }), 32);
}
