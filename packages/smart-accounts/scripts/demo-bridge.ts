import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createRequire } from "node:module";
import { performance } from "node:perf_hooks";
import {
  decodeAbiParameters, decodeFunctionData, encodeAbiParameters, getAddress, keccak256,
  parseAbiParameters, sliceHex,
} from "viem";
import type { Address, Hex } from "viem";
import { toPackedUserOperation } from "viem/account-abstraction";
import { deriveRoleSecrets, generateRole, nativeSigner, reconstructDescriptor } from "../sdk/keys.ts";
import { LeafJournal, SqliteAnchor } from "../sdk/journal.ts";
import {
  buildOperation, canonicalMempoolLimits, combineOperationParts, directEntryPointTransaction,
  signOperationPart, userOpHash,
} from "../sdk/operations.ts";
import type { Action } from "../sdk/operations.ts";
import { accountAbi, requireHex, validateDescriptor } from "../sdk/protocol.ts";
import type { Descriptor, Installation, Mode, Role, RoleKeys, Roles } from "../sdk/protocol.ts";
import { wasmSigner } from "../sdk/wasm.ts";
import { testRoot } from "./local-roots.ts";

const directory = process.env.CABLE_DEMO_DIRECTORY;
if (!directory) throw new Error("Run the local demo through npm run demo");
const descriptorPath = join(directory, "descriptor.json");
const wasmPath = process.env.CABLE_WASM_MODULE;
const backend = wasmPath ? wasmSigner(createRequire(import.meta.url)(wasmPath)) : nativeSigner();
const roleTuple = "(bytes32 statefulKeyId, bytes32 statefulCommitment, bytes32 statelessSeed, bytes32 statelessRoot)";
const packedTuple = "(address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature)";
const installationTypes = parseAbiParameters("uint256, address, address, address, address, address");
const descriptorTypes = parseAbiParameters(`bytes32, ${roleTuple}[3], address, uint256`);
const keyTypes = parseAbiParameters(`${roleTuple}`);
const keyRequestTypes = parseAbiParameters("uint8, uint64");
const signRequestTypes = parseAbiParameters(`${packedTuple}, uint64, ${roleTuple}[3], uint8[2], uint8[2], uint64[2], address`);
const signatureTypes = parseAbiParameters("bytes, bytes32, uint256, uint256, bytes32");

function roleSecrets(installation: Installation, role: Role, keyEpoch: bigint) {
  return deriveRoleSecrets(testRoot(role, keyEpoch), { installation, role, keyEpoch, accountIndex: 0n });
}

function withJournal<T>(role: Role, use: (journal: LeafJournal) => Promise<T> | T): Promise<T> {
  const anchor = new SqliteAnchor(join(directory!, `anchor-${role}.sqlite`));
  const journal = new LeafJournal(join(directory!, `journal-${role}.sqlite`), anchor);
  return Promise.resolve().then(() => use(journal)).finally(() => {
    journal.close();
    anchor.close();
  });
}

async function provision(role: Role, keys: RoleKeys): Promise<void> {
  if (role !== 2) await withJournal(role, journal => journal.provision(keys.statefulKeyId));
}

async function bridge(command: string, request: Hex): Promise<Hex> {
  if (command === "setup") {
    const [chain, entryPoint, factory, implementation, statefulVerifier, statelessVerifier] =
      decodeAbiParameters(installationTypes, request);
    if (chain !== 31337n) throw new Error("The demo only uses Foundry's local chain");
    const installation = { chainId: Number(chain), entryPoint, factory, implementation, statefulVerifier, statelessVerifier };
    const start = performance.now();
    const descriptor = await reconstructDescriptor(backend, installation, [testRoot(0), testRoot(1), testRoot(2)], 0n);
    const keygenMs = BigInt(Math.round(performance.now() - start));
    for (const role of [0, 1] as const) await provision(role, descriptor.keys[role]);
    writeFileSync(descriptorPath, JSON.stringify(descriptor, null, 2) + "\n", { mode: 0o600 });
    return encodeAbiParameters(descriptorTypes, [descriptor.salt, descriptor.keys, descriptor.address, keygenMs]);
  }

  const descriptor = validateDescriptor(JSON.parse(readFileSync(descriptorPath, "utf8")) as Descriptor);
  if (command === "key") {
    const [role, generation] = decodeAbiParameters(keyRequestTypes, request) as [Role, bigint];
    const keys = await generateRole(backend, roleSecrets(descriptor, role, generation));
    await provision(role, keys);
    return encodeAbiParameters(keyTypes, [keys]);
  }
  if (command !== "sign") throw new Error("Unknown demo command");
  const [packed, epoch, keys, roles, modes, generations, beneficiary] = decodeAbiParameters(signRequestTypes, request);
  const state = { epoch, keys: keys as Roles, deployed: packed.initCode === "0x" };
  const decoded = decodeFunctionData({ abi: accountAbi, data: packed.callData });
  let action: Action;
  if (decoded.functionName === "execute") action = { kind: "execute", calls: decoded.args[1] };
  else if (decoded.functionName === "rotate") action = { kind: "rotate", keys: decoded.args[1] };
  else throw new Error("Unsupported demo action");
  const operation = buildOperation(descriptor, state, packed.nonce, action, {
    callGasLimit: BigInt(sliceHex(packed.accountGasLimits, 16)),
    verificationGasLimit: BigInt(sliceHex(packed.accountGasLimits, 0, 16)),
    preVerificationGas: packed.preVerificationGas,
    maxFeePerGas: BigInt(sliceHex(packed.gasFees, 16)),
    maxPriorityFeePerGas: BigInt(sliceHex(packed.gasFees, 0, 16)),
  });
  const expected = encodeAbiParameters([signRequestTypes[0]], [packed]);
  const actual = encodeAbiParameters([signRequestTypes[0]], [toPackedUserOperation(operation)]);
  if (expected.toLowerCase() !== actual.toLowerCase() || getAddress(packed.sender) !== descriptor.address) throw new Error("Packed UserOperation drift");

  const start = performance.now();
  function sign(index: number) {
    const role = roles[index] as Role;
    const mode = modes[index] as Mode;
    const options = {
      descriptor, state, operation, role, mode, backend,
      secrets: roleSecrets(descriptor, role, generations[index]),
      approve: () => true, // Public test keys and a local-only simulation.
    };
    return mode === 0
      ? withJournal(role, journal => signOperationPart({ ...options, journal }))
      : signOperationPart(options);
  }
  const parts = await Promise.all([sign(0), sign(1)]);
  const signed = combineOperationParts(descriptor, state, operation, parts);
  const signingMs = BigInt(Math.round(performance.now() - start));
  const { bytes } = canonicalMempoolLimits(signed);
  const direct = directEntryPointTransaction(descriptor, signed, beneficiary);
  return encodeAbiParameters(signatureTypes, [
    signed.signature, userOpHash(descriptor, signed), BigInt(bytes), signingMs, keccak256(direct.data),
  ]);
}

const [, , command, request] = process.argv;
process.stdout.write(await bridge(command, requireHex(request)));
