import assert from "node:assert/strict";
import { test } from "node:test";
import { getAddress, toHex } from "viem";
import { deriveRoleSecrets, exportInventory, MockResolver } from "./keys.ts";
import { buildOperation, canonicalMempoolLimits, combineOperationParts, submitToBundler, userOpHash } from "./operations.ts";
import type { Gas, PolicyState } from "./operations.ts";
import { createDescriptor, decodeEnvelope, encodeEnvelope, encodeSigner, validateDescriptor } from "./protocol.ts";
import type { Installation, Proof, Roles } from "./protocol.ts";

const address = (n: number) => getAddress(toHex(n, { size: 20 }));
const word = (n: number) => toHex(n, { size: 32 });
const installation: Installation = {
  chainId: 31337, entryPoint: address(1), factory: address(2), implementation: address(3),
  statefulVerifier: address(4), statelessVerifier: address(5),
};
const keys: Roles = [
  { statefulKeyId: word(6), statefulCommitment: word(7), statelessSeed: word(8), statelessRoot: word(9) },
  { statefulKeyId: word(10), statefulCommitment: word(11), statelessSeed: word(12), statelessRoot: word(13) },
  { statefulKeyId: word(0), statefulCommitment: word(0), statelessSeed: word(14), statelessRoot: word(15) },
];
const descriptor = createDescriptor(installation, word(16), keys);
const state: PolicyState = { epoch: 1n, deployed: false, keys };
const gas: Gas = {
  callGasLimit: 120_000n, verificationGasLimit: 490_000n, preVerificationGas: 180_000n,
  maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n,
};
const payment = { kind: "execute", calls: [{ target: address(17), value: 1n, data: "0x" }] } as const;

test("descriptor determinism, key separation, mock allocation and public export", () => {
  const alternate = createDescriptor(installation, word(18), keys);
  assert.notEqual(alternate.address, descriptor.address);
  assert.throws(() => validateDescriptor({ ...descriptor, address: alternate.address }), /mismatch/);
  assert.throws(() => createDescriptor(installation, word(18), [keys[0], keys[0], keys[2]]), /distinct/);
  const scope = { installation, accountIndex: 0n, keyEpoch: 1n, role: 0 as const };
  const secret = deriveRoleSecrets(word(20), scope);
  assert.notEqual(secret.stateful, secret.stateless);
  assert.deepEqual(secret, deriveRoleSecrets(word(20), scope));
  assert.notEqual(secret.stateful, deriveRoleSecrets(word(20), { ...scope, accountIndex: 1n }).stateful);
  assert.notEqual(secret.stateless, deriveRoleSecrets(word(20), { ...scope, keyEpoch: 2n }).stateless);
  assert.notEqual(secret.stateless, deriveRoleSecrets(word(20), { ...scope, role: 1 }).stateless);
  assert.notEqual(secret.stateless, deriveRoleSecrets(word(20), { ...scope, installation: { ...installation, chainId: 1 } }).stateless);
  const data = exportInventory([{ ...descriptor, secret } as typeof descriptor, alternate]);
  assert.ok(!data.includes(secret.stateless));
  const resolver = new MockResolver(data);
  assert.equal(resolver.resolve("first").address, descriptor.address);
  assert.equal(resolver.resolve("first").address, descriptor.address);
  assert.equal(resolver.resolve("second").address, alternate.address);
  assert.throws(() => resolver.resolve("third"), /exhausted/);
  assert.equal(encodeSigner(installation.statefulVerifier, keys[0].statefulCommitment).length, 106);
});

test("envelope codec handles distinct role proofs and rejects malformed frames", () => {
  const parts: [Proof, Proof] = [
    { role: 0, mode: 0, signature: toHex(0, { size: 2784 }) },
    { role: 1, mode: 0, signature: toHex(0, { size: 2816 }) },
  ];
  const envelope = encodeEnvelope(3n, parts);
  assert.deepEqual(decodeEnvelope(envelope), { epoch: 3n, entries: parts });
  assert.throws(() => decodeEnvelope(`${envelope}00`), /Noncanonical/);
  assert.throws(() => decodeEnvelope(envelope.slice(0, -2) as typeof envelope), /Truncated/);
  assert.throws(() => encodeEnvelope(3n, [parts[0], parts[0]]), /distinct/);
  assert.throws(() => encodeEnvelope(0n, parts), /epoch/);
});

test("fee changes need new proofs and canonical bundler limits reject large operations", async () => {
  const operation = buildOperation(descriptor, state, 0n, payment, gas);
  const hash = userOpHash(descriptor, operation);
  const replacement = { ...operation, maxFeePerGas: operation.maxFeePerGas + 1n };
  assert.notEqual(hash, userOpHash(descriptor, replacement));
  assert.notEqual(hash, userOpHash({ ...descriptor, entryPoint: address(18) }, operation));
  assert.notEqual(hash, userOpHash({ ...descriptor, chainId: 1 }, operation));
  const signature = toHex(0, { size: 2784 });
  const first = { role: 0, mode: 0, epoch: 1n, userOpHash: hash, signature } as const;
  const second = { ...first, role: 1 } as const;
  assert.throws(() => combineOperationParts(descriptor, state, replacement, [first, second]), /match/);
  const signed = combineOperationParts(descriptor, state, operation, [second, first]);
  assert.deepEqual(canonicalMempoolLimits(signed).issues, []);
  const tooLarge = { ...signed, signature: toHex(0, { size: 91_200 }), verificationGasLimit: 500_000n };
  const rpc = { request: async () => assert.fail("Sent a known-incompatible operation to the bundler") };
  await assert.rejects(submitToBundler(rpc, descriptor, tooLarge), /8192 bytes.*500000/);
});
