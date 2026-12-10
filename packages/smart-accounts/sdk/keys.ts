import { spawn } from "node:child_process";
import { hkdfSync } from "node:crypto";
import { fileURLToPath } from "node:url";
import { getAddress, keccak256, size, sliceHex, toHex } from "viem";
import type { Hex } from "viem";
import {
  createDescriptor, LEAF_LIMIT, PROFILE, requireHex, STATEFUL_SIGNATURE_HEAD_SIZE, STATELESS_SIGNATURE_SIZE,
  validateDescriptor, ZERO_KEY,
} from "./protocol.ts";
import type { Descriptor, Installation, Mode, Role, RoleKeys } from "./protocol.ts";

export type KeyScope = {
  installation: Installation;
  accountIndex: bigint;
  keyEpoch: bigint;
  role: Role;
};
export type RoleSecrets = { stateful?: Hex; stateless: Hex };
export type SignerBackend = {
  statefulKey(seed: Hex): Promise<{ statefulPublicKey: Hex; commitment: Hex }>;
  statelessKey(seed: Hex): Promise<{ seed: Hex; root: Hex }>;
  signStateful(seed: Hex, digest: Hex, leaf: number): Promise<Hex>;
  signStateless(seed: Hex, digest: Hex): Promise<Hex>;
};

const domain = "Cable PQ account keys v1";

function derive(root: Hex, information: readonly string[]): Hex {
  const material = Buffer.from(requireHex(root, 32).slice(2), "hex");
  try {
    return toHex(new Uint8Array(hkdfSync("sha256", material, domain, JSON.stringify(information), 32)));
  } finally {
    material.fill(0);
  }
}

function scopeDomain(installation: Installation, accountIndex: bigint): string[] {
  if (
    !Number.isSafeInteger(installation.chainId) || installation.chainId < 1
    || accountIndex < 0n || accountIndex >= 1n << 64n
  ) throw new Error("Invalid derivation scope");
  return [
    PROFILE, String(installation.chainId), getAddress(installation.entryPoint).toLowerCase(),
    getAddress(installation.factory).toLowerCase(), accountIndex.toString(),
  ];
}

export function deriveRoleSecrets(root: Hex, scope: KeyScope): RoleSecrets {
  if (![0, 1, 2].includes(scope.role) || scope.keyEpoch <= 0n || scope.keyEpoch >= 1n << 64n) {
    throw new Error("Invalid role or key epoch");
  }
  const info = ["role", ...scopeDomain(scope.installation, scope.accountIndex), String(scope.role), scope.keyEpoch.toString()];
  return {
    stateful: scope.role === 2 ? undefined : derive(root, [...info, "shrincs-stateful"]),
    stateless: derive(root, [...info, "sphincs-stateless"]),
  };
}

export async function generateRole(backend: SignerBackend, secrets: RoleSecrets): Promise<RoleKeys> {
  const [stateful, stateless] = await Promise.all([
    secrets.stateful ? backend.statefulKey(secrets.stateful) : undefined,
    backend.statelessKey(secrets.stateless),
  ]);
  if (stateful) {
    requireHex(stateful.statefulPublicKey, 68);
    if (Number(sliceHex(stateful.statefulPublicKey, 64)) !== LEAF_LIMIT) throw new Error("Signer leaf budget mismatch");
  }
  return {
    statefulKeyId: stateful ? keccak256(sliceHex(stateful.statefulPublicKey, 0, 64)) : ZERO_KEY,
    statefulCommitment: stateful ? requireHex(stateful.commitment, 32) : ZERO_KEY,
    statelessSeed: requireHex(stateless.seed, 32),
    statelessRoot: requireHex(stateless.root, 32),
  };
}

export function deriveSalt(recoveryRoot: Hex, installation: Installation, accountIndex: bigint): Hex {
  return derive(recoveryRoot, ["salt", ...scopeDomain(installation, accountIndex)]);
}

// Used locally to demonstrate reconstruction. Each real role derives its own public
// configuration independently and shares only that configuration with the receiver.
export async function reconstructDescriptor(
  backend: SignerBackend,
  installation: Installation,
  roots: readonly [Hex, Hex, Hex],
  accountIndex: bigint,
): Promise<Descriptor> {
  if (new Set(roots.map(root => requireHex(root, 32))).size !== 3) throw new Error("Distinct role roots required");
  const deriveRole = (role: Role) => generateRole(
    backend, deriveRoleSecrets(roots[role], { installation, accountIndex, keyEpoch: 1n, role }),
  );
  const keys = await Promise.all([deriveRole(0), deriveRole(1), deriveRole(2)]);
  return createDescriptor(installation, deriveSalt(roots[2], installation, accountIndex), keys);
}

export function exportInventory(descriptors: readonly Descriptor[]): string {
  const normalized = descriptors.map(validateDescriptor);
  if (new Set(normalized.map(d => `${d.chainId}:${d.address}`)).size !== normalized.length) {
    throw new Error("Duplicate receiving descriptor");
  }
  return JSON.stringify(normalized, null, 2) + "\n";
}

export class MockResolver {
  #addresses: Descriptor[];
  #assigned = new Map<string, Descriptor>();

  constructor(inventory: string) {
    const descriptors = JSON.parse(inventory) as Descriptor[];
    this.#addresses = JSON.parse(exportInventory(descriptors));
  }

  resolve(requestId: string): Descriptor {
    if (!requestId) throw new Error("Missing allocation request ID");
    const existing = this.#assigned.get(requestId);
    if (existing) return structuredClone(existing);
    const next = this.#addresses[this.#assigned.size];
    if (!next) throw new Error("Receiving inventory exhausted");
    this.#assigned.set(requestId, next);
    return structuredClone(next);
  }
}

type Request = { action: string; digest?: Hex; leaf?: number };

export function nativeSigner(
  binary = fileURLToPath(new URL("../signer/target/release/cable-pq-research-signer", import.meta.url)),
): SignerBackend {
  async function invoke<T>(seed: Hex, request: Request): Promise<T> {
    seed = requireHex(seed, 32);
    return new Promise((resolve, reject) => {
      const child = spawn(binary, { stdio: ["pipe", "pipe", "ignore"], timeout: 120_000 });
      const chunks: Buffer[] = [];
      let length = 0;
      child.stdout.on("data", (chunk: Buffer) => {
        length += chunk.length;
        if (length > 256_000) {
          child.kill();
          reject(new Error("Native signer output too large"));
          return;
        }
        chunks.push(chunk);
      });
      child.stdin.on("error", reject);
      child.on("error", reject);
      child.on("close", (status) => {
        if (status !== 0) return reject(new Error("Native signer failed"));
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
        } catch {
          reject(new Error("Invalid native signer response"));
        }
      });
      child.stdin.end(JSON.stringify({ seed, request }));
    });
  }

  return {
    statefulKey: seed => invoke(seed, { action: "statefulKey" }),
    statelessKey: seed => invoke(seed, { action: "statelessKey" }),
    async signStateful(seed, digest, leaf) {
      const response = await invoke<{ signature: Hex }>(seed, { action: "signStateful", digest, leaf });
      return requireHex(response.signature, STATEFUL_SIGNATURE_HEAD_SIZE + 32 * leaf);
    },
    async signStateless(seed, digest) {
      const response = await invoke<{ signature: Hex }>(seed, { action: "signStateless", digest });
      return requireHex(response.signature, STATELESS_SIGNATURE_SIZE);
    },
  };
}

export function matchStatefulProof(signature: Hex, expected: RoleKeys, leaf: number): void {
  if (
    size(requireHex(signature)) !== STATEFUL_SIGNATURE_HEAD_SIZE + leaf * 32
    || keccak256(sliceHex(signature, 224, 288)) !== expected.statefulKeyId
    || sliceHex(signature, 352, 384) !== expected.statefulCommitment
    || Number(sliceHex(signature, STATEFUL_SIGNATURE_HEAD_SIZE - 32, STATEFUL_SIGNATURE_HEAD_SIZE)) !== leaf
  ) throw new Error("Native signer returned a different key or leaf");
}

export function secretForMode(secrets: RoleSecrets, mode: Mode): Hex {
  const seed = mode === 0 ? secrets.stateful : secrets.stateless;
  if (!seed) throw new Error("No key for the requested mode");
  return seed;
}
