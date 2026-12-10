import { hexToBytes, sliceHex, toHex } from "viem";
import type { Hex } from "viem";
import type { SignerBackend } from "./keys.ts";
import { LEAF_LIMIT, PROFILE, requireHex, STATEFUL_SIGNATURE_HEAD_SIZE, STATELESS_SIGNATURE_SIZE } from "./protocol.ts";

type WasmKey = {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  free(): void;
};
type QuipWasm = {
  profileName(): string;
  shrincsKeygen(seed: Uint8Array, budget: number): WasmKey & { publicKeyCommitment: Uint8Array };
  sphincsPlusCKeygen(seed: Uint8Array): WasmKey;
  shrincsSignAtLeaf(digest: Uint8Array, key: Uint8Array, leaf: number): Uint8Array;
  sphincsPlusCSign(digest: Uint8Array, key: Uint8Array): Uint8Array;
};

/** Adapter for the raw Node WASM bindings built from the pinned Quip source. */
export function wasmSigner(wasm: QuipWasm): SignerBackend {
  if (wasm.profileName() !== PROFILE) throw new Error("Unexpected WASM profile");
  function withKey<Key extends WasmKey, Result>(
    seed: Hex, generate: (seed: Uint8Array) => Key, use: (key: Key) => Result,
  ): Result {
    const bytes = hexToBytes(requireHex(seed, 32));
    let key: Key | undefined;
    try {
      key = generate(bytes);
      return use(key);
    } finally {
      key?.free();
      bytes.fill(0);
    }
  }

  function signWith(key: WasmKey, sign: (secret: Uint8Array) => Uint8Array, length: number): Hex {
    const secret = key.secretKey;
    try {
      return requireHex(toHex(sign(secret)), length);
    } finally {
      secret.fill(0);
    }
  }

  return {
    async statefulKey(seed) {
      return withKey(seed, value => wasm.shrincsKeygen(value, LEAF_LIMIT), key => {
        const bundle = requireHex(toHex(key.publicKey), 164);
        return {
          statefulPublicKey: sliceHex(bundle, 0, 68),
          commitment: requireHex(toHex(key.publicKeyCommitment), 32),
        };
      });
    },
    async statelessKey(seed) {
      return withKey(seed, value => wasm.sphincsPlusCKeygen(value), key => {
        const publicKey = requireHex(toHex(key.publicKey), 64);
        return { seed: sliceHex(publicKey, 0, 32), root: sliceHex(publicKey, 32, 64) };
      });
    },
    async signStateful(seed, digest, leaf) {
      if (!Number.isInteger(leaf) || leaf < 1 || leaf > LEAF_LIMIT) throw new Error("Invalid reserved leaf");
      const message = hexToBytes(requireHex(digest, 32));
      return withKey(seed, value => wasm.shrincsKeygen(value, LEAF_LIMIT), key =>
        signWith(key, secret => wasm.shrincsSignAtLeaf(message, secret, leaf), STATEFUL_SIGNATURE_HEAD_SIZE + 32 * leaf));
    },
    async signStateless(seed, digest) {
      const message = hexToBytes(requireHex(digest, 32));
      return withKey(seed, value => wasm.sphincsPlusCKeygen(value), key =>
        signWith(key, secret => wasm.sphincsPlusCSign(message, secret), STATELESS_SIGNATURE_SIZE));
    },
  };
}
