import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { exportInventory, MockResolver, nativeSigner, reconstructDescriptor } from "../sdk/keys.ts";
import { validateDescriptor } from "../sdk/protocol.ts";
import type { Descriptor } from "../sdk/protocol.ts";
import { testRoot } from "./local-roots.ts";

const output = new URL("../demo-output/", import.meta.url);
const genesis = validateDescriptor(JSON.parse(readFileSync(new URL("descriptor.json", output), "utf8")));
const roots = [testRoot(0), testRoot(1), testRoot(2)] as const;
const backend = nativeSigner();

async function deriveAll(): Promise<Descriptor[]> {
  const result: Descriptor[] = [];
  for (let first = 0; first < 100; first += 4) {
    const batch = await Promise.all(
      [0, 1, 2, 3].map(offset => reconstructDescriptor(backend, genesis, roots, BigInt(first + offset))),
    );
    result.push(...batch);
  }
  return result;
}

const start = performance.now();
const descriptors = await deriveAll();
const generationMs = Math.round(performance.now() - start);
const inventory = exportInventory(descriptors);
assert.equal(inventory, exportInventory(await deriveAll()));
assert.deepEqual(descriptors[0], genesis);
assert.equal(new Set(descriptors.flatMap(d => [d.keys[0].statefulKeyId, d.keys[1].statefulKeyId])).size, 200);
assert.equal(new Set(descriptors.flatMap(d => d.keys.map(role => role.statelessRoot))).size, 300);

const resolver = new MockResolver(inventory);
const allocated = descriptors.map((_, index) => resolver.resolve(`local-request-${index}`).address);
assert.equal(new Set(allocated).size, 100);
assert.equal(resolver.resolve("local-request-0").address, allocated[0]);
assert.throws(() => resolver.resolve("over-capacity"), /exhausted/);
for (const root of roots) assert.ok(!inventory.includes(root));
writeFileSync(new URL("inventory.json", output), inventory, { mode: 0o600 });
console.log(`Generated and reconstructed 100 public descriptors. Initial generation took ${generationMs} ms.`);
