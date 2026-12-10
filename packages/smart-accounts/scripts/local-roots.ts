import { keccak256, stringToHex } from "viem";
import type { Hex } from "viem";
import type { Role } from "../sdk/protocol.ts";

export function testRoot(role: Role, generation = 1n): Hex {
  return keccak256(stringToHex(`PUBLIC INSECURE CABLE LOCAL DEMO ROOT/${role}/${generation}`));
}
