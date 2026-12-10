import { closeSync, constants, fstatSync, fsyncSync, openSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { Hex } from "viem";
import { LEAF_LIMIT, requireHex } from "./protocol.ts";

/** Advance must be an atomic, durable compare-and-set in an independent rollback domain. */
export interface MonotonicAnchor {
  current(keyId: Hex): number | undefined;
  initialize(keyId: Hex): void;
  advance(keyId: Hex, previous: number, next: number): void;
}

function openDatabase(path: string): DatabaseSync {
  const descriptor = openSync(path, constants.O_CREAT | constants.O_RDWR | constants.O_NOFOLLOW, 0o600);
  try {
    const status = fstatSync(descriptor);
    if (!status.isFile() || (status.mode & 0o077) !== 0) throw new Error("Database requires a private regular file");
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
  const parent = openSync(dirname(path), "r");
  try {
    fsyncSync(parent);
  } finally {
    closeSync(parent);
  }
  const database = new DatabaseSync(path);
  try {
    database.exec("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = DELETE; PRAGMA synchronous = EXTRA; PRAGMA foreign_keys = ON");
    return database;
  } catch (error) {
    database.close();
    throw error;
  }
}

/** Local demonstration anchor. Backing it up with the journal defeats rollback detection. */
export class SqliteAnchor implements MonotonicAnchor {
  #db: DatabaseSync;

  constructor(path: string) {
    this.#db = openDatabase(path);
    this.#db.exec(`
      CREATE TABLE IF NOT EXISTS anchors (
        key_id TEXT PRIMARY KEY,
        high_water INTEGER NOT NULL CHECK(high_water >= 0)
      ) STRICT
    `);
  }

  current(keyId: Hex): number | undefined {
    return this.#db.prepare("SELECT high_water FROM anchors WHERE key_id = ?").get(keyId)?.high_water as number | undefined;
  }

  initialize(keyId: Hex): void {
    this.#db.prepare("INSERT INTO anchors (key_id, high_water) VALUES (?, 0)").run(keyId);
  }

  advance(keyId: Hex, previous: number, next: number): void {
    if (next !== previous + 1) throw new Error("Invalid anchor advance");
    const result = this.#db.prepare("UPDATE anchors SET high_water = ? WHERE key_id = ? AND high_water = ?");
    if (result.run(next, keyId, previous).changes !== 1) throw new Error("Anchor state changed");
  }

  close(): void {
    this.#db.close();
  }
}

type Reservation = { leaf: number; signature: Hex | null };

export class LeafJournal {
  #db: DatabaseSync;
  #anchor: MonotonicAnchor;

  constructor(path: string, anchor: MonotonicAnchor) {
    this.#db = openDatabase(path);
    this.#anchor = anchor;
    this.#db.exec(`
      CREATE TABLE IF NOT EXISTS keys (
        key_id TEXT PRIMARY KEY,
        high_water INTEGER NOT NULL CHECK(high_water >= 0),
        disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0, 1))
      ) STRICT;
      CREATE TABLE IF NOT EXISTS reservations (
        key_id TEXT NOT NULL REFERENCES keys(key_id),
        digest TEXT NOT NULL,
        leaf INTEGER NOT NULL CHECK(leaf > 0),
        signature TEXT,
        PRIMARY KEY (key_id, digest),
        UNIQUE (key_id, leaf)
      ) STRICT
    `);
  }

  close(): void {
    this.#db.close();
  }

  /** Provision a freshly generated public key once, before the first signing request. */
  provision(keyId: Hex): void {
    keyId = requireHex(keyId, 32);
    this.#transaction(() => {
      if (this.#anchor.current(keyId) !== undefined) throw new Error("Key already exists in the anchor");
      this.#db.prepare("INSERT INTO keys (key_id, high_water) VALUES (?, 0)").run(keyId);
      this.#anchor.initialize(keyId);
    });
  }

  disable(keyId: Hex): void {
    keyId = requireHex(keyId, 32);
    this.#transaction(() => {
      const key = this.#db.prepare("SELECT disabled FROM keys WHERE key_id = ?").get(keyId);
      if (key?.disabled === 1) return;
      const current = this.#checkAnchor(keyId);
      this.#db.prepare("UPDATE keys SET disabled = 1, high_water = ? WHERE key_id = ?").run(current + 1, keyId);
      this.#anchor.advance(keyId, current, current + 1);
    });
  }

  async sign(
    keyId: Hex,
    digest: Hex,
    signAtLeaf: (leaf: number) => Promise<Hex>,
    check: (signature: Hex, leaf: number) => void,
  ): Promise<Hex> {
    keyId = requireHex(keyId, 32);
    digest = requireHex(digest, 32);
    const reserved = this.#transaction(() => this.#reserve(keyId, digest));
    if (reserved.signature) {
      check(reserved.signature, reserved.leaf);
      return reserved.signature;
    }

    // The local commit and independent CAS have both completed. A signer
    // crash or failed result leaves this digest pending and the leaf burned.
    const signature = requireHex(await signAtLeaf(reserved.leaf));
    check(signature, reserved.leaf);
    this.#transaction(() => {
      this.#checkAnchor(keyId);
      const updated = this.#db.prepare(`
        UPDATE reservations SET signature = ?
        WHERE key_id = ? AND digest = ? AND leaf = ? AND signature IS NULL
      `).run(signature, keyId, digest, reserved.leaf);
      if (updated.changes !== 1) throw new Error("Reservation changed before recording signature");
    });
    return signature;
  }

  #checkAnchor(keyId: Hex): number {
    const key = this.#db.prepare("SELECT high_water, disabled FROM keys WHERE key_id = ?").get(keyId);
    if (!key || key.disabled !== 0 || this.#anchor.current(keyId) !== key.high_water) {
      throw new Error("Uncertain signing state. Rotate using the stateless recovery policy.");
    }
    return key.high_water as number;
  }

  #reserve(keyId: Hex, digest: Hex): Reservation {
    const current = this.#checkAnchor(keyId);
    const existing = this.#db.prepare("SELECT leaf, signature FROM reservations WHERE key_id = ? AND digest = ?")
      .get(keyId, digest) as Reservation | undefined;
    if (existing) {
      if (existing.signature === null) throw new Error("Digest has an incomplete reservation. This leaf is burned.");
      return existing;
    }
    const leaf = current + 1;
    if (leaf > LEAF_LIMIT) throw new Error("Stateful key exhausted");
    this.#db.prepare("INSERT INTO reservations (key_id, digest, leaf) VALUES (?, ?, ?)").run(keyId, digest, leaf);
    this.#db.prepare("UPDATE keys SET high_water = ? WHERE key_id = ?").run(leaf, keyId);
    // If the process stops here after the CAS, the resulting mismatch
    // freezes the key. It is unsafe to repair it from an older snapshot.
    this.#anchor.advance(keyId, current, leaf);
    return { leaf, signature: null };
  }

  #transaction<T>(run: () => T): T {
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      const result = run();
      this.#db.exec("COMMIT");
      return result;
    } catch (error) {
      if (this.#db.isTransaction) this.#db.exec("ROLLBACK");
      throw error;
    }
  }
}
