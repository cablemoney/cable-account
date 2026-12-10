import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { toHex } from "viem";
import { LeafJournal, SqliteAnchor } from "./journal.ts";

const word = (value: number) => toHex(value, { size: 32 });
const key = word(500);
const check = () => {};

function fixture(t: { after: (callback: () => void) => void }) {
  const directory = mkdtempSync(join(tmpdir(), "cable-leaf-test-"));
  const path = join(directory, "journal.sqlite");
  const anchor = new SqliteAnchor(join(directory, "anchor.sqlite"));
  t.after(() => {
    anchor.close();
    rmSync(directory, { recursive: true, force: true });
  });
  return { directory, path, anchor, open: () => new LeafJournal(path, anchor) };
}

test("concurrent handles allocate distinct leaves and rebroadcast stored bytes", async t => {
  const f = fixture(t);
  const a = f.open();
  const b = f.open();
  try {
    a.provision(key);
    const used: number[] = [];
    const sign = async (leaf: number) => {
      used.push(leaf);
      await new Promise(resolve => setImmediate(resolve));
      return word(leaf);
    };
    const pending = a.sign(key, word(1), sign, check);
    await assert.rejects(b.sign(key, word(1), sign, check), /incomplete reservation/);
    const [first, second] = await Promise.all([pending, b.sign(key, word(2), sign, check)]);
    assert.deepEqual(used, [1, 2]);
    assert.notEqual(first, second);
    assert.equal(await b.sign(key, word(1), sign, check), first);
    assert.deepEqual(used, [1, 2]);
  } finally {
    a.close();
    b.close();
  }
});

test("dropped operations and crashed signing burn leaves through restart", async t => {
  const f = fixture(t);
  let journal = f.open();
  try {
    journal.provision(key);
    await assert.rejects(journal.sign(key, word(1), async () => { throw new Error("crash"); }, check), /crash/);
    journal.close();
    journal = f.open();
    await assert.rejects(journal.sign(key, word(1), async () => word(1), check), /incomplete reservation/);
    assert.equal(await journal.sign(key, word(2), async leaf => word(leaf), check), word(2));
    assert.equal(await journal.sign(key, word(3), async leaf => word(leaf), check), word(3));
    assert.equal(await journal.sign(key, word(2), async () => assert.fail("resigned"), check), word(2));
  } finally {
    journal.close();
  }
});

test("a restored journal and a failed checkpoint both require rotation", async t => {
  const f = fixture(t);
  let journal = f.open();
  const backup = join(f.directory, "backup.sqlite");
  try {
    journal.provision(key);
    journal.close();
    copyFileSync(f.path, backup);
    journal = f.open();
    await journal.sign(key, word(1), async leaf => word(leaf), check);
    journal.close();
    copyFileSync(backup, f.path);
    journal = f.open();
    await assert.rejects(journal.sign(key, word(2), async () => assert.fail("signed on restore"), check), /Uncertain/);

    const otherKey = word(501);
    const failing = new LeafJournal(f.path, {
      current: id => f.anchor.current(id),
      initialize: id => f.anchor.initialize(id),
      advance(id, previous, next) {
        f.anchor.advance(id, previous, next);
        throw new Error("lost acknowledgement");
      },
    });
    try {
      failing.provision(otherKey);
      await assert.rejects(failing.sign(otherKey, word(2), async () => assert.fail("signed before commit"), check), /acknowledgement/);
      await assert.rejects(journal.sign(otherKey, word(3), async () => assert.fail("signed after mismatch"), check), /Uncertain/);
    } finally {
      failing.close();
    }
  } finally {
    journal.close();
  }
});

test("journal refuses exhaustion, disabled keys and unsafe provisioning", async t => {
  const f = fixture(t);
  const journal = f.open();
  try {
    await assert.rejects(journal.sign(key, word(1), async () => assert.fail("signed unknown key"), check), /Uncertain/);
    journal.provision(key);
    assert.throws(() => journal.provision(key), /already exists/);
    for (let i = 1; i <= 16; ++i) {
      assert.equal(await journal.sign(key, word(i), async leaf => word(leaf), check), word(i));
    }
    await assert.rejects(journal.sign(key, word(17), async () => assert.fail("signed past budget"), check), /exhausted/);
    journal.disable(key);
    await assert.rejects(journal.sign(key, word(1), async () => assert.fail("signed disabled key"), check), /Uncertain/);
  } finally {
    journal.close();
  }
});

test("restoring a snapshot cannot undo disabling an operational key", async t => {
  const f = fixture(t);
  const backup = join(f.directory, "before-disable.sqlite");
  let journal = f.open();
  try {
    journal.provision(key);
    journal.close();
    copyFileSync(f.path, backup);
    journal = f.open();
    journal.disable(key);
    journal.disable(key);
    journal.close();
    copyFileSync(backup, f.path);
    journal = f.open();
    await assert.rejects(journal.sign(key, word(1), async () => assert.fail("signed with disabled key"), check), /Uncertain/);
  } finally {
    journal.close();
  }
});
