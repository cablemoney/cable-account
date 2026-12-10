import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const directory = mkdtempSync(join(tmpdir(), "cable-pq-demo-"));
try {
  const result = spawnSync("forge", ["test", "--ffi", "-vv"], {
    cwd: new URL("..", import.meta.url),
    env: { ...process.env, FOUNDRY_PROFILE: "demo", CABLE_DEMO_DIRECTORY: directory },
    stdio: "inherit",
  });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
  if (result.status === 0) {
    mkdirSync(new URL("../demo-output", import.meta.url), { recursive: true });
    copyFileSync(join(directory, "descriptor.json"), new URL("../demo-output/descriptor.json", import.meta.url));
  }
} finally {
  rmSync(directory, { recursive: true, force: true });
}
