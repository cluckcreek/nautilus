/**
 * The state database uses node:sqlite, which Electron builds in: no native module to rebuild.
 * This runs @nautilus/core's StateDb inside Electron's own runtime (as Node, the way the core
 * utility process runs it), so it covers every OS the desktop job runs on. Needs `pnpm build`
 * and the Electron binary; skipped without them.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

const require = createRequire(import.meta.url);
const coreDist = fileURLToPath(new URL("../../../packages/core/dist/index.js", import.meta.url));
function electronBin(): string | null {
  try {
    const bin = require("electron") as unknown as string;
    return existsSync(bin) ? bin : null;
  } catch {
    return null;
  }
}
const bin = electronBin();

const script = `
const { StateDb } = await import(${JSON.stringify(pathToFileURL(coreDist).href)});
const path = process.argv.at(-1);
const vaultId = new Uint8Array(16).fill(7);
let { db, status } = StateDb.open(path, { vaultId });
const root = db.addRoot(Buffer.from("/x"));
db.putChunks(new Uint8Array(32).fill(1), [
  { id: new Uint8Array(32).fill(2), type: 0x10, offset: 0, length: 1024 },
]);
db.close();
({ db } = StateDb.open(path, { vaultId }));
const ok = db.listRoots()[0].id === root.id && db.getChunk(new Uint8Array(32).fill(2)).offset === 0;
db.close();
console.log(JSON.stringify({ status, ok, electron: process.versions.electron }));
`;

describe.runIf(bin && existsSync(coreDist))("state database in Electron", () => {
  it("opens, writes and reopens under Electron's runtime", () => {
    const path = join(mkdtempSync(join(tmpdir(), "nt-state-el-")), "state.db");
    const r = spawnSync(bin!, ["--input-type=module", "-e", script, path], {
      env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" },
      encoding: "utf8",
      timeout: 60_000,
    });
    expect(r.stderr).not.toMatch(/Error/);
    const out = JSON.parse(r.stdout.trim().split("\n").at(-1)!);
    expect(out).toMatchObject({ status: "new", ok: true });
    expect(out.electron).toMatch(/^\d+\./);
  });
});
