/**
 * Smoke test of the packaged build (release/linux-unpacked, from `pnpm dist:dir`): it starts,
 * shows the first screen, and its core process loads @nautilus/core and the native modules
 * from the asar (sodium-native, zstd-napi, node:sqlite, and @parcel/watcher: the core imports it
 * as it starts, so a missing binary would end the process and the AWS check below would fail). The packaged app ignores every test override, so this talks to real AWS with
 * a made-up key and expects to be told the key is wrong. Run with `pnpm test:packaged`.
 *
 * Playwright can't attach to the main process (the inspect fuse is off), so this drives the
 * window over Chromium's remote debugging port.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, type Browser } from "playwright-core";
import { afterAll, describe, expect, it } from "vitest";

const appDir = fileURLToPath(new URL("..", import.meta.url));
const bin = join(appDir, "release/linux-unpacked/nautilus");
const enabled = process.env.NAUTILUS_E2E === "1" && existsSync(bin);

describe.runIf(enabled)("packaged app", () => {
  let proc: ChildProcess;
  let browser: Browser | undefined;
  afterAll(async () => {
    await browser?.close().catch(() => {});
    proc?.kill();
  });

  it("starts, and its core process reaches AWS", async () => {
    const port = 9300 + Math.floor(Math.random() * 600);
    proc = spawn(
      bin,
      [
        "--no-sandbox",
        `--remote-debugging-port=${port}`,
        `--user-data-dir=${mkdtempSync(join(tmpdir(), "nt-packaged-"))}`,
      ],
      { stdio: "inherit" },
    );
    for (let i = 0; !browser; i++) {
      try {
        browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
      } catch (e) {
        if (i > 50) throw e;
        await new Promise((r) => setTimeout(r, 200));
      }
    }
    const page = await expect
      .poll(() => browser!.contexts().flatMap((c) => c.pages())[0], { timeout: 15_000 })
      .toBeTruthy()
      .then(() => browser!.contexts().flatMap((c) => c.pages())[0]!);
    expect(page.url()).toBe("app://bundle/index.html");
    await expect.poll(() => page.locator("h1").textContent()).toBe("Connect your AWS account");

    await page.getByLabel("Bucket name").fill("nautilus-000000000000");
    await page.getByLabel("Access key ID").fill("AKIAAAAAAAAAAAAAAAAA");
    await page.getByLabel("Secret access key").fill("not-a-real-secret-key-0000000000000000000");
    await page.getByRole("button", { name: "Test and connect" }).click();
    await expect
      .poll(() => page.getByRole("alert").textContent(), { timeout: 30_000 })
      .toMatch(/didn't accept that access key|refused access|no bucket|Couldn't reach AWS/);
  });
});

describe.skipIf(enabled)("packaged app", () => {
  it.skip("build with `pnpm dist:dir`, then run `pnpm test:packaged`", () => {});
});
