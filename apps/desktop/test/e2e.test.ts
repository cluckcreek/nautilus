/**
 * Drives the built app (out/) through Playwright: connect, create a vault, confirm the recovery
 * words, lock, relaunch, unlock both ways, replace the recovery key; and checks the renderer is
 * isolated. Needs a display, a Secret Service keyring and an S3 emulator, so it runs in a
 * container: `pnpm --filter @nautilus/desktop test:e2e` (test/e2e.sh). Skipped otherwise.
 */
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CreateBucketCommand,
  DeleteObjectCommand,
  GetObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { StateDb } from "@nautilus/core";
import { _electron, type ElectronApplication, type Page } from "playwright-core";
import type { BackupStatus, NautilusApi } from "../src/shared/api.js";
import { afterEach, describe, expect, it } from "vitest";

const enabled = process.env.NAUTILUS_E2E === "1";
const endpoint = process.env.NAUTILUS_TEST_S3_ENDPOINT ?? "http://localhost:18333";
const appDir = fileURLToPath(new URL("..", import.meta.url));
const electronBin = join(appDir, "node_modules/electron/dist/electron");

const PASS = "tidal anchor lantern quietly 47 orchards";
const KEY = { id: "AKIATESTTESTTEST0001", secret: "test-secret-test-secret-0001" };

let open: ElectronApplication[] = [];

/** Set NAUTILUS_E2E_SHOTS to a directory to save a screenshot of each screen. */
const shotDir = process.env.NAUTILUS_E2E_SHOTS;
async function shot(page: Page, name: string) {
  if (shotDir) await page.screenshot({ path: join(shotDir, `${name}.png`) });
}

async function launch(
  userData: string,
  extraArgs: string[] = [],
  extraEnv: Record<string, string> = {},
) {
  const app = await _electron.launch({
    executablePath: electronBin,
    // The container has no user namespaces for Chromium's OS sandbox. The renderer's
    // `sandbox: true` restrictions (no Node, isolated preload) still apply.
    args: ["--no-sandbox", ...extraArgs, appDir],
    env: {
      ...process.env,
      NAUTILUS_USER_DATA: userData,
      NAUTILUS_TEST_S3_ENDPOINT: endpoint,
      NAUTILUS_TEST_FAST_KDF: "1",
      NAUTILUS_TEST_WATCH_DEBOUNCE_MS: "500",
      NAUTILUS_TEST_CHANGES_GAP_MS: "0",
      ...extraEnv,
    },
  });
  open.push(app);
  const page = await app.firstWindow();
  return { app, page };
}

async function close(app: ElectronApplication) {
  await app.close();
  open = open.filter((a) => a !== app);
}

const s3 = new S3Client({
  endpoint,
  region: "us-east-1",
  forcePathStyle: true,
  credentials: { accessKeyId: "any", secretAccessKey: "any" },
});

async function newBucket(): Promise<string> {
  const name = `e2e-${Math.random().toString(36).slice(2, 10)}`;
  await s3.send(new CreateBucketCommand({ Bucket: name }));
  return name;
}

const heading = (page: Page) => page.locator("h1");

async function connect(page: Page, bucket: string) {
  await expect.poll(() => heading(page).textContent()).toBe("Connect your AWS account");
  await page.getByLabel("Bucket name").fill(bucket);
  await page.getByLabel("Access key ID").fill(KEY.id);
  await page.getByLabel("Secret access key").fill(KEY.secret);
  await page.getByRole("button", { name: "Test and connect" }).click();
}

async function createVault(page: Page): Promise<string> {
  await expect.poll(() => heading(page).textContent()).toBe("Create your vault");
  const create = page.getByRole("button", { name: "Create vault" });
  await page.getByLabel("Passphrase", { exact: true }).fill("password1");
  await page.getByLabel("Type it again").fill("password1");
  await page.getByRole("checkbox").check();
  expect(await create.isDisabled()).toBe(true); // too weak
  await page.getByLabel("Passphrase", { exact: true }).fill(PASS);
  await page.getByLabel("Type it again").fill(PASS);
  await page.getByLabel("Passphrase", { exact: true }).focus();
  await shot(page, "2-create");
  await create.click();
  await expect
    .poll(
      async () =>
        (await page.locator(".error").allTextContents()).join(" ") || heading(page).textContent(),
      {
        timeout: 15_000,
      },
    )
    .toBe("Your recovery key");
  const words = (await page.getByTestId("recovery-words").locator("li").allTextContents()).join(
    " ",
  );
  expect(words.split(" ")).toHaveLength(24);
  await shot(page, "3-recovery-words");
  return words;
}

async function typeWords(page: Page, words: string) {
  await page.getByRole("button", { name: "I've written them down" }).click();
  await page.getByLabel("Recovery words").fill(words);
  await page.getByRole("button", { name: "Confirm" }).click();
}

async function unlock(page: Page, how: "passphrase" | "words", value: string) {
  await expect.poll(() => heading(page).textContent()).toBe("Unlock your vault");
  if (how === "words")
    await page.getByRole("button", { name: "Use my recovery key instead" }).click();
  await page.getByLabel(how === "words" ? "Recovery words" : "Passphrase").fill(value);
  await page.getByRole("button", { name: "Unlock" }).click();
}

const unlocked = (page: Page) =>
  expect
    .poll(() => heading(page).textContent(), { timeout: 15_000 })
    .toBe("Your vault is unlocked");

describe.runIf(enabled)("desktop app", () => {
  afterEach(async () => {
    for (const a of open) await a.close().catch(() => {});
    open = [];
  });

  it("isolates the renderer: no Node, only the bridge, strict CSP, no navigation", async () => {
    const { app, page } = await launch(mkdtempSync(join(tmpdir(), "nt-")));
    await expect.poll(() => heading(page).textContent()).toBe("Connect your AWS account");
    const probe = await page.evaluate(async () => {
      // Playwright's evaluate bypasses CSP itself, so test what the page would run: an
      // injected inline script must not execute.
      const s = document.createElement("script");
      s.textContent = "window.__inline = true";
      document.head.append(s);
      await new Promise((r) => setTimeout(r, 50));
      const inlineRan = (window as { __inline?: boolean }).__inline === true;
      return {
        require: typeof (globalThis as { require?: unknown }).require,
        process: typeof (globalThis as { process?: unknown }).process,
        bridge: Object.keys(window.nautilus).sort(),
        frozen: Object.isFrozen(window.nautilus),
        inlineRan,
        origin: location.origin,
      };
    });
    expect(probe).toMatchObject({ require: "undefined", process: "undefined", frozen: true });
    expect(probe.inlineRan).toBe(false);
    expect(probe.origin).toBe("app://bundle");
    expect(probe.bridge).toContain("unlockWithPassphrase");
    expect(probe.bridge).not.toContain("invoke");
    expect(await app.evaluate(({ safeStorage }) => safeStorage.getSelectedStorageBackend())).toBe(
      "gnome_libsecret",
    );
    await shot(page, "1-connect");
    const csp = await app.evaluate(async ({ net }) =>
      (await net.fetch("app://bundle/index.html")).headers.get("content-security-policy"),
    );
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("default-src 'none'");
    expect(csp).not.toContain("unsafe");

    // Main validates every call.
    const bad = await page.evaluate(() =>
      (window.nautilus.connect as unknown as (x: unknown) => Promise<unknown>)({ bucket: "../x" }),
    );
    expect(bad).toMatchObject({ ok: false, error: { name: "TypeError" } });

    await page.evaluate(() => {
      location.href = "https://example.com/";
    });
    await new Promise((r) => setTimeout(r, 500));
    expect(page.url()).toBe("app://bundle/index.html");
    const popup = await page.evaluate(() => window.open("https://example.com/") === null);
    expect(popup).toBe(true);
  });

  it("connects, creates a vault, confirms the words, and unlocks both ways after a relaunch", async () => {
    const userData = mkdtempSync(join(tmpdir(), "nt-"));
    const bucket = await newBucket();
    let { app, page } = await launch(userData);

    // A wrong bucket name is explained, and nothing is saved.
    await connect(page, "no-such-bucket-e2e");
    // (AWS says NoSuchBucket; SeaweedFS says AccessDenied. Either way: explained, not saved.)
    await expect
      .poll(() => page.getByRole("alert").textContent())
      .toMatch(/no bucket with that name|AWS refused access/);
    expect(await heading(page).textContent()).toBe("Connect your AWS account");
    await page.getByLabel("Bucket name").fill(bucket);
    await page.getByRole("button", { name: "Test and connect" }).click();

    const words = await createVault(page);
    // A wrong confirmation is refused.
    const wrong = words.split(" ");
    wrong[3] = wrong[3] === "abandon" ? "ability" : "abandon";
    await typeWords(page, wrong.join(" "));
    await expect.poll(() => page.getByRole("alert").textContent()).toMatch(/recovery (key|words)/);
    await page.getByLabel("Recovery words").fill(words);
    await page.getByRole("button", { name: "Confirm" }).click();
    await unlocked(page);
    await shot(page, "4-unlocked");
    expect(await page.locator(".facts").textContent()).toContain("Confirmed");
    expect(await page.locator(".facts").textContent()).toContain("(this computer)");
    expect(await page.locator(".banner").count()).toBe(0);
    // The core process opened this vault's state database (node:sqlite), private to the user.
    const stateFiles = readdirSync(join(userData, "state")).filter((f) =>
      /^[0-9a-f]{32}\.db$/.test(f),
    );
    expect(stateFiles).toHaveLength(1);
    expect(statSync(join(userData, "state", stateFiles[0]!)).mode & 0o777).toBe(0o600);

    // The AWS key is stored encrypted by the keychain, never in the clear.
    const secretFiles = readdirSync(join(userData, "secrets"));
    expect(secretFiles.sort()).toEqual(["aws-credentials.bin", "device-x25519.bin"]);
    const stored = readFileSync(join(userData, "secrets", "aws-credentials.bin"));
    expect(stored.includes(Buffer.from(KEY.secret))).toBe(false);
    expect(stored.includes(Buffer.from(Buffer.from(KEY.secret).toString("base64")))).toBe(false);
    expect(readFileSync(join(userData, "config.json"), "utf8")).not.toContain(KEY.secret);

    await page.getByRole("button", { name: "Lock" }).click();
    await unlock(page, "passphrase", "not the passphrase");
    await expect.poll(() => page.getByRole("alert").textContent()).toContain("doesn't unlock");
    await shot(page, "5-unlock-wrong");
    await page.getByLabel("Passphrase").fill(PASS);
    await page.getByRole("button", { name: "Unlock" }).click();
    await unlocked(page);
    await close(app);

    // Relaunch: the connection is remembered, the vault starts locked.
    ({ app, page } = await launch(userData));
    await unlock(page, "words", words.toUpperCase());
    await unlocked(page);
    // Still one device: unlocking again doesn't re-register this computer.
    expect(await page.locator(".facts li").count()).toBe(1);

    // Replace the recovery key; the old words stop working.
    await page.getByRole("button", { name: "Replace recovery key" }).click();
    await expect.poll(() => heading(page).textContent()).toBe("Your new recovery key");
    const fresh = (await page.getByTestId("recovery-words").locator("li").allTextContents()).join(
      " ",
    );
    expect(fresh).not.toBe(words);
    await typeWords(page, fresh);
    await unlocked(page);
    await page.getByRole("button", { name: "Lock" }).click();
    await unlock(page, "words", words);
    await expect.poll(() => page.getByRole("alert").textContent()).toContain("don't match");
    await page.getByLabel("Recovery words").fill(fresh);
    await page.getByRole("button", { name: "Unlock" }).click();
    await unlocked(page);
  });

  it("backs up on request, waiting for the unlock when the vault is locked", async () => {
    const userData = mkdtempSync(join(tmpdir(), "nt-"));
    const bucket = await newBucket();
    let { app, page } = await launch(userData);
    await connect(page, bucket);
    await typeWords(page, await createVault(page));
    await unlocked(page);
    const call = async (p: Page, m: "backupNow" | "backupStatus"): Promise<BackupStatus> => {
      const r = await p.evaluate(
        (m) => (window as unknown as { nautilus: NautilusApi }).nautilus[m](),
        m,
      );
      if (!r.ok) throw new Error(r.error.message);
      return r.value;
    };
    const settled = (p: Page) =>
      expect
        .poll(async () => (await call(p, "backupStatus")).running, { timeout: 30_000 })
        .toBeNull();
    // The first scheduled run went at launch, and found the vault locked; once created, it ran
    // and found nothing to back up.
    await settled(page);
    expect((await call(page, "backupStatus")).lastOutcome).toBe("nothing");
    const config = JSON.parse(readFileSync(join(userData, "config.json"), "utf8")) as {
      lastRun?: number;
    };
    expect(config.lastRun).toBeGreaterThan(0);
    await close(app);

    // Choose a folder (there's no screen for it yet: M1-16).
    const source = mkdtempSync(join(tmpdir(), "nt-src-"));
    mkdirSync(join(source, "docs"));
    writeFileSync(join(source, "docs", "a.txt"), "hello from the e2e test\n");
    const dbFile = readdirSync(join(userData, "state")).find((f) => /^[0-9a-f]{32}\.db$/.test(f))!;
    const { db } = StateDb.open(join(userData, "state", dbFile), {
      vaultId: Buffer.from(dbFile.slice(0, 32), "hex"),
    });
    db.addRoot(Buffer.from(source));
    db.close();

    // After a relaunch the vault is locked: "Back up now" waits for the passphrase.
    ({ app, page } = await launch(userData));
    await expect.poll(() => heading(page).textContent()).toBe("Unlock your vault");
    let st: BackupStatus = await call(page, "backupNow");
    await expect
      .poll(async () => (st = await call(page, "backupStatus")).waitingForUnlock)
      .toMatchObject({ reason: "manual" });
    expect(st.schedule).toEqual({ intervalMinutes: 60, fullScanHours: 24 });
    await unlock(page, "passphrase", PASS);
    await unlocked(page);
    await settled(page);
    st = await call(page, "backupStatus");
    expect([st.lastOutcome, st.lastError]).toEqual(["done", null]);
    const listed = await s3.send(
      new ListObjectsV2Command({ Bucket: bucket, Prefix: "snapshots/" }),
    );
    expect(listed.KeyCount).toBe(1);

    // The watcher (M1-15): a change in the folder starts a run by itself, soon after.
    const snapshots = async () =>
      (await s3.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: "snapshots/" }))).KeyCount;
    for (const [n, write] of [
      [2, () => writeFileSync(join(source, "docs", "b.txt"), "a new file\n")],
      [3, () => writeFileSync(join(source, "docs", "a.txt"), "changed\n")],
      // Two levels down, in a folder made after the watch began.
      [
        4,
        () => {
          mkdirSync(join(source, "docs", "new", "deeper"), { recursive: true });
          writeFileSync(join(source, "docs", "new", "deeper", "c.txt"), "deep\n");
        },
      ],
      [5, () => writeFileSync(join(source, "docs", "new", "deeper", "c.txt"), "deeper still\n")],
    ] as const) {
      const before = st.lastRun!;
      write();
      await expect.poll(snapshots, { timeout: 20_000 }).toBe(n);
      await settled(page);
      st = await call(page, "backupStatus");
      expect(st.lastOutcome).toBe("done");
      expect(st.lastRun).toBeGreaterThan(before);
    }
  });

  it("adds a folder, backs it up, and restores it to another folder from the screens", async () => {
    const userData = mkdtempSync(join(tmpdir(), "nt-"));
    const bucket = await newBucket();
    const { app, page } = await launch(userData);
    await connect(page, bucket);
    await typeWords(page, await createVault(page));
    await unlocked(page);

    const source = mkdtempSync(join(tmpdir(), "nt-src-"));
    mkdirSync(join(source, "docs", "deep", "er"), { recursive: true });
    writeFileSync(join(source, "docs", "a.txt"), "hello from the screens\n");
    writeFileSync(join(source, "docs", "deep", "er", "b.bin"), randomBytes(700_000));
    writeFileSync(join(source, "empty"), "");
    writeFileSync(join(source, "docs", "noise.log"), "left out\n");
    chmodSync(join(source, "docs", "a.txt"), 0o600);
    const target = join(mkdtempSync(join(tmpdir(), "nt-to-")), "restored");
    // The folder dialogs answer with these, in turn.
    await app.evaluate(
      ({ dialog }, picks) => {
        dialog.showOpenDialog = (async () => ({
          canceled: false,
          filePaths: [picks.shift()!],
        })) as unknown as typeof dialog.showOpenDialog;
      },
      [source, join(source, "docs"), target],
    );

    const folders = page.getByRole("region", { name: "Folders" });
    await folders.getByRole("button", { name: "Add a folder…" }).click();
    await expect.poll(() => folders.locator(".roots").textContent()).toContain(source);
    // A folder inside one already backed up is refused.
    await folders.getByRole("button", { name: "Add a folder…" }).click();
    await expect
      .poll(() => folders.getByRole("alert").textContent())
      .toContain("already backed up, as part of");
    await folders.getByRole("button", { name: "Excludes", exact: true }).click();
    await folders.getByLabel(`Leave out of ${source}`).fill("*.log");
    await folders.getByRole("button", { name: "Save excludes" }).click();
    await expect
      .poll(() => folders.getByRole("button", { name: "Excludes (1)", exact: true }).count())
      .toBe(1);

    const backups = page.getByRole("region", { name: "Backups" });
    await backups.getByRole("button", { name: "Back up now" }).click();
    await expect
      .poll(() => page.getByTestId("last-result").textContent(), { timeout: 30_000 })
      .toMatch(/holds 3 files/);
    await shot(page, "7-backed-up");

    const restore = page.getByRole("region", { name: "Restore" });
    await expect.poll(() => restore.locator("tbody tr").count(), { timeout: 15_000 }).toBe(1);
    await restore.getByRole("button", { name: "Restore…" }).click();
    await expect
      .poll(() => page.getByTestId("restore-result").textContent(), { timeout: 30_000 })
      .toMatch(/^Restored: 3 files/);
    await shot(page, "8-restored");

    // The same files, bytes, modes and times; the excluded one left out.
    const into = join(target, basename(source));
    const tree = (root: string) =>
      readdirSync(root, { recursive: true, encoding: "utf8" })
        .sort()
        .map((rel) => {
          const st = statSync(join(root, rel));
          return {
            rel,
            dir: st.isDirectory(),
            mode: st.mode & 0o777,
            mtime: st.isDirectory() ? 0 : Math.floor(st.mtimeMs),
            bytes: st.isDirectory() ? null : readFileSync(join(root, rel)).toString("base64"),
          };
        });
    rmSync(join(source, "docs", "noise.log"));
    expect(tree(into)).toEqual(tree(source));

    // Removing the folder: the next run has nothing to back up.
    await folders.getByRole("button", { name: "Remove" }).click();
    await folders.getByRole("button", { name: "Stop backing it up" }).click();
    await expect.poll(() => folders.textContent()).toContain("No folders yet");
  });

  it("backs up without asking only if told to: the vault then opens by itself", async () => {
    const userData = mkdtempSync(join(tmpdir(), "nt-"));
    let { app, page } = await launch(userData);
    await connect(page, await newBucket());
    await typeWords(page, await createVault(page));
    await unlocked(page);
    const kept = join(userData, "secrets", "unattended-vk.bin");
    expect(existsSync(kept)).toBe(false);

    // Off by default: the warning comes first, and cancelling it changes nothing.
    await page.getByRole("button", { name: "Back up without asking…" }).click();
    await expect
      .poll(() => page.getByRole("alert").first().textContent())
      .toContain("Anyone who can use your account on this computer can then read all your backups");
    await shot(page, "9-unattended-warning");
    await page.getByRole("button", { name: "Cancel" }).click();
    expect(existsSync(kept)).toBe(false);
    await page.getByRole("button", { name: "Back up without asking…" }).click();
    await page.getByRole("button", { name: "Keep the key on this computer" }).click();
    await expect
      .poll(() => page.getByRole("button", { name: "Stop backing up without asking" }).count())
      .toBe(1);
    expect(existsSync(kept)).toBe(true);
    // Encrypted by the keychain: the key isn't in the file as it is.
    expect(readFileSync(kept).length).toBeGreaterThan(48);

    // A relaunch opens the vault without the passphrase.
    await close(app);
    ({ app, page } = await launch(userData));
    await unlocked(page);
    // The screen locking locks the vault, and unlocking it opens the vault again...
    const power = (ev: "lock-screen" | "unlock-screen") =>
      app.evaluate(({ powerMonitor }, ev) => void powerMonitor.emit(ev), ev);
    await power("lock-screen");
    await page.reload(); // the page asks for the state only when it loads
    await expect.poll(() => heading(page).textContent()).toBe("Unlock your vault");
    await power("unlock-screen");
    await page.reload();
    await unlocked(page);
    // ...but when the user locks it, it stays locked until they unlock it.
    await page.getByRole("button", { name: "Lock" }).click();
    await expect.poll(() => heading(page).textContent()).toBe("Unlock your vault");
    await power("unlock-screen");
    await new Promise((r) => setTimeout(r, 1000));
    await page.reload();
    await expect.poll(() => heading(page).textContent()).toBe("Unlock your vault");
    await unlock(page, "passphrase", PASS);
    await unlocked(page);

    // Off erases the key: the next launch asks for the passphrase again.
    await page.getByRole("button", { name: "Stop backing up without asking" }).click();
    await expect
      .poll(() => page.getByRole("button", { name: "Back up without asking…" }).count())
      .toBe(1);
    expect(existsSync(kept)).toBe(false);
    await close(app);
    ({ app, page } = await launch(userData));
    await expect.poll(() => heading(page).textContent()).toBe("Unlock your vault");

    // A kept key the keychain can't decrypt is erased, and the app carries on.
    await unlock(page, "passphrase", PASS);
    await unlocked(page);
    await page.getByRole("button", { name: "Back up without asking…" }).click();
    await page.getByRole("button", { name: "Keep the key on this computer" }).click();
    await expect.poll(() => existsSync(kept)).toBe(true);
    await close(app);
    writeFileSync(kept, randomBytes(80));
    ({ app, page } = await launch(userData));
    await expect.poll(() => heading(page).textContent()).toBe("Unlock your vault");
    await expect.poll(() => existsSync(kept)).toBe(false);
    await unlock(page, "passphrase", PASS);
    await unlocked(page);
  });

  it("waits while the connection is metered, and keeps to the upload speed set", async () => {
    const userData = mkdtempSync(join(tmpdir(), "nt-"));
    const meteredFile = join(userData, "metered");
    writeFileSync(meteredFile, "1");
    const bucket = await newBucket();
    const { app, page } = await launch(userData, [], {
      NAUTILUS_TEST_METERED_FILE: meteredFile,
      NAUTILUS_TEST_METERED_CHECK_MS: "300",
    });
    await connect(page, bucket);
    await typeWords(page, await createVault(page));
    await unlocked(page);
    const source = mkdtempSync(join(tmpdir(), "nt-src-"));
    writeFileSync(join(source, "big.bin"), randomBytes(600_000));
    await app.evaluate(({ dialog }, path) => {
      dialog.showOpenDialog = (async () => ({
        canceled: false,
        filePaths: [path],
      })) as unknown as typeof dialog.showOpenDialog;
    }, source);
    await page.getByRole("button", { name: "Add a folder…" }).click();

    const backups = page.getByRole("region", { name: "Backups" });
    await backups.getByLabel("Upload speed").selectOption("125");
    await expect
      .poll(
        () =>
          (JSON.parse(readFileSync(join(userData, "config.json"), "utf8")) as { network?: unknown })
            .network,
      )
      .toEqual({ uploadKBps: 125, pauseOnMetered: true });
    expect(await backups.getByLabel("Pause on metered connections").isChecked()).toBe(true);

    // Metered: "Back up now" waits.
    await backups.getByRole("button", { name: "Back up now" }).click();
    await expect
      .poll(() => page.getByTestId("backup-status").textContent())
      .toContain("this connection is metered");
    await shot(page, "10-metered");
    const snapshots = async () =>
      (await s3.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: "snapshots/" })))
        .KeyCount ?? 0;
    await new Promise((r) => setTimeout(r, 1500));
    expect(await snapshots()).toBe(0);

    // Not any more: the run starts by itself, and 600 kB at 125 kB/s takes seconds.
    const started = Date.now();
    writeFileSync(meteredFile, "0");
    await expect.poll(snapshots, { timeout: 30_000 }).toBe(1);
    expect(Date.now() - started).toBeGreaterThan(3000);
  });

  it("flags a recovery key that was never confirmed, and fixes it with a new one", async () => {
    const userData = mkdtempSync(join(tmpdir(), "nt-"));
    let { app, page } = await launch(userData);
    await connect(page, await newBucket());
    await createVault(page);
    await close(app); // quit while the words are on screen

    ({ app, page } = await launch(userData));
    await unlock(page, "passphrase", PASS);
    await unlocked(page);
    await expect.poll(() => page.locator(".banner").textContent()).toContain("never confirmed");
    await shot(page, "6-unconfirmed");
    // No backup runs until the recovery key is confirmed (spec §7.2): it waits.
    const status = async (m: "backupNow" | "backupStatus") => {
      const r = await page.evaluate(
        (m) => (window as unknown as { nautilus: NautilusApi }).nautilus[m](),
        m,
      );
      if (!r.ok) throw new Error(r.error.message);
      return r.value;
    };
    await status("backupNow");
    await expect.poll(async () => (await status("backupStatus")).waitingForUnlock).not.toBeNull();
    expect((await status("backupStatus")).lastRun).toBeNull();
    await page.getByRole("button", { name: "Make a new recovery key" }).click();
    const fresh = (await page.getByTestId("recovery-words").locator("li").allTextContents()).join(
      " ",
    );
    await typeWords(page, fresh);
    await unlocked(page);
    expect(await page.locator(".banner").count()).toBe(0);
    expect(await page.locator(".facts").textContent()).toContain("Confirmed");
    // Confirming the key lets the waiting run go (there are no folders yet).
    await expect
      .poll(async () => (await status("backupStatus")).lastOutcome, { timeout: 15_000 })
      .toBe("nothing");
  });

  it("warns when an old vault.json is put back, and unlocks it only if the user says so", async () => {
    const userData = mkdtempSync(join(tmpdir(), "nt-"));
    const bucket = await newBucket();
    let { app, page } = await launch(userData);
    await connect(page, bucket);
    const words = await createVault(page);
    const at = { Bucket: bucket, Key: "vault.json" };
    const old = await (await s3.send(new GetObjectCommand(at))).Body!.transformToByteArray();
    await typeWords(page, words); // writes a newer vault.json
    await unlocked(page);
    await close(app);

    await s3.send(new PutObjectCommand({ ...at, Body: old }));
    ({ app, page } = await launch(userData));
    await unlock(page, "passphrase", PASS);
    await expect.poll(() => page.getByRole("alert").textContent()).toContain("older than the one");
    await shot(page, "7-rolled-back");
    await page.getByRole("button", { name: "I restored this copy myself" }).click();
    await expect.poll(() => page.getByRole("alert").count()).toBe(0);
    await page.getByRole("button", { name: "Unlock", exact: true }).click();
    await unlocked(page);
  });

  it("warns when the vault it knew is gone, and trusts a new one made in its place", async () => {
    const userData = mkdtempSync(join(tmpdir(), "nt-"));
    const bucket = await newBucket();
    const { page } = await launch(userData);
    await connect(page, bucket);
    await typeWords(page, await createVault(page));
    await unlocked(page);
    await page.getByRole("button", { name: "Lock" }).click();
    await s3.send(new DeleteObjectCommand({ Bucket: bucket, Key: "vault.json" }));

    await page.reload();
    await expect.poll(() => page.getByRole("alert").textContent()).toContain("no longer there");
    await typeWords(page, await createVault(page));
    await unlocked(page);
    await page.getByRole("button", { name: "Lock" }).click();
    await unlock(page, "passphrase", PASS);
    await unlocked(page);
  });

  it("says so when the recovery slot was changed behind its back, and replaces it", async () => {
    const userData = mkdtempSync(join(tmpdir(), "nt-"));
    const bucket = await newBucket();
    const { page } = await launch(userData);
    await connect(page, bucket);
    await typeWords(page, await createVault(page));
    await unlocked(page);
    await page.getByRole("button", { name: "Lock" }).click();

    const at = { Bucket: bucket, Key: "vault.json" };
    const text = await (await s3.send(new GetObjectCommand(at))).Body!.transformToString();
    const doc = JSON.parse(text);
    const slot = doc.keySlots.find((s: { type: string }) => s.type === "recovery");
    const wrapped = Buffer.from(slot.wrappedKey, "base64url");
    wrapped[60]! ^= 1;
    slot.wrappedKey = wrapped.toString("base64url");
    await s3.send(new PutObjectCommand({ ...at, Body: JSON.stringify(doc) }));

    await unlock(page, "passphrase", PASS);
    await unlocked(page);
    await expect
      .poll(() => page.locator(".banner").textContent())
      .toContain("recovery key may no longer open");
    expect(await page.locator(".facts").textContent()).toContain("Damaged");
    await shot(page, "8-damaged-slot");
    await page.getByRole("button", { name: "Make a new recovery key" }).click();
    await expect.poll(() => heading(page).textContent()).toBe("Your new recovery key");
    const fresh = (await page.getByTestId("recovery-words").locator("li").allTextContents()).join(
      " ",
    );
    // Giving up changes nothing; going through with it fixes the slot.
    await page.getByRole("button", { name: "Cancel" }).click();
    await unlocked(page);
    expect(await page.locator(".facts").textContent()).toContain("Damaged");
    await page.getByRole("button", { name: "Make a new recovery key" }).click();
    await expect.poll(() => heading(page).textContent()).toBe("Your new recovery key");
    const words = (await page.getByTestId("recovery-words").locator("li").allTextContents()).join(
      " ",
    );
    expect(words).not.toBe(fresh);
    await typeWords(page, words);
    await unlocked(page);
    expect(await page.locator(".banner").count()).toBe(0);
    expect(await page.locator(".facts").textContent()).toContain("Confirmed");
  });

  it("refuses to run without a real keychain", async () => {
    const { page } = await launch(mkdtempSync(join(tmpdir(), "nt-")), ["--password-store=basic"]);
    await expect.poll(() => heading(page).textContent()).toBe("Nautilus can't start");
    // On Linux, basic_text either reports encryption unavailable or is detected by name.
    expect(await page.getByRole("alert").textContent()).toMatch(
      /system keyring|keychain isn't available/,
    );
  });
});

describe.skipIf(enabled)("desktop app", () => {
  it.skip("run test/e2e.sh (pnpm --filter @nautilus/desktop test:e2e) for the end-to-end tests", () => {});
});
