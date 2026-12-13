/**
 * The nautilus-restore CLI end to end: a vault written by core, read through S3Source over a fake
 * S3 client that serves GET and LIST and refuses everything else, restored to a temp folder.
 */
import { GetObjectCommand, ListObjectsV2Command, S3Client } from "@aws-sdk/client-s3";
import { spawn } from "node:child_process";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { main, type Io } from "../src/cli/main.js";
import { collisionKey, safeName } from "../src/cli/names.js";
import { S3Source } from "../src/reader/index.js";
import { makeVault, PASS, type Node } from "./fixture.js";

const posix = process.platform !== "win32";

/** A fake S3 client over a map of objects: GET (with ranges) and LIST only. */
function fakeS3(objects: Map<string, Uint8Array>) {
  const sent: string[] = [];
  const client = {
    send: async (cmd: unknown) => {
      sent.push((cmd as object).constructor.name);
      if (cmd instanceof GetObjectCommand) {
        const body = objects.get(cmd.input.Key!);
        if (!body) throw Object.assign(new Error("NoSuchKey"), { name: "NoSuchKey" });
        let start = 0;
        let end = body.length;
        const range = cmd.input.Range;
        const m = range && /^bytes=(\d*)-(\d*)$/.exec(range);
        if (m) {
          if (m[1] === "") start = Math.max(0, body.length - Number(m[2]));
          else {
            start = Number(m[1]);
            end = Math.min(body.length, Number(m[2]) + 1);
          }
        }
        const bytes = body.subarray(start, end);
        return {
          Body: { transformToByteArray: async () => bytes, destroy: () => {} },
          ContentLength: bytes.length,
          ...(m && { ContentRange: `bytes ${start}-${end - 1}/${body.length}` }),
        };
      }
      if (cmd instanceof ListObjectsV2Command) {
        const keys = [...objects.keys()].filter((k) => k.startsWith(cmd.input.Prefix ?? "")).sort();
        return { Contents: keys.map((Key) => ({ Key })), IsTruncated: false };
      }
      throw new Error(`refused: ${(cmd as object).constructor.name} is a write`);
    },
  };
  return { client: client as unknown as S3Client, sent };
}

async function run(
  objects: Map<string, Uint8Array>,
  argv: string[],
  o: { secret?: string; platform?: Io["platform"] } = {},
) {
  const out: string[] = [];
  const err: string[] = [];
  const s3 = fakeS3(objects);
  const code = await main([...argv, "--bucket", "b", "--region", "us-east-1"], {
    out: (l) => out.push(l),
    err: (l) => err.push(l),
    secret: async () => o.secret ?? PASS,
    source: (x) => new S3Source({ ...x, client: s3.client }),
    ...(o.platform && { platform: o.platform }),
  });
  return { code, out: out.join("\n"), err: err.join("\n"), sent: s3.sent };
}

const tree: Node[] = [
  { name: "a.txt", file: Buffer.from("hello world\n"), mode: 0o600, mtime: [1_600_000_000, 5e8] },
  { name: "big.bin", file: Buffer.alloc(4500, 7) },
  { name: "empty", file: Buffer.alloc(0) },
  { name: "run.sh", file: Buffer.from("#!/bin/sh\n"), mode: 0o755 },
  { name: "link", link: "a.txt" },
  { name: "sub", mode: 0o750, dir: [{ name: "inner.txt", file: Buffer.from("inner") }] },
];

const target = () => mkdtempSync(join(tmpdir(), "nautilus-restore-"));

describe("nautilus-restore", () => {
  it("lists snapshots and folders", async () => {
    const v = await makeVault();
    const s1 = v.snapshot([{ path: "/home/me/docs", tree }], 1_700_000_000_000);
    const s2 = v.snapshot([{ path: "/home/me/docs", tree: tree.slice(0, 1) }], 1_800_000_000_000);
    const list = await run(v.objects, ["snapshots"]);
    expect(list.code).toBe(0);
    expect(list.out.indexOf(s1.name)).toBeLessThan(list.out.indexOf(s2.name)); // oldest first
    expect(list.out).toContain("/home/me/docs");

    const roots = await run(v.objects, ["ls", s1.name.slice(0, 8)]);
    expect(roots.out).toBe("d /home/me/docs/");
    const top = await run(v.objects, ["ls", s1.name, "/home/me/docs"]);
    expect(top.out.split("\n").map((l) => l.split(" ").at(-1))).toEqual([
      "a.txt",
      "big.bin",
      "empty",
      "a.txt", // link -> a.txt
      "run.sh",
      "sub/",
    ]);
    expect(top.out).toMatch(/^l .* link -> a\.txt$/m);
    // A single root: paths may be relative to it.
    const sub = await run(v.objects, ["ls", s1.name, "sub"]);
    expect(sub.out).toMatch(/^- 0644 +5 .* inner\.txt$/);
    expect((await run(v.objects, ["ls", "latest"])).code).toBe(0);
    expect((await run(v.objects, ["ls", s1.name, "nope"])).code).toBe(2);
  });

  it("restores a snapshot, verified, with modes, times and symlinks, using only GET and LIST", async () => {
    const v = await makeVault();
    v.snapshot([{ path: "/home/me/docs", tree }]);
    const to = target();
    const r = await run(v.objects, ["restore", "latest", "--to", to]);
    expect(r.err).toMatch(/all verified/);
    expect(r.code).toBe(0);
    const d = join(to, "docs");
    expect(readFileSync(join(d, "a.txt"), "utf8")).toBe("hello world\n");
    expect(readFileSync(join(d, "big.bin"))).toEqual(Buffer.alloc(4500, 7));
    expect(readFileSync(join(d, "empty")).length).toBe(0);
    expect(readFileSync(join(d, "sub/inner.txt"), "utf8")).toBe("inner");
    expect(statSync(join(d, "a.txt")).mtimeMs).toBe(1_600_000_000_500);
    if (posix) {
      expect(statSync(join(d, "a.txt")).mode & 0o777).toBe(0o600);
      expect(statSync(join(d, "run.sh")).mode & 0o777).toBe(0o755);
      expect(statSync(join(d, "sub")).mode & 0o777).toBe(0o750);
      expect(readlinkSync(join(d, "link"))).toBe("a.txt");
    }
    // No temporary files left.
    expect(readdirSync(d).filter((n) => n.includes("nautilus-restore"))).toEqual([]);
    expect(new Set(r.sent)).toEqual(new Set(["GetObjectCommand", "ListObjectsV2Command"]));
  });

  it("restores one path, and leaves symlinks out when asked", async () => {
    const v = await makeVault();
    v.snapshot([{ path: "/home/me/docs", tree }]);
    const to = target();
    expect((await run(v.objects, ["restore", "latest", "sub", "--to", to])).code).toBe(0);
    expect(readdirSync(to)).toEqual(["sub"]);
    expect(readFileSync(join(to, "sub/inner.txt"), "utf8")).toBe("inner");
    const to2 = target();
    const r = await run(v.objects, ["restore", "latest", "--to", to2, "--no-symlinks"]);
    expect(r.code).toBe(0);
    expect(r.err).toMatch(/skipped: \/home\/me\/docs\/link/);
    expect(existsSync(join(to2, "docs/link"))).toBe(false);
  });

  it("keeps existing files unless told to overwrite", async () => {
    const v = await makeVault();
    v.snapshot([{ path: "/home/me/docs", tree }]);
    const to = target();
    mkdirSync(join(to, "docs"));
    writeFileSync(join(to, "docs/a.txt"), "mine");
    const r = await run(v.objects, ["restore", "latest", "--to", to]);
    expect(r.code).toBe(0);
    expect(readFileSync(join(to, "docs/a.txt"), "utf8")).toBe("mine");
    expect(readFileSync(join(to, "docs/a (restored).txt"), "utf8")).toBe("hello world\n");
    expect(r.err).toMatch(/renamed: .*a\.txt -> a \(restored\)\.txt/);
    const o = await run(v.objects, ["restore", "latest", "--to", to, "--overwrite"]);
    expect(o.code).toBe(0);
    expect(readFileSync(join(to, "docs/a.txt"), "utf8")).toBe("hello world\n");
  });

  it.runIf(posix)("never writes through a symlink already in the target", async () => {
    const v = await makeVault();
    v.snapshot([{ path: "/home/me/docs", tree }]);
    const to = target();
    const outside = target();
    // The folder to restore into holds links where the restore will want a folder and a file.
    symlinkSync(outside, join(to, "docs"));
    const r = await run(v.objects, ["restore", "latest", "--to", to]);
    expect(r.code).toBe(0);
    expect(readdirSync(outside)).toEqual([]);
    expect(readFileSync(join(to, "docs (restored)/a.txt"), "utf8")).toBe("hello world\n");

    const to2 = target();
    mkdirSync(join(to2, "docs"));
    writeFileSync(join(outside, "precious"), "keep");
    symlinkSync(join(outside, "precious"), join(to2, "docs/a.txt"));
    symlinkSync(outside, join(to2, "docs/sub"));
    const o = await run(v.objects, ["restore", "latest", "--to", to2, "--overwrite"]);
    expect(o.code).toBe(0);
    expect(readFileSync(join(outside, "precious"), "utf8")).toBe("keep");
    expect(readdirSync(outside)).toEqual(["precious"]);
    // The link to a file was replaced by the file; the link to a folder was kept aside.
    expect(lstatSync(join(to2, "docs/a.txt")).isFile()).toBe(true);
    expect(readFileSync(join(to2, "docs/sub (restored)/inner.txt"), "utf8")).toBe("inner");
  });

  it("renames names the target system can't hold, or that collide there, and says so", async () => {
    const v = await makeVault();
    v.snapshot([
      {
        path: "/home/me/x",
        tree: [
          { name: "a:b?", file: Buffer.from("1") },
          { name: "CON.txt", file: Buffer.from("2") },
          { name: "trail. ", file: Buffer.from("3") },
          { name: "Readme", file: Buffer.from("4") },
          { name: "README", file: Buffer.from("5") },
          { name: "café", file: Buffer.from("6") }, // NFC
          { name: "café", file: Buffer.from("7") }, // NFD: the same name on macOS
          { name: new Uint8Array([0x62, 0xff]), file: Buffer.from("8") },
        ],
      },
    ]);
    const to = target();
    const r = await run(v.objects, ["restore", "latest", "--to", to], { platform: "win32" });
    expect(r.code).toBe(0);
    const names = readdirSync(join(to, "x")).sort();
    expect(names).toContain("a_b_");
    expect(names).toContain("_CON.txt");
    expect(names).toContain("trail__");
    expect(names.filter((n) => n.toLowerCase().startsWith("readme"))).toEqual([
      "README",
      "Readme (2)",
    ]);
    expect(r.err).toMatch(/renamed: .*a:b\? -> a_b_ \(holds characters/);
    expect(r.err).toMatch(/renamed: .*Readme -> Readme \(2\) \(collides/);
    expect(r.err).toMatch(/not valid UTF-8/);
    // Every file was restored under some name.
    expect(names).toHaveLength(8);
  });

  it("reports a file that fails verification, restores the rest, and exits 1", async () => {
    const v = await makeVault();
    const s = v.snapshot([{ path: "/home/me/docs", tree }]);
    // Damage the record of a.txt's only chunk.
    const pack = Buffer.from(v.objects.get(`packs/${s.pack.slice(0, 2)}/${s.pack}`)!);
    const loc = s.locs.find((l) => l.type === 0x10)!; // the first data chunk: a.txt's
    pack[loc.offset + 30]! ^= 1;
    v.objects.set(`packs/${s.pack.slice(0, 2)}/${s.pack}`, pack);
    const to = target();
    const r = await run(v.objects, ["restore", "latest", "--to", to]);
    expect(r.code).toBe(1);
    expect(r.err).toMatch(/NOT RESTORED: \/home\/me\/docs\/a\.txt/);
    expect(existsSync(join(to, "docs/a.txt"))).toBe(false);
    expect(readFileSync(join(to, "docs/sub/inner.txt"), "utf8")).toBe("inner");
    expect(readdirSync(join(to, "docs")).filter((n) => n.includes("nautilus-restore"))).toEqual([]);
  });

  it("never lets --overwrite replace something this restore made", async () => {
    const v = await makeVault();
    v.snapshot([
      {
        path: "/p",
        tree: [
          { name: "a", file: Buffer.from("AAA") },
          { name: "a (restored)", file: Buffer.from("BBB") },
        ],
      },
    ]);
    const to = target();
    mkdirSync(join(to, "p/a"), { recursive: true }); // a folder where file "a" goes
    const r = await run(v.objects, ["restore", "latest", "--to", to, "--overwrite"]);
    expect(r.code).toBe(0);
    const contents = readdirSync(join(to, "p"))
      .filter((n) => n !== "a")
      .map((n) => readFileSync(join(to, "p", n), "utf8"))
      .sort();
    expect(contents).toEqual(["AAA", "BBB"]);
  });

  it("names roots safely and reports when two share a name", async () => {
    const v = await makeVault();
    const leaf = [{ name: "f", file: Buffer.from("x") }];
    v.snapshot([
      { path: "/a/docs", tree: leaf },
      { path: "/b/docs", tree: leaf },
      { path: "/home/..", tree: leaf },
      { path: "C:\\Users\\me\\Docs", tree: [{ name: "sub", dir: leaf }] },
    ]);
    const to = target();
    const r = await run(v.objects, ["restore", "latest", "--to", to]);
    expect(r.code).toBe(0);
    // Where case doesn't tell names apart, "Docs" is the same name as "docs" too.
    const caseless = process.platform === "darwin" || process.platform === "win32";
    expect(readdirSync(to).sort()).toEqual([
      caseless ? "Docs (3)" : "Docs",
      "docs",
      "docs (2)",
      "root-2",
    ]);
    expect(r.err).toMatch(/renamed: \/b\/docs -> docs \(2\)/);
    const ls = await run(v.objects, ["ls", "latest", "C:\\Users\\me\\Docs\\sub"]);
    expect(ls.code).toBe(0);
    expect(ls.out).toMatch(/ f$/);
  });

  it("escapes control characters in names it prints", async () => {
    const v = await makeVault();
    v.snapshot([
      { path: "/p", tree: [{ name: "x\nNOT RESTORED: fake\u001b[2J", file: Buffer.from("1") }] },
    ]);
    const r = await run(v.objects, ["ls", "latest", "/p"]);
    expect(r.out.split("\n")).toHaveLength(1);
    expect(r.out).toContain("x\\x0aNOT RESTORED: fake\\x1b[2J");
  });

  it("won't guess 'latest' when a snapshot can't be read", async () => {
    const v = await makeVault();
    const old = v.snapshot([{ path: "/p", tree: tree.slice(0, 1) }], 1_600_000_000_000);
    const broken = v.snapshot([{ path: "/p", tree: tree.slice(0, 1) }], 1_700_000_000_000);
    const key = `snapshots/${broken.name}`;
    const b = Buffer.from(v.objects.get(key)!);
    b[b.length - 1]! ^= 1;
    v.objects.set(key, b);
    const to = target();
    const r = await run(v.objects, ["restore", "latest", "--to", to]);
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/unreadable snapshot/);
    expect(r.err).toMatch(/name the snapshot/);
    expect((await run(v.objects, ["restore", old.name, "--to", to])).code).toBe(0);
  });

  it.runIf(posix)("keeps a link and a folder apart when their names fold together", async () => {
    const v = await makeVault();
    const outside = target();
    v.snapshot([
      {
        path: "/p",
        tree: [
          { name: "A", link: outside },
          { name: "a", dir: [{ name: "x", file: Buffer.from("in") }] },
        ],
      },
    ]);
    const to = target();
    const r = await run(v.objects, ["restore", "latest", "--to", to], { platform: "darwin" });
    expect(r.code).toBe(0);
    expect(readdirSync(outside)).toEqual([]);
    expect(readFileSync(join(to, "p/a (2)/x"), "utf8")).toBe("in");
    expect(readlinkSync(join(to, "p/A"))).toBe(outside);
  });

  it("unlocks with the recovery words, and refuses a wrong passphrase", async () => {
    const v = await makeVault();
    v.snapshot([{ path: "/p", tree: tree.slice(0, 1) }]);
    const ok = await run(v.objects, ["snapshots", "--recovery"], {
      secret: v.recoveryWords,
    });
    expect(ok.code).toBe(0);
    const bad = await run(v.objects, ["snapshots"], { secret: "wrong" });
    expect(bad.code).toBe(2);
    expect(bad.err).toMatch(/can't open the vault/);
  });

  it("explains usage errors with exit code 2", async () => {
    const v = await makeVault();
    expect((await run(v.objects, [])).code).toBe(2);
    expect((await run(v.objects, ["restore", "latest"])).err).toMatch(/--to/);
    expect((await run(v.objects, ["frobnicate"])).code).toBe(2);
    expect((await run(v.objects, ["ls"])).code).toBe(2);
    expect((await run(v.objects, ["ls", "zz"])).code).toBe(2);
  });
});

describe("safe names", () => {
  it("follows each system's rules", () => {
    expect(safeName("a\\b", "linux")).toEqual({ name: "a\\b" });
    expect(safeName("a\\b", "win32").name).toBe("a_b");
    expect(safeName("nul", "win32").name).toBe("_nul");
    expect(safeName("LPT1.log", "win32").name).toBe("_LPT1.log");
    expect(safeName("notreserved.con", "win32")).toEqual({ name: "notreserved.con" });
    expect(safeName(new Uint8Array([0xff]), "linux").name).toEqual(Buffer.from([0xff]));
    expect(safeName(new Uint8Array([0xff]), "darwin").renamed).toMatch(/UTF-8/);
    expect(() => safeName("..", "linux")).toThrow();
    expect(collisionKey("Café", "darwin")).toBe(collisionKey("café", "darwin"));
    expect(collisionKey("A", "linux")).not.toBe(collisionKey("a", "linux"));
  });
});

const bucket = process.env.NAUTILUS_TEST_S3_BUCKET;
const endpoint = process.env.NAUTILUS_TEST_S3_ENDPOINT;
describe.skipIf(!bucket || !endpoint)("nautilus-restore as a process (S3 emulator)", () => {
  it("reads the passphrase from stdin and restores", async () => {
    const { PutObjectCommand } = await import("@aws-sdk/client-s3");
    const v = await makeVault();
    v.snapshot([{ path: "/home/me/docs", tree }]);
    const client = new S3Client({
      region: "us-east-1",
      endpoint: endpoint!,
      forcePathStyle: true,
    });
    const prefix = `cli-${Date.now()}-${Math.random().toString(16).slice(2)}/`;
    for (const [Key, Body] of v.objects)
      await client.send(new PutObjectCommand({ Bucket: bucket!, Key: prefix + Key, Body }));
    const to = target();
    const cli = fileURLToPath(new URL("../src/cli/main.ts", import.meta.url));
    const args = ["--import", "tsx", cli, "restore", "latest", "--to", to];
    args.push("--bucket", bucket!, "--region", "us-east-1", "--endpoint", endpoint!);
    args.push("--prefix", prefix);
    const child = spawn(process.execPath, args, { stdio: ["pipe", "pipe", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (d: Buffer) => (stderr += d.toString()));
    child.stdin.end(`${PASS}\n`);
    const code = await new Promise<number | null>((r) => child.on("close", r));
    expect(stderr).toMatch(/all verified/);
    expect(stderr).not.toContain(PASS);
    expect(code).toBe(0);
    expect(readFileSync(join(to, "docs/a.txt"), "utf8")).toBe("hello world\n");
  });
});
