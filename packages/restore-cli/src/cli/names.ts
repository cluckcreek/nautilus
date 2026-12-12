/**
 * Safe names for restored files (spec §9.2). A tree's names come from whatever device wrote it, so
 * each is checked against what the target system can hold as one path component, and against the
 * names already given out in the same folder, since some systems treat names that differ only in
 * case or Unicode normalization as the same. A name that won't do is renamed, never written as is,
 * and the rename is reported.
 */

export type Platform = "linux" | "darwin" | "win32" | (string & {});

const lossy = new TextDecoder("utf-8");
const strict = new TextDecoder("utf-8", { fatal: true });

/** Windows device names, reserved with any extension (CON, CON.txt) and in any case. */
const RESERVED = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(\..*)?$/i;
// eslint-disable-next-line no-control-regex
const WINDOWS_BAD = /[<>:"/\\|?*\u0000-\u001f]/g;

export interface SafeName {
  /** What to create on disk: text, or bytes on Linux for a name that isn't UTF-8. */
  name: string | Buffer;
  /** Why it differs from the stored name, if it does. */
  renamed?: string;
}

function asText(stored: string | Uint8Array): { text: string; valid: boolean } {
  if (typeof stored === "string") return { text: stored, valid: true };
  try {
    return { text: strict.decode(stored), valid: true };
  } catch {
    return { text: lossy.decode(stored), valid: false };
  }
}

/**
 * The name `stored` may take on `platform`, before collisions. Throws for a name no system may hold
 * (empty, `.`, `..`, or holding `/` or NUL): the reader already refuses those, so meeting one here
 * is a bug.
 */
export function safeName(stored: string | Uint8Array, platform: Platform): SafeName {
  const bytes = typeof stored === "string" ? Buffer.from(stored, "utf8") : Buffer.from(stored);
  if (
    bytes.length === 0 ||
    bytes.includes(0x2f) ||
    bytes.includes(0) ||
    bytes.equals(Buffer.from(".")) ||
    bytes.equals(Buffer.from(".."))
  )
    throw new Error("unsafe name reached the restore");
  const { text, valid } = asText(stored);
  if (platform === "linux" || (platform !== "darwin" && platform !== "win32")) {
    // Any bytes but "/" and NUL make a name here.
    return valid ? { name: text } : { name: bytes };
  }
  let name = text;
  const why: string[] = [];
  if (!valid) why.push("not valid UTF-8");
  if (platform === "win32") {
    const replaced = name.replace(WINDOWS_BAD, "_");
    if (replaced !== name) why.push("holds characters Windows doesn't allow in a name");
    name = replaced;
    const trimmed = name.replace(/[. ]+$/, (m) => "_".repeat(m.length));
    if (trimmed !== name) why.push("ends in a dot or space");
    name = trimmed;
    if (RESERVED.test(name)) {
      why.push("is a reserved device name on Windows");
      name = `_${name}`;
    }
  }
  return why.length ? { name, renamed: why.join(", ") } : { name };
}

/** The key under which two names count as the same on `platform`. */
export function collisionKey(name: string | Buffer, platform: Platform): string {
  if (typeof name !== "string") return `b:${name.toString("latin1")}`;
  if (platform === "darwin" || platform === "win32")
    return `s:${name.normalize("NFC").toLowerCase()}`;
  return `b:${Buffer.from(name, "utf8").toString("latin1")}`;
}

/** `name (2).ext`, `name (3).ext`… keeping the extension, for text names; bytes get a suffix. */
export function numbered(name: string | Buffer, n: number, label = String(n)): string | Buffer {
  if (typeof name !== "string") return Buffer.concat([name, Buffer.from(` (${label})`)]);
  const dot = name.lastIndexOf(".");
  return dot > 0 ? `${name.slice(0, dot)} (${label})${name.slice(dot)}` : `${name} (${label})`;
}

/** Hands out names in one folder: each stored name gets a safe one no other entry has. */
export class FolderNames {
  readonly #used = new Set<string>();
  constructor(readonly platform: Platform) {}

  /** Whether `name` (or one the same on this platform) has been given out. */
  has(name: string | Buffer): boolean {
    return this.#used.has(collisionKey(name, this.platform));
  }

  /** Reserves `name` (for something already decided, such as an existing file). */
  claim(name: string | Buffer): boolean {
    const k = collisionKey(name, this.platform);
    if (this.#used.has(k)) return false;
    this.#used.add(k);
    return true;
  }

  /** A safe, unique name for a stored one. */
  assign(stored: string | Uint8Array): SafeName {
    const s = safeName(stored, this.platform);
    if (this.claim(s.name)) return s;
    for (let n = 2; ; n++) {
      const alt = numbered(s.name, n);
      if (this.claim(alt))
        return {
          name: alt,
          renamed: [s.renamed, "collides with another name in the folder"]
            .filter(Boolean)
            .join(", "),
        };
    }
  }
}

/**
 * Control characters, and bidirectional overrides that reorder what a terminal shows: escaped in
 * messages, so a hostile name can't fake output lines or rewrite the screen.
 */
// eslint-disable-next-line no-control-regex
const UNPRINTABLE = /[\u0000-\u001f\u007f-\u009f‎‏‪-‮⁦-⁩]/gu;

/** A name for messages: printable text as is, everything else as \xNN or \u{…} escapes. */
export function display(name: string | Uint8Array): string {
  const { text, valid } = asText(name);
  if (valid)
    return text.replace(UNPRINTABLE, (c) => {
      const n = c.codePointAt(0)!;
      return n < 0x100 ? `\\x${n.toString(16).padStart(2, "0")}` : `\\u{${n.toString(16)}}`;
    });
  return [...Buffer.from(name)]
    .map((b) =>
      b >= 0x20 && b < 0x7f && b !== 0x5c
        ? String.fromCharCode(b)
        : `\\x${b.toString(16).padStart(2, "0")}`,
    )
    .join("");
}
