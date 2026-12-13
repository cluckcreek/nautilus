/**
 * Names on disk for restored entries (spec §9.2). Tree names come from whatever device wrote the
 * tree, so each is checked against what the target system can hold as one path component, and
 * against the other names in the same folder, which some systems treat as equal when they differ
 * only in case or Unicode normalization. A name that won't do is renamed, and the caller reports
 * it.
 */
import { isValidName } from "../format/tree.js";

export type TargetPlatform = NodeJS.Platform;

const fatal = new TextDecoder("utf-8", { fatal: true });
const lenient = new TextDecoder("utf-8");

/** Device names Windows reserves, with any extension and in any case. */
const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(\..*)?$/i;
// eslint-disable-next-line no-control-regex
const WINDOWS_FORBIDDEN = /[<>:"/\\|?*\u0000-\u001f]/g;

export interface DiskName {
  /** Text, or raw bytes on systems that take any bytes (Linux) for a name that isn't UTF-8. */
  name: string | Buffer;
  /** Why it differs from the stored name, if it does. */
  renamed?: string;
}

const bytesOf = (n: string | Uint8Array) =>
  typeof n === "string" ? Buffer.from(n, "utf8") : Buffer.from(n);

/** The name a stored one takes on `platform`, before collisions are considered. */
export function diskName(stored: string | Uint8Array, platform: TargetPlatform): DiskName {
  const raw = bytesOf(stored);
  // The tree reader already refuses these; meeting one here is a bug, not a hostile tree.
  if (!isValidName(raw)) throw new Error("an invalid name reached the restore");
  let text: string;
  let utf8 = true;
  try {
    text = typeof stored === "string" ? stored : fatal.decode(raw);
  } catch {
    text = lenient.decode(raw);
    utf8 = false;
  }
  if (platform !== "darwin" && platform !== "win32") return utf8 ? { name: text } : { name: raw };
  const why: string[] = [];
  if (!utf8) why.push("isn't valid UTF-8");
  if (platform === "win32") {
    const replaced = text.replace(WINDOWS_FORBIDDEN, "_");
    if (replaced !== text) why.push("has characters Windows doesn't allow");
    text = replaced;
    const trimmed = text.replace(/[. ]+$/, (m) => "_".repeat(m.length));
    if (trimmed !== text) why.push("ends in a dot or a space");
    text = trimmed;
    if (WINDOWS_RESERVED.test(text)) {
      why.push("is a device name Windows reserves");
      text = `_${text}`;
    }
  }
  return why.length ? { name: text, renamed: why.join(", ") } : { name: text };
}

/** Names that are the same file on `platform` share this key. */
export function sameNameKey(name: string | Buffer, platform: TargetPlatform): string {
  if (typeof name !== "string") return `b${name.toString("latin1")}`;
  if (platform === "darwin" || platform === "win32")
    return `t${name.normalize("NFC").toLowerCase()}`;
  return `b${Buffer.from(name, "utf8").toString("latin1")}`;
}

/** `photo (2).jpg`: the label before the extension of a text name, after a bytes name. */
export function withSuffix(name: string | Buffer, label: string): string | Buffer {
  if (typeof name !== "string") return Buffer.concat([name, Buffer.from(` (${label})`)]);
  const dot = name.lastIndexOf(".");
  return dot > 0 ? `${name.slice(0, dot)} (${label})${name.slice(dot)}` : `${name} (${label})`;
}

/** The names given out in one folder. */
export class NameTable {
  readonly #taken = new Set<string>();
  constructor(readonly platform: TargetPlatform) {}

  has(name: string | Buffer): boolean {
    return this.#taken.has(sameNameKey(name, this.platform));
  }

  /** Takes `name`; false if it (or an equal one on this platform) is taken. */
  take(name: string | Buffer): boolean {
    const k = sameNameKey(name, this.platform);
    if (this.#taken.has(k)) return false;
    this.#taken.add(k);
    return true;
  }

  /** A name for a stored one that the platform can hold and nothing else in the folder has. */
  assign(stored: string | Uint8Array): DiskName {
    const d = diskName(stored, this.platform);
    if (this.take(d.name)) return d;
    for (let n = 2; ; n++) {
      const alt = withSuffix(d.name, String(n));
      if (this.take(alt)) {
        const why = [d.renamed, "is the same name as another entry on this system"];
        return { name: alt, renamed: why.filter(Boolean).join(", ") };
      }
    }
  }
}

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f‎‏‪-‮⁦-⁩\\]/gu;

/** A stored name or path as text for reports: control characters and invalid bytes escaped. */
export function printable(name: string | Uint8Array): string {
  let text: string;
  if (typeof name === "string") text = name;
  else {
    const bytes = name;
    try {
      text = fatal.decode(bytes);
    } catch {
      return [...bytes]
        .map((b) =>
          b >= 0x20 && b < 0x7f && b !== 0x5c
            ? String.fromCharCode(b)
            : `\\x${b.toString(16).padStart(2, "0")}`,
        )
        .join("");
    }
  }
  return text.replace(CONTROL, (c) => {
    const n = c.codePointAt(0)!;
    return n < 0x100 ? `\\x${n.toString(16).padStart(2, "0")}` : `\\u{${n.toString(16)}}`;
  });
}
