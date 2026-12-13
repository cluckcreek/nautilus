/**
 * Exclude patterns. A pattern without a `/` matches a name at any depth (`*.tmp`, `node_modules`).
 * A pattern with a `/` matches a path relative to the backup root (`build/out`); a leading `/`
 * anchors it the same way and is ignored. A trailing `/` matches only directories.
 *
 * `*` matches within one name, `**` any number of whole names, `?` one character, `[abc]` and
 * `[!a-z]` one character from a set. Matching is on the UTF-8 text of names (invalid bytes become
 * U+FFFD), and case-sensitive unless compiled with `ignoreCase` (the scanner does on Windows and
 * macOS).
 */

export interface ExcludeRule {
  pattern: string;
  /** Matches the path relative to the root, or a single name. */
  test(relPath: string, name: string, isDir: boolean): boolean;
}

// Only syntax characters: under the `u` flag, escaping anything else is itself an error.
const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, (m) => `\\${m}`);

function segmentRegex(seg: string): string {
  let out = "";
  for (let i = 0; i < seg.length; i++) {
    const c = seg[i]!;
    if (c === "*") out += "[^/]*";
    else if (c === "?") out += "[^/]";
    else if (c === "[") {
      const end = seg.indexOf("]", i + 2);
      if (end === -1) {
        out += "\\[";
        continue;
      }
      let body = seg.slice(i + 1, end);
      const negate = body.startsWith("!") || body.startsWith("^");
      if (negate) body = body.slice(1);
      body = body.replace(/[\\\]^]/g, (m) => `\\${m}`);
      out += negate ? `[^/${body}]` : `[${body}]`;
      i = end;
    } else out += escape(c);
  }
  return out;
}

/**
 * Compiles one pattern. Empty patterns and comments (`#…`) give undefined. A pattern that isn't
 * valid glob syntax (such as `[z-a]`) matches only its own text, literally, rather than failing
 * every backup.
 */
export function compileExclude(
  raw: string,
  o: { ignoreCase?: boolean } = {},
): ExcludeRule | undefined {
  let p = raw.trim();
  if (p === "" || p.startsWith("#")) return undefined;
  const dirOnly = p.endsWith("/");
  if (dirOnly) p = p.replace(/\/+$/, "");
  const anchored = p.includes("/");
  p = p.replace(/^\/+/, "");
  if (p === "") return undefined;
  const parts = p.split("/").filter((s) => s !== "");
  let re = "";
  parts.forEach((seg, i) => {
    const last = i === parts.length - 1;
    if (seg === "**") re += last ? ".*" : "(?:[^/]+/)*";
    else re += segmentRegex(seg) + (last ? "" : "/");
  });
  const flags = o.ignoreCase ? "ui" : "u";
  let rx: RegExp;
  try {
    rx = new RegExp(`^${re}$`, flags);
  } catch {
    rx = new RegExp(`^${escape(p)}$`, flags);
  }
  return {
    pattern: raw,
    test: (relPath, name, isDir) => {
      if (dirOnly && !isDir) return false;
      return rx.test(anchored ? relPath : name);
    },
  };
}

/** Names excluded everywhere by default: package caches, OS trash and metadata. */
export const DEFAULT_EXCLUDES: readonly string[] = [
  "node_modules/",
  ".Trash/",
  ".Trashes/",
  ".Trash-*/",
  "$RECYCLE.BIN/",
  "System Volume Information/",
  ".Spotlight-V100/",
  ".fseventsd/",
  ".DocumentRevisions-V100/",
  ".TemporaryItems/",
  ".DS_Store",
  "Thumbs.db",
  "ehthumbs.db",
];

/**
 * Absolute folders excluded by default (OS caches), given the home directory and platform. The
 * app's own data folder is added by the caller.
 */
export function defaultExcludedPaths(home: string, platform: NodeJS.Platform): string[] {
  if (platform === "darwin") return [`${home}/Library/Caches`, `${home}/.Trash`];
  if (platform === "win32")
    return [
      `${home}\\AppData\\Local\\Temp`,
      `${home}\\AppData\\Local\\Microsoft\\Windows\\INetCache`,
    ];
  return [`${home}/.cache`, `${home}/.local/share/Trash`];
}
