/**
 * Watches the backup roots for changes (M1-15), so a backup starts soon after a change and walks
 * only the folders that changed (runBackup's `changed`).
 *
 * Events are gathered per root as paths relative to it. The first event of a batch starts a timer
 * (30 s by default); when it fires, `onBatch` asks for a run. A run takes what was gathered, and
 * gives it back if it fails.
 *
 * Only runs the watcher asked for are narrowed this way: scheduled runs walk everything (main
 * decides), so whatever a watch can miss is caught within the hour: Linux drops events when its
 * queue overflows without saying so, network file systems don't report other machines' changes,
 * and a folder past the inotify watch limit goes unwatched.
 *
 * A root gets a full scan (it is left out of `changed`) whenever its watch can't vouch for it:
 * until the watch has run since the root's last full scan; after a watcher error (the watch is
 * dropped and started again); when the root itself changes or is replaced; when a name can't be
 * represented; and when too many paths pile up. On Linux a folder created or moved into a root is
 * watched only at its top, so the root's watch is started again after the run that takes it.
 */
import { readdirSync, realpathSync } from "node:fs";
import { stat } from "node:fs/promises";
import { isAbsolute, relative, sep } from "node:path";

/** What @parcel/watcher's subscribe gives, narrowed to what's used here. */
export interface WatchEvent {
  path: string;
  type: "create" | "update" | "delete";
}
export type Subscribe = (
  dir: string,
  fn: (err: Error | null, events: WatchEvent[]) => void,
  opts: { ignore?: string[] },
) => Promise<{ unsubscribe(): Promise<void> }>;

/** An exclude rule, as runBackup's scanner applies it (core's compileExclude). */
export interface ExcludeTest {
  test(relPath: string, name: string, isDir: boolean): boolean;
}

export interface WatchRoot {
  id: number;
  /** The root's path as stored: bytes. */
  path: Uint8Array;
  /** Its exclude rules: changes to what they exclude don't count. */
  excludes?: readonly ExcludeTest[];
}

export interface ChangeWatcherOptions {
  subscribe: Subscribe;
  /** Called once per batch of changes, when the batch's window ends. */
  onBatch: () => void;
  /** Absolute folders whose changes don't count (the app's own data folder, OS caches). */
  ignore: readonly string[];
  /** How long a batch gathers events. Default 30 s. */
  debounceMs?: number;
  /** Most changed paths kept for one root; past that, it gets a full scan. */
  maxPaths?: number;
  platform?: NodeJS.Platform;
  onError?: (rootPath: string, e: Error) => void;
  now?: () => number;
  setTimer?: (f: () => void, ms: number) => unknown;
  clearTimer?: (t: unknown) => void;
  /** For tests: whether a path is a folder with folders in it, and a folder's identity. */
  hasSubdirs?: (path: string) => boolean;
  identity?: (path: string) => Promise<string | null>;
}

/** What a run takes: per root it may narrow, the changed subtrees. Roots not in it get a full scan. */
export interface Taken {
  changed: Map<number, Uint8Array[]>;
  /** The run failed: what it took counts again. */
  putBack(): void;
}

interface Watched {
  id: number;
  path: Buffer;
  excludes: readonly ExcludeTest[];
  /** The root's path as a string; null if it isn't valid UTF-8 (then it can't be watched). */
  dir: string | null;
  /** The same folder with symlinks resolved, as some systems report events (macOS /private). */
  real: string | null;
  /** The folder's identity (device and inode) when the watch began. */
  identity: string | null;
  sub: { unsubscribe(): Promise<void> } | null;
  /** A subscribe under way. */
  starting: boolean;
  /** Failed subscribes in a row, and when to try again. */
  failures: number;
  retryAt: number;
  /** The next run must walk all of this root. */
  full: boolean;
  /** Start the watch again after the next run (Linux: a folder came in). */
  restart: boolean;
  /** Relative paths, '/'-separated, that changed since the last run took them. */
  paths: Set<string>;
}

/** A relative path that leads out of its base. */
const outside = (rel: string) => rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);

export const DEFAULT_DEBOUNCE_MS = 30_000;
const DEFAULT_MAX_PATHS = 10_000;
const RETRY_MAX_MS = 60 * 60_000;

/** A path as a string, or null if the bytes aren't UTF-8 (a string can't name it then). */
function utf8(b: Uint8Array): string | null {
  const s = Buffer.from(b).toString("utf8");
  return Buffer.from(s, "utf8").equals(Buffer.from(b)) ? s : null;
}

function realOf(dir: string): string | null {
  try {
    return realpathSync(dir);
  } catch {
    return null;
  }
}

async function identityOf(path: string): Promise<string | null> {
  try {
    const s = await stat(path, { bigint: true });
    return `${s.dev}:${s.ino}`;
  } catch {
    return null;
  }
}

/** A folder's identity, or "unknown" if asking takes too long (a network mount gone away). */
const IDENTITY_TIMEOUT_MS = 2000;
const UNKNOWN = "unknown";
async function within(p: Promise<string | null>): Promise<string | null> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<string>(
    (r) => (timer = setTimeout(() => r(UNKNOWN), IDENTITY_TIMEOUT_MS)),
  );
  try {
    return await Promise.race([p, late]);
  } finally {
    clearTimeout(timer);
  }
}

/** Whether a folder has folders in it: one moved in whole rather than just made. */
function hasSubdirs(path: string): boolean {
  try {
    return readdirSync(path, { withFileTypes: true }).some((d) => d.isDirectory());
  } catch {
    return false;
  }
}

export class ChangeWatcher {
  readonly #o: ChangeWatcherOptions;
  readonly #platform: NodeJS.Platform;
  readonly #roots = new Map<number, Watched>();
  #timer: unknown = null;
  /** Bumped by stop(): work started before it stops where it is. */
  #epoch = 0;

  constructor(o: ChangeWatcherOptions) {
    this.#o = o;
    this.#platform = o.platform ?? process.platform;
  }

  get #now(): number {
    return (this.#o.now ?? Date.now)();
  }

  /**
   * Watches exactly these roots: new ones start (needing a full scan, since what changed before
   * is unknown), ones no longer listed stop, and ones whose watch failed or must start again are
   * started again (failed ones after a growing wait).
   */
  async watch(roots: readonly WatchRoot[]): Promise<void> {
    const epoch = this.#epoch;
    const want = new Map(roots.map((r) => [r.id, r]));
    for (const [id, w] of [...this.#roots]) {
      const r = want.get(id);
      // An ID can be reused for another folder: that's another root.
      if (!r || !w.path.equals(Buffer.from(r.path))) {
        this.#roots.delete(id);
        await w.sub?.unsubscribe().catch(() => {});
        if (epoch !== this.#epoch) return;
      }
    }
    for (const r of roots) {
      if (epoch !== this.#epoch) return;
      let w = this.#roots.get(r.id);
      if (!w) {
        const dir = utf8(r.path);
        w = {
          id: r.id,
          path: Buffer.from(r.path),
          excludes: r.excludes ?? [],
          dir,
          real: null,
          identity: null,
          sub: null,
          starting: false,
          failures: 0,
          retryAt: 0,
          full: true,
          restart: false,
          paths: new Set(),
        };
        this.#roots.set(r.id, w);
      }
      w.excludes = r.excludes ?? [];
      if (w.restart && w.sub) {
        const old = w.sub;
        w.sub = null;
        w.restart = false;
        await old.unsubscribe().catch(() => {});
        if (epoch !== this.#epoch) return;
      }
      if (w.sub || w.starting || w.dir === null || this.#now < w.retryAt) continue;
      await this.#start(w, epoch);
    }
  }

  async #start(w: Watched, epoch: number): Promise<void> {
    w.starting = true;
    // Whatever changes before the watch is in place goes unseen.
    w.full = true;
    try {
      const sub = await this.#o.subscribe(
        w.dir!,
        (err, events) => this.#events(w, err, events),
        // Parcel reads a path with glob characters as a glob; those are filtered here instead.
        { ignore: this.#o.ignore.filter((p) => !/[[\]{}()*?!]/.test(p)) },
      );
      if (epoch !== this.#epoch || this.#roots.get(w.id) !== w) {
        await sub.unsubscribe().catch(() => {});
        return;
      }
      w.sub = sub;
      w.real = realOf(w.dir!);
      w.identity = await within((this.#o.identity ?? identityOf)(w.dir!));
      if (epoch !== this.#epoch || this.#roots.get(w.id) !== w) return;
      w.failures = 0;
      w.retryAt = 0;
    } catch (e) {
      w.failures++;
      w.retryAt = this.#now + Math.min(RETRY_MAX_MS, 60_000 * 2 ** (w.failures - 1));
      this.#o.onError?.(w.dir!, e as Error);
    } finally {
      w.starting = false;
    }
  }

  /**
   * The next run walks this root in full, or every root with no ID: what the watch dropped as
   * excluded may be wanted now (the excludes changed).
   */
  rescan(id?: number): void {
    for (const w of this.#roots.values())
      if (id === undefined || w.id === id) {
        w.full = true;
        w.paths.clear();
      }
  }

  /** Stops every watch (the vault locked): what was gathered is forgotten. */
  async stop(): Promise<void> {
    this.#epoch++;
    if (this.#timer !== null) (this.#o.clearTimer ?? clearTimeout)(this.#timer as never);
    this.#timer = null;
    const subs = [...this.#roots.values()].map((w) => w.sub);
    this.#roots.clear();
    await Promise.all(subs.map((s) => s?.unsubscribe().catch(() => {})));
  }

  /** What changed since the last take, for a run. A full run calls it too, to start afresh. */
  async take(): Promise<Taken> {
    // A folder replaced (or unmounted) under its watch: the watch is of something else. One that
    // doesn't answer can't vouch for anything either.
    await Promise.all(
      [...this.#roots.values()].map(async (w) => {
        if (!w.sub) return;
        const id = await within((this.#o.identity ?? identityOf)(w.dir!));
        if (w.sub && this.#roots.get(w.id) === w && (id === UNKNOWN || id !== w.identity))
          this.#drop(w);
      }),
    );
    const changed = new Map<number, Uint8Array[]>();
    const took: { w: Watched; full: boolean; paths: Set<string> }[] = [];
    for (const w of this.#roots.values()) {
      // A root that isn't watched right now can't say what changed.
      const full = w.full || !w.sub;
      if (!full)
        changed.set(
          w.id,
          [...w.paths].map((p) => Buffer.from(p, "utf8")),
        );
      took.push({ w, full: w.full, paths: w.paths });
      w.full = false;
      w.paths = new Set();
    }
    return {
      changed,
      putBack: () => {
        for (const t of took) {
          if (this.#roots.get(t.w.id) !== t.w) continue;
          t.w.full ||= t.full;
          for (const p of t.paths) t.w.paths.add(p);
          this.#cap(t.w);
        }
      },
    };
  }

  /** Whether a root's changes are being gathered (for status and tests). */
  watching(id: number): boolean {
    return !!this.#roots.get(id)?.sub;
  }

  /** Ends a watch that can no longer be trusted: the root is walked whole, and watched again. */
  #drop(w: Watched): void {
    w.full = true;
    const sub = w.sub;
    w.sub = null;
    void sub?.unsubscribe().catch(() => {});
  }

  /** `path` relative to the root, or null if it isn't inside it. */
  #relative(w: Watched, path: string): string | null {
    for (const base of [w.dir!, w.real]) {
      if (base === null) continue;
      const rel = relative(base, path);
      if (!outside(rel)) return rel;
    }
    return null;
  }

  #events(w: Watched, err: Error | null, events: readonly WatchEvent[]): void {
    if (this.#roots.get(w.id) !== w || !w.sub) return;
    let any = false;
    if (err) {
      // Dropped events, a watch that broke (which may have ended it): anything may have changed.
      this.#o.onError?.(w.dir!, err);
      this.#drop(w);
      any = true;
    } else {
      for (const ev of events) {
        if (this.#ignored(ev.path)) continue;
        const rel = this.#relative(w, ev.path);
        if (rel === null || rel === "") {
          // The root itself was deleted, moved or replaced: its watch may be gone with it.
          this.#drop(w);
          any = true;
          break;
        }
        const parts = rel.split(sep);
        if (this.#excluded(w, parts)) continue;
        any = true;
        // Names a string couldn't hold, and Windows short names (LONGFO~1): what's above them is
        // still exact.
        const bad = parts.findIndex(
          (p) => p.includes("�") || (this.#platform === "win32" && /~\d/.test(p)),
        );
        if (bad === 0) w.full = true;
        else w.paths.add((bad > 0 ? parts.slice(0, bad) : parts).join("/"));
        // Linux watches a folder that comes in, but not the folders already inside it (moved in
        // whole, or made by mkdir -p before the watch on it was set).
        if (this.#platform === "linux" && ev.type === "create" && !w.restart)
          if ((this.#o.hasSubdirs ?? hasSubdirs)(ev.path)) w.restart = true;
      }
      this.#cap(w);
    }
    if (any && this.#timer === null)
      this.#timer = (this.#o.setTimer ?? ((f: () => void, ms: number) => setTimeout(f, ms)))(() => {
        this.#timer = null;
        this.#o.onBatch();
      }, this.#o.debounceMs ?? DEFAULT_DEBOUNCE_MS);
  }

  /** Whether an exclude rule covers the path (its folders, or the entry itself as a file). */
  #excluded(w: Watched, parts: readonly string[]): boolean {
    if (!w.excludes.length) return false;
    for (let i = 0; i < parts.length; i++) {
      const rel = parts.slice(0, i + 1).join("/");
      const last = i === parts.length - 1;
      // An ancestor is a folder. The entry itself may be either: only a rule for files (or for
      // both) is sure to exclude it, so a folder rule doesn't hide a file of that name.
      if (w.excludes.some((x) => x.test(rel, parts[i]!, !last))) return true;
    }
    return false;
  }

  #cap(w: Watched): void {
    if (w.paths.size > (this.#o.maxPaths ?? DEFAULT_MAX_PATHS)) {
      w.full = true;
      w.paths = new Set();
    }
  }

  #ignored(path: string): boolean {
    return this.#o.ignore.some((i) => {
      const r = relative(i, path);
      return r === "" || !outside(r);
    });
  }
}
