/**
 * Watches the backup roots for changes (M1-15), so a run only walks the folders that changed
 * (runBackup's `changed`) and starts soon after a change rather than at the next hourly run.
 *
 * Events are gathered per root as paths relative to it. The first event of a batch starts a timer
 * (30 s by default); when it fires, `onBatch` asks for a run. A run takes what was gathered, and
 * gives it back if it fails.
 *
 * A root gets a full scan (it is left out of `changed`) whenever what was gathered can't be
 * trusted: until its watch has been running since the last full scan, after a watcher error or
 * dropped events, when the root itself changes, when a path can't be named in bytes, or when too
 * many paths pile up.
 */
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

export interface WatchRoot {
  id: number;
  /** The root's path as stored: bytes. */
  path: Uint8Array;
}

export interface ChangeWatcherOptions {
  subscribe: Subscribe;
  /** Called once per batch of changes, when the batch's window ends. */
  onBatch: () => void;
  /** Absolute folders whose changes don't count (the app's own data folder). */
  ignore: readonly string[];
  /** How long a batch gathers events. Default 30 s. */
  debounceMs?: number;
  /** Most changed paths kept for one root; past that, it gets a full scan. */
  maxPaths?: number;
  onError?: (rootPath: string, e: Error) => void;
  setTimer?: (f: () => void, ms: number) => unknown;
  clearTimer?: (t: unknown) => void;
}

/** What a run takes: per root it may narrow, the changed subtrees. Roots not in it get a full scan. */
export interface Taken {
  changed: Map<number, Uint8Array[]>;
  /** The run failed: what it took counts again. */
  putBack(): void;
}

interface Watched {
  id: number;
  /** The root's path as a string; null if it isn't valid UTF-8 (then it can't be watched). */
  dir: string | null;
  sub: { unsubscribe(): Promise<void> } | null;
  /** The next run must walk all of this root. */
  full: boolean;
  /** Relative paths, '/'-separated, that changed since the last run took them. */
  paths: Set<string>;
}

/** A relative path that leads out of its base. */
const outside = (rel: string) => rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);

export const DEFAULT_DEBOUNCE_MS = 30_000;
const DEFAULT_MAX_PATHS = 10_000;

/** A path as a string, or null if the bytes aren't UTF-8 (a string can't name it then). */
function utf8(b: Uint8Array): string | null {
  const s = Buffer.from(b).toString("utf8");
  return Buffer.from(s, "utf8").equals(Buffer.from(b)) ? s : null;
}

export class ChangeWatcher {
  readonly #o: ChangeWatcherOptions;
  readonly #roots = new Map<number, Watched>();
  #timer: unknown = null;
  /** Bumped by stop(): subscriptions that finish after it are dropped. */
  #epoch = 0;

  constructor(o: ChangeWatcherOptions) {
    this.#o = o;
  }

  /**
   * Watches exactly these roots: new ones start (needing a full scan, since what changed before
   * is unknown), ones no longer listed stop. A root whose watch failed to start is tried again.
   */
  async watch(roots: readonly WatchRoot[]): Promise<void> {
    const epoch = this.#epoch;
    const want = new Set(roots.map((r) => r.id));
    for (const [id, w] of this.#roots)
      if (!want.has(id)) {
        this.#roots.delete(id);
        await w.sub?.unsubscribe().catch(() => {});
      }
    for (const r of roots) {
      let w = this.#roots.get(r.id);
      if (!w) {
        w = { id: r.id, dir: utf8(r.path), sub: null, full: true, paths: new Set() };
        this.#roots.set(r.id, w);
      }
      if (w.sub || w.dir === null) continue;
      const watched = w;
      try {
        const sub = await this.#o.subscribe(
          watched.dir!,
          (err, events) => this.#events(watched, err, events),
          { ignore: [...this.#o.ignore] },
        );
        if (epoch !== this.#epoch || this.#roots.get(r.id) !== watched) {
          await sub.unsubscribe().catch(() => {});
          continue;
        }
        watched.sub = sub;
        // Whatever changed before now went unseen.
        watched.full = true;
      } catch (e) {
        watched.full = true;
        this.#o.onError?.(watched.dir!, e as Error);
      }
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
  take(): Taken {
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

  #events(w: Watched, err: Error | null, events: readonly WatchEvent[]): void {
    if (this.#roots.get(w.id) !== w) return;
    if (err) {
      // Dropped events, a watch that broke: anything may have changed.
      w.full = true;
      this.#o.onError?.(w.dir!, err);
    } else {
      let any = false;
      for (const ev of events) {
        if (this.#ignored(ev.path)) continue;
        any = true;
        const rel = relative(w.dir!, ev.path);
        if (rel === "" || outside(rel)) {
          // The root itself (or something outside it): walk it all.
          w.full = true;
          continue;
        }
        const parts = rel.split(sep);
        // A name a string couldn't hold: what's above it is still exact.
        const bad = parts.findIndex((p) => p.includes("�"));
        if (bad === 0) w.full = true;
        else w.paths.add((bad > 0 ? parts.slice(0, bad) : parts).join("/"));
      }
      this.#cap(w);
      if (!any) return;
    }
    if (this.#timer === null)
      this.#timer = (this.#o.setTimer ?? ((f: () => void, ms: number) => setTimeout(f, ms)))(() => {
        this.#timer = null;
        this.#o.onBatch();
      }, this.#o.debounceMs ?? DEFAULT_DEBOUNCE_MS);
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
