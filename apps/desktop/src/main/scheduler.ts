/**
 * When backups run (M1-14): on a schedule (hourly by default), with a full rescan at least daily,
 * and on "Back up now". One run at a time: whatever asks for a run while one is going collapses
 * into a single follow-up run. A run needs the vault unlocked; one that finds it locked waits for
 * the next unlock (after a reboot, scheduled runs wait for the passphrase).
 *
 * It holds no keys and does no I/O itself: `run` does the work (in the core process), and
 * `onFinished` persists the times.
 */

import type { Schedule } from "../shared/api.js";

/** Minutes between scheduled runs, and a full rescan at least every so many hours. */
export type ScheduleSettings = Schedule;

export const DEFAULT_SCHEDULE: ScheduleSettings = { intervalMinutes: 60, fullScanHours: 24 };

export type RunReason = "schedule" | "manual" | "changes";

export interface RunRequest {
  /** Walk every folder rather than only changed ones. */
  full: boolean;
  /**
   * Why: the strongest of the requests it stands for (manual, then schedule, then changes). Only a
   * run asked for by changes alone may walk just what the watcher saw (main decides); one that
   * stands for a scheduled run too walks everything.
   */
  reason: RunReason;
}

/**
 * What a run came to. "locked": the vault was locked (or locked during the run), so it runs again
 * once unlocked. "nothing": there was nothing to back up.
 */
export type RunOutcome = "done" | "nothing" | "failed" | "locked" | "cancelled";

/**
 * Whether a run walks every folder: all but those asked for by changes alone, which walk only what
 * the watcher saw (M1-15). Main passes this to the core as `full`.
 */
export const walksAll = (r: RunRequest): boolean => r.full || r.reason !== "changes";

export interface SchedulerOptions {
  settings: ScheduleSettings;
  /** When the last run finished (ms since the epoch), and the last full one. */
  lastRun?: number;
  lastFullScan?: number;
  /**
   * When the last run that walked everything finished: the schedule counts from it, so runs for
   * changes don't put off the walk that catches what a watch missed. Default: `lastRun`.
   */
  lastWalk?: number;
  run(r: RunRequest): Promise<RunOutcome>;
  /** After each run that did run: persist the times. */
  onFinished?(
    r: RunRequest,
    outcome: RunOutcome,
    times: { lastRun: number; lastWalk?: number; lastFullScan?: number },
  ): void;
  /**
   * Least time between the end of a run and a run asked for by changes alone (default 5 minutes),
   * so a folder that never stops changing doesn't start a run every 30 seconds.
   */
  changesGapMs?: number;
  now?: () => number;
  setTimer?: (f: () => void, ms: number) => unknown;
  clearTimer?: (t: unknown) => void;
}

export const DEFAULT_CHANGES_GAP_MS = 5 * 60_000;

export interface SchedulerStatus {
  running: RunRequest | null;
  /**
   * A run asked for while one was going (it starts when that ends), or by changes too soon after
   * the last run (it starts when the gap is over).
   */
  queued: RunRequest | null;
  /** A run waiting for the vault to be unlocked. */
  waitingForUnlock: RunRequest | null;
  /** When the next scheduled run is due, or null when stopped. */
  next: number | null;
  lastRun: number | null;
  lastOutcome: Exclude<RunOutcome, "locked"> | null;
  /** Why the last run failed, if it did. */
  lastError: string | null;
}

const URGENCY: Record<RunReason, number> = { changes: 0, schedule: 1, manual: 2 };

/** One request standing for both: full if either is, and the more urgent reason. */
function merge(a: RunRequest | null, b: RunRequest): RunRequest {
  if (!a) return { ...b };
  return {
    full: a.full || b.full,
    reason: URGENCY[b.reason] > URGENCY[a.reason] ? b.reason : a.reason,
  };
}

export class Scheduler {
  #o: SchedulerOptions;
  #settings: ScheduleSettings;
  #lastRun: number | null;
  #lastFullScan: number | null;
  #lastWalk: number | null;
  #lastOutcome: Exclude<RunOutcome, "locked"> | null = null;
  #lastError: string | null = null;
  #running: RunRequest | null = null;
  #queued: RunRequest | null = null;
  #waiting: RunRequest | null = null;
  /** A run asked for by changes, held until the gap after the last run is over. */
  #deferred: RunRequest | null = null;
  #deferTimer: unknown = null;
  #timer: unknown = null;
  #next: number | null = null;
  #started = false;
  /** The vault was unlocked while the current run went: if it ends "locked", it runs again. */
  #unlockedDuringRun = false;
  /** The run in progress, for tests and for a clean stop. */
  #current: Promise<void> | null = null;

  constructor(o: SchedulerOptions) {
    this.#o = o;
    this.#settings = { ...o.settings };
    this.#lastRun = o.lastRun ?? null;
    this.#lastFullScan = o.lastFullScan ?? null;
    this.#lastWalk = o.lastWalk ?? o.lastRun ?? null;
  }

  get #now(): number {
    return (this.#o.now ?? Date.now)();
  }

  /** Starts the schedule: the first run is due an interval after the last one (now if overdue). */
  start(): void {
    this.#started = true;
    this.#arm();
  }

  /**
   * Stops the schedule (on quit). Nothing more starts, and a run in progress isn't recorded: it
   * was cut short, and the next start resumes it (M1-10).
   */
  stop(): void {
    this.#started = false;
    this.#queued = null;
    this.#waiting = null;
    this.#undefer();
    this.#disarm();
  }

  /**
   * Forgets when runs last went (another bucket or vault): the next is due now, as a full scan.
   * Callers lock the vault first, so a run under way ends "locked" and can't write old times back.
   */
  reset(): void {
    this.#lastRun = this.#lastFullScan = this.#lastWalk = null;
    this.#lastOutcome = this.#lastError = null;
    if (this.#started && !this.#running) this.#arm();
  }

  /** "Back up now". */
  backupNow(): void {
    this.trigger({ full: false, reason: "manual" });
  }

  /** Asks for a run: now if none is going, else once the current one ends. */
  trigger(r: RunRequest): void {
    if (!this.#started) return;
    if (this.#running) {
      this.#queued = merge(this.#queued, r);
      return;
    }
    this.#launch(merge(this.#waiting, r));
  }

  /** Starts a run now, unless changes alone asked for it too soon after the last: then later. */
  #launch(r: RunRequest): void {
    const all = merge(this.#deferred, r);
    const gap = this.#o.changesGapMs ?? DEFAULT_CHANGES_GAP_MS;
    const left = this.#lastRun === null ? 0 : this.#lastRun + gap - this.#now;
    if (all.reason === "changes" && left > 0 && !this.#waiting) {
      this.#deferred = all;
      this.#deferTimer ??= (this.#o.setTimer ?? ((f: () => void, ms: number) => setTimeout(f, ms)))(
        () => {
          this.#deferTimer = null;
          const d = this.#deferred;
          this.#deferred = null;
          if (d) this.trigger(d);
        },
        Math.min(left, gap),
      );
      return;
    }
    this.#undefer();
    this.#begin(all);
  }

  #undefer(): void {
    if (this.#deferTimer !== null) (this.#o.clearTimer ?? clearTimeout)(this.#deferTimer as never);
    this.#deferTimer = null;
    this.#deferred = null;
  }

  /** The vault was unlocked: a run that was waiting for it starts. */
  unlocked(): void {
    if (this.#running) this.#unlockedDuringRun = true;
    else if (this.#waiting && this.#started) this.#begin(this.#waiting);
  }

  /**
   * Time may have jumped (a wake from sleep): runs that came due meanwhile start now rather than
   * when a timer set before the sleep gets round to it.
   */
  poke(): void {
    if (this.#started && !this.#running) this.#arm();
  }

  setSettings(s: ScheduleSettings): void {
    this.#settings = { ...s };
    if (this.#started && !this.#running) this.#arm();
  }

  get settings(): ScheduleSettings {
    return { ...this.#settings };
  }

  status(): SchedulerStatus {
    return {
      running: this.#running && { ...this.#running },
      queued: (this.#queued ?? this.#deferred) && { ...(this.#queued ?? this.#deferred)! },
      waitingForUnlock: this.#waiting && { ...this.#waiting },
      next: this.#next,
      lastRun: this.#lastRun,
      lastOutcome: this.#lastOutcome,
      lastError: this.#lastError,
    };
  }

  /** Resolves once no run is going (for tests). */
  async idle(): Promise<void> {
    while (this.#current) await this.#current;
  }

  #fullDue(at: number): boolean {
    return (
      this.#lastFullScan === null ||
      at - this.#lastFullScan >= this.#settings.fullScanHours * 3_600_000
    );
  }

  #disarm(): void {
    if (this.#timer !== null) (this.#o.clearTimer ?? clearTimeout)(this.#timer as never);
    this.#timer = null;
    this.#next = null;
  }

  /**
   * Sets the timer for the next scheduled run. Not while a run waits for the vault: that one stands
   * for every scheduled run until the unlock, so a locked vault isn't asked again and again.
   */
  #arm(): void {
    this.#disarm();
    if (!this.#started || this.#waiting) return;
    const interval = this.#settings.intervalMinutes * 60_000;
    const now = this.#now;
    // A last run "in the future" means the clock went back: count from now, not from then.
    // Counted from the last run that walked everything: runs for changes don't put it off.
    const due = this.#lastWalk === null ? now : Math.min(this.#lastWalk, now) + interval;
    this.#next = Math.max(due, now);
    const set = this.#o.setTimer ?? ((f: () => void, ms: number) => setTimeout(f, ms));
    this.#timer = set(() => {
      this.#timer = null;
      // The clock went back while it waited: wait the rest.
      if (this.#now < this.#next!) return this.#arm();
      this.trigger({ full: this.#fullDue(this.#now), reason: "schedule" });
    }, this.#next - now);
  }

  #begin(r: RunRequest): void {
    this.#disarm();
    this.#waiting = null;
    this.#unlockedDuringRun = false;
    this.#running = { ...r, full: r.full || this.#fullDue(this.#now) };
    const req = this.#running;
    this.#current = this.#go(req).finally(() => (this.#current = null));
  }

  async #go(r: RunRequest): Promise<void> {
    let outcome: RunOutcome;
    let error: string | null = null;
    try {
      outcome = await this.#o.run(r);
    } catch (e) {
      outcome = "failed";
      error = e instanceof Error ? e.message : String(e);
    }
    this.#running = null;
    // Stopped (quitting): the run was cut short, not finished.
    if (!this.#started) return;
    if (outcome === "locked") {
      // Nothing ran (or a lock cut it short): it waits for the vault, with whatever else asked
      // meanwhile. If the vault was unlocked again before it wound down, it goes again now.
      const again = merge(this.#queued, r);
      this.#queued = null;
      if (this.#unlockedDuringRun) return this.#begin(again);
      this.#waiting = again;
    } else {
      this.#lastOutcome = outcome;
      this.#lastError = error;
      // A failed or cancelled run counts as a run for the schedule: it tries again an interval
      // later, not in a loop.
      const at = this.#now;
      this.#lastRun = at;
      if (r.full && outcome === "done") this.#lastFullScan = at;
      if (walksAll(r)) this.#lastWalk = at;
      this.#o.onFinished?.(r, outcome, {
        lastRun: at,
        ...(this.#lastFullScan !== null ? { lastFullScan: this.#lastFullScan } : {}),
        ...(this.#lastWalk !== null ? { lastWalk: this.#lastWalk } : {}),
      });
    }
    const q = this.#queued;
    this.#queued = null;
    if (q) this.#launch(q);
    // A run held for the gap may have started meanwhile; the schedule waits for it.
    if (!this.#running) this.#arm();
  }
}
