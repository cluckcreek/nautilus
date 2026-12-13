/**
 * When backups run (M1-14): on a schedule (hourly by default), with a full rescan at least daily,
 * and on "Back up now". One run at a time: whatever asks for a run while one is going collapses
 * into a single follow-up run. A run needs the vault unlocked; one that finds it locked waits for
 * the next unlock (after a reboot, scheduled runs wait for the passphrase).
 *
 * It holds no keys and does no I/O itself: `run` does the work (in the core process), and
 * `onFinished` persists the times.
 */

export interface ScheduleSettings {
  /** Minutes between scheduled runs. */
  intervalMinutes: number;
  /** A run that walks every folder, rather than only what the watcher reported, at least this often. */
  fullScanHours: number;
}

export const DEFAULT_SCHEDULE: ScheduleSettings = { intervalMinutes: 60, fullScanHours: 24 };

export type RunReason = "schedule" | "manual" | "changes";

export interface RunRequest {
  /** Walk every folder rather than only changed ones. */
  full: boolean;
  /** Why, for the status shown: the most urgent of the requests it stands for. */
  reason: RunReason;
}

/**
 * What a run came to. "locked": the vault was locked (or locked during the run), so it runs again
 * once unlocked. "nothing": there was nothing to back up.
 */
export type RunOutcome = "done" | "nothing" | "failed" | "locked" | "cancelled";

export interface SchedulerOptions {
  settings: ScheduleSettings;
  /** When the last run finished (ms since the epoch), and the last full one. */
  lastRun?: number;
  lastFullScan?: number;
  run(r: RunRequest): Promise<RunOutcome>;
  /** After each run that did run: persist the times. */
  onFinished?(
    r: RunRequest,
    outcome: RunOutcome,
    times: { lastRun: number; lastFullScan?: number },
  ): void;
  now?: () => number;
  setTimer?: (f: () => void, ms: number) => unknown;
  clearTimer?: (t: unknown) => void;
}

export interface SchedulerStatus {
  running: RunRequest | null;
  /** A run asked for while one was going: it starts when that ends. */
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

const URGENCY: Record<RunReason, number> = { schedule: 0, changes: 1, manual: 2 };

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
  #lastOutcome: Exclude<RunOutcome, "locked"> | null = null;
  #lastError: string | null = null;
  #running: RunRequest | null = null;
  #queued: RunRequest | null = null;
  #waiting: RunRequest | null = null;
  #timer: unknown = null;
  #next: number | null = null;
  #started = false;
  /** The run in progress, for tests and for a clean stop. */
  #current: Promise<void> | null = null;

  constructor(o: SchedulerOptions) {
    this.#o = o;
    this.#settings = { ...o.settings };
    this.#lastRun = o.lastRun ?? null;
    this.#lastFullScan = o.lastFullScan ?? null;
  }

  get #now(): number {
    return (this.#o.now ?? Date.now)();
  }

  /** Starts the schedule: the first run is due an interval after the last one (now if overdue). */
  start(): void {
    this.#started = true;
    this.#arm();
  }

  /** Stops the schedule. A run in progress finishes (the core cancels it when the vault locks). */
  stop(): void {
    this.#started = false;
    this.#disarm();
  }

  /** "Back up now". */
  backupNow(): void {
    this.trigger({ full: false, reason: "manual" });
  }

  /** Asks for a run: now if none is going, else once the current one ends. */
  trigger(r: RunRequest): void {
    if (this.#running) {
      this.#queued = merge(this.#queued, r);
      return;
    }
    this.#begin(merge(this.#waiting, r));
  }

  /** The vault was unlocked: a run that was waiting for it starts. */
  unlocked(): void {
    const w = this.#waiting;
    if (w && !this.#running) this.#begin(w);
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
      queued: this.#queued && { ...this.#queued },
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
    const due = this.#lastRun === null ? now : Math.min(this.#lastRun, now) + interval;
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
    if (outcome === "locked") {
      // Nothing ran: it waits for the vault, with whatever else asked meanwhile.
      this.#waiting = merge(this.#queued, r);
      this.#queued = null;
    } else {
      this.#lastOutcome = outcome;
      this.#lastError = error;
      // A failed or cancelled run counts as a run for the schedule: it tries again an interval
      // later, not in a loop.
      const at = this.#now;
      this.#lastRun = at;
      if (r.full && outcome === "done") this.#lastFullScan = at;
      this.#o.onFinished?.(r, outcome, {
        lastRun: at,
        ...(this.#lastFullScan !== null ? { lastFullScan: this.#lastFullScan } : {}),
      });
    }
    const q = this.#queued;
    this.#queued = null;
    if (q) this.#begin(q);
    else this.#arm();
  }
}
