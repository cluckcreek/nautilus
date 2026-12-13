import { describe, expect, it } from "vitest";
import {
  DEFAULT_SCHEDULE,
  Scheduler,
  type RunOutcome,
  type RunRequest,
  type SchedulerOptions,
} from "../src/main/scheduler.js";

const MIN = 60_000;
const HOUR = 60 * MIN;

/** A clock and timers the test moves by hand. */
class FakeTime {
  now = 1_000_000_000_000;
  #timers = new Map<number, { at: number; f: () => void }>();
  #id = 0;
  set = (f: () => void, ms: number): unknown => {
    const id = ++this.#id;
    this.#timers.set(id, { at: this.now + ms, f });
    return id;
  };
  clear = (t: unknown): void => void this.#timers.delete(t as number);
  get pending(): number {
    return this.#timers.size;
  }
  /** Moves the clock on, firing timers as they come due. */
  async advance(ms: number): Promise<void> {
    const end = this.now + ms;
    for (;;) {
      const due = [...this.#timers.entries()]
        .filter(([, t]) => t.at <= end)
        .sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      this.#timers.delete(due[0]);
      this.now = Math.max(this.now, due[1].at);
      due[1].f();
      await flush();
    }
    this.now = end;
  }
}

const flush = async () => {
  for (let i = 0; i < 10; i++) await Promise.resolve();
};

/** A run the test finishes by hand. */
interface Pending {
  req: RunRequest;
  finish(o: RunOutcome | Error): Promise<void>;
}

function setup(o: Partial<SchedulerOptions> = {}) {
  const time = new FakeTime();
  const runs: Pending[] = [];
  const finished: { req: RunRequest; outcome: RunOutcome; times: object }[] = [];
  const s = new Scheduler({
    settings: DEFAULT_SCHEDULE,
    run: (req) =>
      new Promise<RunOutcome>((resolve, reject) => {
        runs.push({
          req,
          finish: async (out) => {
            if (out instanceof Error) reject(out);
            else resolve(out);
            await flush();
          },
        });
      }),
    onFinished: (req, outcome, times) => finished.push({ req, outcome, times }),
    now: () => time.now,
    setTimer: time.set,
    clearTimer: time.clear,
    ...o,
  });
  return { s, time, runs, finished };
}

describe("Scheduler", () => {
  it("runs at once on first start, as a full scan, then hourly", async () => {
    const { s, time, runs, finished } = setup();
    s.start();
    await time.advance(0);
    expect(runs).toHaveLength(1);
    expect(runs[0]!.req).toEqual({ full: true, reason: "schedule" });
    await time.advance(10 * MIN);
    await runs[0]!.finish("done");
    expect(finished[0]!.times).toEqual({
      lastRun: time.now,
      lastFullScan: time.now,
      lastWalk: time.now,
    });
    expect(s.status().next).toBe(time.now + HOUR);

    await time.advance(HOUR - 1);
    expect(runs).toHaveLength(1);
    await time.advance(1);
    expect(runs).toHaveLength(2);
    expect(runs[1]!.req.full).toBe(false); // the full scan was an hour ago
  });

  it("schedules from the last run it was told about, and rescans fully once a day", async () => {
    const time0 = 1_000_000_000_000;
    const { s, time, runs } = setup({ lastRun: time0 - 20 * MIN, lastFullScan: time0 - 23 * HOUR });
    s.start();
    expect(s.status().next).toBe(time0 + 40 * MIN);
    await time.advance(40 * MIN);
    expect(runs[0]!.req.full).toBe(false);
    await runs[0]!.finish("done");
    await time.advance(HOUR);
    expect(runs[1]!.req.full).toBe(true); // 24 h 40 min since the last full scan
  });

  it("runs one at a time: triggers during a run make a single follow-up", async () => {
    const { s, time, runs } = setup({
      lastRun: 1_000_000_000_000,
      lastFullScan: 1_000_000_000_000,
    });
    s.start();
    s.backupNow();
    expect(runs).toHaveLength(1);
    expect(runs[0]!.req).toEqual({ full: false, reason: "manual" });
    s.backupNow();
    s.trigger({ full: true, reason: "changes" });
    s.trigger({ full: false, reason: "schedule" });
    await time.advance(2 * HOUR); // the schedule comes due mid-run too
    expect(runs).toHaveLength(1);
    expect(s.status().queued).toEqual({ full: true, reason: "manual" });
    await runs[0]!.finish("done");
    expect(runs).toHaveLength(2);
    expect(runs[1]!.req).toEqual({ full: true, reason: "manual" });
    expect(s.status().queued).toBeNull();
    await runs[1]!.finish("done");
    expect(runs).toHaveLength(2);
    expect(s.status().next).toBe(time.now + HOUR);
  });

  it("a run that finds the vault locked waits for the unlock, without asking again", async () => {
    const { s, time, runs, finished } = setup();
    s.start();
    await time.advance(0);
    await runs[0]!.finish("locked");
    expect(finished).toHaveLength(0); // nothing ran, so the times stay
    expect(s.status().waitingForUnlock).toEqual({ full: true, reason: "schedule" });
    expect(s.status().next).toBeNull();
    expect(time.pending).toBe(0);
    await time.advance(5 * HOUR);
    s.poke();
    s.setSettings({ intervalMinutes: 30, fullScanHours: 24 });
    expect(runs).toHaveLength(1);

    s.unlocked();
    expect(runs).toHaveLength(2);
    expect(runs[1]!.req).toEqual({ full: true, reason: "schedule" });
    await runs[1]!.finish("done");
    expect(s.status().waitingForUnlock).toBeNull();
    expect(s.status().next).toBe(time.now + 30 * MIN);
  });

  it("a trigger while waiting for the unlock is merged into the waiting run", async () => {
    const { s, time, runs } = setup();
    s.start();
    await time.advance(0);
    await runs[0]!.finish("locked");
    s.backupNow();
    expect(runs[1]!.req).toEqual({ full: true, reason: "manual" });
    await runs[1]!.finish("locked");
    expect(s.status().waitingForUnlock).toEqual({ full: true, reason: "manual" });
  });

  it("triggers queued behind a run that found the vault locked wait with it", async () => {
    const { s, runs } = setup({
      lastRun: 1_000_000_000_000,
      lastFullScan: 1_000_000_000_000,
    });
    s.start();
    s.backupNow();
    s.trigger({ full: true, reason: "changes" });
    await runs[0]!.finish("locked");
    expect(runs).toHaveLength(1);
    expect(s.status().waitingForUnlock).toEqual({ full: true, reason: "manual" });
  });

  it("a run cut short by a lock goes again if the vault was unlocked before it wound down", async () => {
    const { s, time, runs } = setup();
    s.start();
    await time.advance(0);
    s.unlocked(); // the user unlocked again while the aborted run was still finishing
    await runs[0]!.finish("locked");
    expect(runs).toHaveLength(2);
    expect(s.status().waitingForUnlock).toBeNull();
    // Without that unlock it waits.
    await runs[1]!.finish("locked");
    expect(runs).toHaveLength(2);
    expect(s.status().waitingForUnlock).not.toBeNull();
  });

  it("a cancelled run counts as a run, but not as a full scan", async () => {
    const { s, time, runs, finished } = setup();
    s.start();
    await time.advance(0);
    await runs[0]!.finish("cancelled");
    expect(finished[0]).toMatchObject({ outcome: "cancelled", times: { lastRun: time.now } });
    expect(finished[0]!.times).not.toHaveProperty("lastFullScan");
    expect(s.status().next).toBe(time.now + HOUR);
  });

  it("after stop, a queued run doesn't start and the cut-short run isn't recorded", async () => {
    const { s, time, runs, finished } = setup();
    s.start();
    await time.advance(0);
    s.backupNow();
    s.stop();
    await runs[0]!.finish(new Error("the core process stopped"));
    expect(runs).toHaveLength(1);
    expect(finished).toHaveLength(0);
    s.backupNow();
    s.unlocked();
    expect(runs).toHaveLength(1);
  });

  it("reset makes the next run due now, as a full scan", async () => {
    const t0 = 1_000_000_000_000;
    const { s, time, runs } = setup({ lastRun: t0, lastFullScan: t0 });
    s.start();
    s.reset();
    expect(s.status()).toMatchObject({ next: t0, lastRun: null });
    await time.advance(0);
    expect(runs[0]!.req.full).toBe(true);
  });

  it("a failed run counts as a run: the next is an interval later, not at once", async () => {
    const { s, time, runs, finished } = setup();
    s.start();
    await time.advance(0);
    await runs[0]!.finish(new Error("the network is down"));
    expect(s.status()).toMatchObject({ lastOutcome: "failed", lastError: "the network is down" });
    expect(finished[0]!.outcome).toBe("failed");
    // A full scan that failed isn't one: the next run is full again.
    expect(finished[0]!.times).toEqual({ lastRun: time.now, lastWalk: time.now });
    await time.advance(HOUR - 1);
    expect(runs).toHaveLength(1);
    await time.advance(1);
    expect(runs[1]!.req.full).toBe(true);
    await runs[1]!.finish("done");
    expect(s.status()).toMatchObject({ lastOutcome: "done", lastError: null });
  });

  it("poke after a sleep runs what came due at once", async () => {
    const { s, time, runs } = setup({
      lastRun: 1_000_000_000_000,
      lastFullScan: 1_000_000_000_000,
    });
    s.start();
    // Timers don't run during sleep: the clock jumps without them firing.
    time.now += 3 * HOUR;
    s.poke();
    await time.advance(0);
    expect(runs).toHaveLength(1);
  });

  it("setSettings moves the next run", async () => {
    const t0 = 1_000_000_000_000;
    const { s, time, runs } = setup({ lastRun: t0, lastFullScan: t0 });
    s.start();
    expect(s.status().next).toBe(t0 + HOUR);
    s.setSettings({ intervalMinutes: 5, fullScanHours: 1 });
    expect(s.status().next).toBe(t0 + 5 * MIN);
    await time.advance(5 * MIN);
    expect(runs).toHaveLength(1);
  });

  it("stop clears the timer, and a run in progress doesn't re-arm it", async () => {
    const { s, time, runs } = setup();
    s.start();
    await time.advance(0);
    s.stop();
    await runs[0]!.finish("done");
    expect(time.pending).toBe(0);
    expect(s.status().next).toBeNull();
  });

  it("a clock that went back doesn't hold runs off", async () => {
    const t0 = 1_000_000_000_000;
    const { s, time, runs } = setup({ lastRun: t0 + 40 * 24 * HOUR, lastFullScan: t0 });
    s.start();
    expect(s.status().next).toBe(t0 + HOUR);
    await time.advance(HOUR);
    expect(runs).toHaveLength(1);
  });

  it("a run for changes alone waits out the gap after the last run; others don't", async () => {
    const t0 = 1_000_000_000_000;
    const { s, time, runs } = setup({ lastRun: t0, lastFullScan: t0, changesGapMs: 5 * MIN });
    s.start();
    s.trigger({ full: false, reason: "changes" });
    expect(runs).toHaveLength(0);
    expect(s.status().queued).toEqual({ full: false, reason: "changes" });
    await time.advance(5 * MIN);
    expect(runs).toHaveLength(1);
    expect(runs[0]!.req).toEqual({ full: false, reason: "changes" });
    await runs[0]!.finish("done");

    // Changes again: held; then Back up now takes them along at once.
    s.trigger({ full: false, reason: "changes" });
    expect(runs).toHaveLength(1);
    s.backupNow();
    expect(runs).toHaveLength(2);
    expect(runs[1]!.req.reason).toBe("manual");
    await runs[1]!.finish("done");
    await time.advance(10 * MIN);
    expect(runs).toHaveLength(2); // the held changes went with it
  });

  it("changes that came during a run wait out the gap after it", async () => {
    const t0 = 1_000_000_000_000;
    const { s, time, runs } = setup({
      lastRun: t0 - HOUR,
      lastFullScan: t0,
      changesGapMs: 5 * MIN,
    });
    s.start();
    s.trigger({ full: false, reason: "changes" });
    expect(runs).toHaveLength(1);
    s.trigger({ full: false, reason: "changes" });
    await time.advance(MIN);
    await runs[0]!.finish("done");
    expect(runs).toHaveLength(1);
    await time.advance(5 * MIN);
    expect(runs).toHaveLength(2);
  });

  it("a scheduled run and changes merge into a scheduled run (which walks everything)", async () => {
    const t0 = 1_000_000_000_000;
    const { s, runs } = setup({ lastRun: t0, lastFullScan: t0 });
    s.start();
    s.backupNow();
    s.trigger({ full: false, reason: "changes" });
    s.trigger({ full: false, reason: "schedule" });
    await runs[0]!.finish("done");
    expect(runs[1]!.req).toEqual({ full: false, reason: "schedule" });
  });

  it("runs for changes don't put off the hourly run that walks everything", async () => {
    const t0 = 1_000_000_000_000;
    const { s, time, runs, finished } = setup({
      lastRun: t0,
      lastWalk: t0,
      lastFullScan: t0,
      changesGapMs: 5 * MIN,
    });
    s.start();
    // A file that never stops changing: the watcher asks every 5 minutes.
    for (let i = 0; i < 24; i++) {
      await time.advance(5 * MIN);
      s.trigger({ full: false, reason: "changes" });
      const last = runs.at(-1);
      if (last && !finished.some((f) => f.req === last.req)) await last.finish("done");
    }
    const scheduled = runs.filter((r) => r.req.reason === "schedule");
    expect(scheduled.length).toBeGreaterThanOrEqual(1);
    expect(finished.find((f) => f.req.reason === "schedule")!.times).toMatchObject({
      lastWalk: expect.any(Number),
    });
  });
});
