/**
 * Backups, the folders they cover, and restoring a snapshot (M1-16). Paths here are for display:
 * main asks the user for folders itself, so the renderer never names one.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import type {
  BackupStatus,
  RestoreResult,
  RestoreStatus,
  RootsInfo,
  SnapshotsInfo,
} from "../shared/api.js";
import { call, explain } from "./bridge.js";
import { ErrorLine, useAction } from "./screens.js";

const UNITS = ["bytes", "KB", "MB", "GB", "TB"];

export function size(n: number): string {
  let i = 0;
  while (n >= 1000 && i < UNITS.length - 1) {
    n /= 1000;
    i++;
  }
  return i === 0
    ? `${n} ${n === 1 ? "byte" : "bytes"}`
    : `${n.toFixed(n < 10 ? 1 : 0)} ${UNITS[i]}`;
}

const count = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString()} ${n === 1 ? one : many}`;
const when = (ms: number) => new Date(ms).toLocaleString();

/** Calls `f` now and every `ms` after, until unmounted. */
function usePoll(f: () => Promise<void>, ms: number) {
  const latest = useRef(f);
  latest.current = f;
  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      await latest.current().catch(() => {});
      if (!stop) timer = setTimeout(() => void tick(), ms);
    };
    void tick();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [ms]);
}

const PHASES: Record<string, string> = {
  starting: "Starting",
  scan: "Looking for changes",
  upload: "Uploading",
  commit: "Saving the snapshot",
};

const OUTCOMES: Record<NonNullable<BackupStatus["lastOutcome"]>, string> = {
  done: "Finished",
  nothing: "Nothing to back up: choose a folder below",
  failed: "Failed",
  cancelled: "Cancelled",
};

const INTERVALS = [15, 30, 60, 120, 360, 720, 1440];
/** Upload caps offered, in kB/s. */
const CAPS = [0, 125, 250, 500, 1000, 2500, 5000, 10000];
const cap = (k: number) =>
  k === 0 ? "No limit" : `${size(k * 1000)}/s (${((k * 8) / 1000).toLocaleString()} Mbit/s)`;
const every = (m: number) => (m < 60 ? `${m} minutes` : m === 60 ? "hour" : `${m / 60} hours`);

// ---- backup status ----

export function Backups({ onFinished }: { onFinished: () => void }) {
  const [st, setSt] = useState<BackupStatus | null>(null);
  const { busy, error, run, setError } = useAction();
  const lastRun = useRef<number | null>(null);
  const update = (s: BackupStatus) => {
    setSt(s);
    // A run finished: there may be a new snapshot to restore.
    if (s.lastRun !== lastRun.current) {
      if (lastRun.current !== null) onFinished();
      lastRun.current = s.lastRun;
    }
  };
  usePoll(async () => {
    try {
      update(await call("backupStatus"));
    } catch (e) {
      setError(explain(e, "other"));
    }
  }, 1000);
  if (!st) return <ErrorLine text={error} />;
  const p = st.progress;
  const r = st.lastResult;
  return (
    <section aria-labelledby="backups">
      <h2 id="backups">Backups</h2>
      <div data-testid="backup-status">
        {st.running ? (
          <p role="status">
            <b>Backing up</b>
            {p && (
              <>
                {" · "}
                {PHASES[p.phase] ?? p.phase}
                {p.files !== undefined && ` · ${count(p.files, "file")}`}
                {p.bytes !== undefined && ` · ${size(p.bytes)}`}
                {p.newBytes !== undefined && ` · ${size(p.newBytes)} new`}
              </>
            )}
          </p>
        ) : st.pausedForMetered ? (
          <p role="status">
            <b>Paused:</b> this connection is metered. Backups go on once it isn&apos;t.
          </p>
        ) : st.waitingForUnlock ? (
          // The vault is open here, so what it waits for is the recovery key (see above).
          <p>A backup will start once the recovery key is confirmed.</p>
        ) : (
          <p>
            {st.lastRun === null ? (
              "No backup has run yet."
            ) : (
              <>
                Last backup: {when(st.lastRun)} · {st.lastOutcome && OUTCOMES[st.lastOutcome]}
              </>
            )}
          </p>
        )}
        {st.queued && <p className="muted">Another backup will start when this one ends.</p>}
        {st.lastOutcome === "failed" && st.lastError && (
          <p className="error">The last backup failed: {st.lastError}</p>
        )}
        {st.next !== null && !st.running && (
          <p className="muted">Next scheduled backup: {when(st.next)}</p>
        )}
      </div>
      {r && (
        <div className="result" data-testid="last-result">
          <p>
            The last snapshot ({when(r.time)}) holds {count(r.files, "file")}, {size(r.bytes)};{" "}
            {size(r.newBytes)} of it was new.
          </p>
          {r.issueCount > 0 && (
            <details>
              <summary>
                {count(r.issueCount, "file")} couldn't be backed up, or only an older version
              </summary>
              <ul className="flagged">
                {r.issues.map((i, k) => (
                  <li key={k}>
                    <span className="mono">{i.path}</span> in <span className="mono">{i.root}</span>
                    : {i.message}
                  </li>
                ))}
                {r.issueCount > r.issues.length && (
                  <li className="muted">and {count(r.issueCount - r.issues.length, "more")}</li>
                )}
              </ul>
            </details>
          )}
        </div>
      )}
      <ErrorLine text={error} />
      <div className="row">
        <button
          className="primary"
          disabled={busy}
          onClick={() =>
            void run(
              async () => update(await call("backupNow")),
              (e) => explain(e, "other"),
            )
          }
        >
          Back up now
        </button>
        {st.running && (
          <button
            disabled={busy}
            onClick={() =>
              void run(
                async () => update(await call("cancelBackup")),
                (e) => explain(e, "other"),
              )
            }
          >
            Cancel backup
          </button>
        )}
        <label className="inline">
          Back up every{" "}
          <select
            value={st.schedule.intervalMinutes}
            disabled={busy}
            onChange={(e) => {
              const intervalMinutes = Number(e.target.value);
              void run(
                async () => update(await call("setSchedule", { ...st.schedule, intervalMinutes })),
                (e) => explain(e, "other"),
              );
            }}
          >
            {[...new Set([...INTERVALS, st.schedule.intervalMinutes])]
              .sort((a, b) => a - b)
              .map((m) => (
                <option key={m} value={m}>
                  {every(m)}
                </option>
              ))}
          </select>
        </label>
      </div>
      <div className="row">
        <label className="inline">
          Upload speed{" "}
          <select
            value={st.network.uploadKBps}
            disabled={busy}
            onChange={(e) => {
              const uploadKBps = Number(e.target.value);
              void run(
                async () => update(await call("setNetwork", { ...st.network, uploadKBps })),
                (e) => explain(e, "other"),
              );
            }}
          >
            {[...new Set([...CAPS, st.network.uploadKBps])]
              .sort((a, b) => a - b)
              .map((k) => (
                <option key={k} value={k}>
                  {cap(k)}
                </option>
              ))}
          </select>
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={st.network.pauseOnMetered}
            disabled={busy || !st.canTellMetered}
            onChange={(e) => {
              const pauseOnMetered = e.target.checked;
              void run(
                async () => update(await call("setNetwork", { ...st.network, pauseOnMetered })),
                (e) => explain(e, "other"),
              );
            }}
          />
          Pause on metered connections
        </label>
      </div>
      {!st.canTellMetered && (
        <p className="muted">
          This system doesn&apos;t say which connections are metered: limit the upload speed
          instead.
        </p>
      )}
      {st.meteredDetection === "iphone-hotspot" && (
        <p className="muted">
          On macOS only an iPhone&apos;s Personal Hotspot is recognised as metered: for other
          metered connections, limit the upload speed.
        </p>
      )}
    </section>
  );
}

// ---- folders and excludes ----

const lines = (text: string) => text.split(/\r?\n/);
/** The patterns as the core process keeps them: trimmed, without blank lines. */
const kept = (p: readonly string[]) => [...new Set(p.map((s) => s.trim()).filter((s) => s !== ""))];
/** Patterns that do something: not # comments. */
const rulesIn = (p: readonly string[]) => kept(p).filter((s) => !s.startsWith("#")).length;

function Excludes({
  label,
  patterns,
  onSave,
  busy,
}: {
  label: string;
  patterns: string[];
  onSave: (p: string[]) => void;
  busy: boolean;
}) {
  const [text, setText] = useState(patterns.join("\n"));
  const changed = kept(lines(text)).join("\n") !== kept(patterns).join("\n");
  return (
    <div className="excludes">
      <label>
        {label}
        <textarea
          rows={3}
          value={text}
          spellCheck={false}
          placeholder="One pattern per line, such as *.iso or node_modules/"
          onChange={(e) => setText(e.target.value)}
        />
      </label>
      {changed && (
        <button disabled={busy} onClick={() => onSave(lines(text))}>
          Save excludes
        </button>
      )}
    </div>
  );
}

export function Folders() {
  const [info, setInfo] = useState<RootsInfo | null>(null);
  const [removing, setRemoving] = useState<number | null>(null);
  const [editing, setEditing] = useState<number | null>(null);
  const { busy, error, run } = useAction();
  const act = (f: () => Promise<RootsInfo>) =>
    void run(
      async () => setInfo(await f()),
      (e) => explain(e, "other"),
    );
  useEffect(() => act(() => call("listRoots")), []);
  return (
    <section aria-labelledby="folders">
      <h2 id="folders">Folders</h2>
      {info && info.roots.length === 0 && <p>No folders yet. Add one to start backing it up.</p>}
      {info && info.roots.length > 0 && (
        <ul className="roots">
          {info.roots.map((r) => (
            <li key={r.id}>
              <div className="row">
                <span className="mono grow">{r.path}</span>
                <button className="link" onClick={() => setEditing(editing === r.id ? null : r.id)}>
                  {rulesIn(r.excludes) ? `Excludes (${rulesIn(r.excludes)})` : "Excludes"}
                </button>
                {removing === r.id ? (
                  <>
                    <button
                      disabled={busy}
                      onClick={() => {
                        setRemoving(null);
                        act(() => call("removeRoot", r.id));
                      }}
                    >
                      Stop backing it up
                    </button>
                    <button className="link" onClick={() => setRemoving(null)}>
                      Keep it
                    </button>
                  </>
                ) : (
                  <button className="link" onClick={() => setRemoving(r.id)}>
                    Remove
                  </button>
                )}
              </div>
              {removing === r.id && (
                <p className="muted">
                  New backups leave this folder out. Snapshots already made keep it.
                </p>
              )}
              {editing === r.id && (
                <Excludes
                  label={`Leave out of ${r.path}`}
                  patterns={r.excludes}
                  busy={busy}
                  onSave={(p) => act(() => call("setExcludes", r.id, p))}
                />
              )}
            </li>
          ))}
        </ul>
      )}
      <ErrorLine text={error} />
      <div className="row">
        <button disabled={busy || !info} onClick={() => act(() => call("addRoot"))}>
          Add a folder…
        </button>
        <button className="link" onClick={() => setEditing(editing === 0 ? null : 0)}>
          Excludes for every folder
        </button>
      </div>
      {info && editing === 0 && (
        <>
          <Excludes
            label="Leave out of every folder"
            patterns={info.excludes}
            busy={busy}
            onSave={(p) => act(() => call("setExcludes", null, p))}
          />
          <p className="muted">
            Always left out: <span className="mono">{info.defaults.join("  ")}</span>
          </p>
        </>
      )}
    </section>
  );
}

// ---- restore ----

const RESTORE_OUTCOMES: Record<RestoreResult["outcome"], string> = {
  done: "Restored",
  cancelled: "Restore cancelled",
  locked: "The vault locked, which stopped the restore",
  failed: "The restore stopped partway",
};

export function Restore({ refresh }: { refresh: number }) {
  const [list, setList] = useState<SnapshotsInfo | null>(null);
  const [status, setStatus] = useState<RestoreStatus>({ running: null });
  const [result, setResult] = useState<RestoreResult | null>(null);
  const [showAll, setShowAll] = useState(false);
  const { busy, error, run } = useAction();
  const load = useCallback(
    () =>
      void run(
        async () => setList(await call("listSnapshots")),
        (e) => explain(e, "other"),
      ),
    [],
  );
  useEffect(load, [load, refresh]);
  usePoll(async () => setStatus(await call("restoreStatus")), 1000);
  const restore = (name: string) =>
    void run(
      async () => {
        setResult(null);
        const r = await call("restoreSnapshot", name);
        if (r) setResult(r);
      },
      (e) => explain(e, "other"),
    );
  const shown = list ? (showAll ? list.snapshots : list.snapshots.slice(0, 10)) : [];
  return (
    <section aria-labelledby="restore">
      <h2 id="restore">Restore</h2>
      <p className="muted">
        Restores every file in a snapshot into a folder you choose. Files already there are kept:
        restored ones that would replace them get another name.
      </p>
      {status.running && (
        <div className="row" role="status">
          <span className="grow">
            <b>Restoring</b> · {count(status.running.files, "file")} · {size(status.running.bytes)}
          </span>
          <button onClick={() => void call("cancelRestore").then(setStatus, () => {})}>
            Cancel restore
          </button>
        </div>
      )}
      {result && (
        <div className="result" data-testid="restore-result">
          <p className={result.outcome === "done" && result.failedCount === 0 ? "ok" : ""}>
            {RESTORE_OUTCOMES[result.outcome]}: {count(result.files, "file")}, {size(result.bytes)},
            into <span className="mono">{result.into}</span>.{result.error && ` ${result.error}.`}
            {result.renamed > 0 &&
              ` ${count(result.renamed, "entry", "entries")} got another name, as something was already there.`}
          </p>
          {result.skipped > 0 && (
            <p className="muted">{count(result.skipped, "symlink")} left out.</p>
          )}
          {result.unreadable > 0 && (
            <p className="muted">
              {count(result.unreadable, "index file or pack", "index files or packs")} couldn't be
              read; the restore looked for their data elsewhere.
            </p>
          )}
          {result.failedCount > 0 && (
            <details open>
              <summary className="error">
                {count(result.failedCount, "entry", "entries")} couldn't be restored, or not
                completely
              </summary>
              <ul className="flagged">
                {result.failed.map((f, k) => (
                  <li key={k}>
                    <span className="mono">{f.path}</span>: {f.error}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </div>
      )}
      <ErrorLine text={error} />
      {list && list.snapshots.length === 0 && <p>There are no snapshots yet.</p>}
      {list && list.unreadable > 0 && (
        <p className="error">{count(list.unreadable, "snapshot")} couldn't be read.</p>
      )}
      {shown.length > 0 && (
        <table className="snapshots">
          <thead>
            <tr>
              <th>When</th>
              <th>From</th>
              <th>Folders</th>
              <th>Size</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {shown.map((s) => (
              <tr key={s.name}>
                <td>{when(s.time)}</td>
                <td>{s.thisDevice ? "This computer" : s.device}</td>
                <td className="mono">{s.roots.join(", ")}</td>
                <td>
                  {s.files !== null && count(s.files, "file")}
                  {s.bytes !== null && `, ${size(s.bytes)}`}
                </td>
                <td>
                  <button
                    disabled={busy || status.running !== null}
                    onClick={() => restore(s.name)}
                  >
                    Restore…
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="row">
        {list && list.snapshots.length > 10 && !showAll && (
          <button className="link" onClick={() => setShowAll(true)}>
            Show all {list.snapshots.length}
          </button>
        )}
        <button className="link" disabled={busy} onClick={load}>
          Refresh
        </button>
      </div>
    </section>
  );
}

/** Everything about backups on the unlocked vault's screen. */
export function BackupScreens() {
  // Bumped when a run finishes, so the snapshot list shows the new one.
  const [finished, setFinished] = useState(0);
  return (
    <>
      <Backups onFinished={() => setFinished((n) => n + 1)} />
      <Folders />
      <Restore refresh={finished} />
    </>
  );
}
