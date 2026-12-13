import { useMemo, useState, type FormEvent, type ReactNode } from "react";
import type { AppState } from "../shared/api.js";
import { BridgeError, call, CANT_TELL, explain } from "./bridge.js";
import { MIN_SCORE, strength, suggestPassphrase } from "./strength.js";

type SetState = (s: AppState) => void;

function Page({ title, lead, children }: { title: string; lead?: ReactNode; children: ReactNode }) {
  return (
    <main className="page">
      <h1>{title}</h1>
      {lead && <p className="lead">{lead}</p>}
      {children}
    </main>
  );
}

export function ErrorLine({ text }: { text: string | null }) {
  return text ? (
    <p className="error" role="alert">
      {text}
    </p>
  ) : null;
}

function Notice({ text }: { text: string | null }) {
  return text ? (
    <p className="banner" role="status">
      {text}
    </p>
  ) : null;
}

/** Runs an async action, tracking busy and error state. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async (f: () => Promise<void>, onError: (e: unknown) => string) => {
    setBusy(true);
    setError(null);
    try {
      await f();
    } catch (e) {
      setError(onError(e));
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, run, setError };
}

// ---- no keychain ----

export function NoKeychain({ message }: { message: string }) {
  return (
    <Page title="Nautilus can't start">
      <p className="error" role="alert">
        {message}
      </p>
    </Page>
  );
}

// ---- connect AWS ----

export function Connect({ onState }: { onState: SetState }) {
  const [region, setRegion] = useState("us-east-1");
  const [bucket, setBucket] = useState("");
  const [accessKeyId, setKeyId] = useState("");
  const [secretAccessKey, setSecret] = useState("");
  const [saved, setSaved] = useState(false);
  const { busy, error, run } = useAction();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(
      async () =>
        onState(
          await call("connect", {
            region: region.trim(),
            bucket: bucket.trim(),
            accessKeyId: accessKeyId.trim(),
            secretAccessKey: secretAccessKey.trim(),
          }),
        ),
      (err) => explain(err, "connect"),
    );
  };

  return (
    <Page
      title="Connect your AWS account"
      lead="Nautilus stores your encrypted files in an S3 bucket in your own AWS account. Set it up once with the template below; it takes about five minutes."
    >
      <ol className="steps">
        <li>
          <button
            type="button"
            onClick={() => void call("saveTemplate").then((r) => setSaved(r.saved))}
          >
            Save the template file
          </button>
          {saved && <span className="ok"> Saved.</span>}
          <p>It creates a private, encrypted bucket and a user that can reach only that bucket.</p>
        </li>
        <li>
          <button type="button" onClick={() => void call("openConsole", region.trim())}>
            Open the AWS console
          </button>
          <p>
            Sign in with an account that can create stacks and IAM users. Under <b>Create stack</b>,
            choose <b>Upload a template file</b> and select the file you saved. Give the stack a
            name, keep the defaults, tick the IAM acknowledgement and choose <b>Submit</b>.
          </p>
        </li>
        <li>
          <p>
            When the stack shows <b>CREATE_COMPLETE</b>, open its <b>Outputs</b> tab and follow
            <b> CreateAccessKeyUrl</b>. Choose <b>Create access key</b>, use case{" "}
            <b>Application running outside AWS</b>, then copy the key here with the bucket and
            region.
          </p>
        </li>
      </ol>
      <form onSubmit={submit} className="form">
        <label>
          Region
          <input value={region} onChange={(e) => setRegion(e.target.value)} required />
        </label>
        <label>
          Bucket name
          <input
            value={bucket}
            onChange={(e) => setBucket(e.target.value)}
            placeholder="nautilus-…"
            required
          />
        </label>
        <label>
          Access key ID
          <input
            value={accessKeyId}
            onChange={(e) => setKeyId(e.target.value)}
            autoComplete="off"
            required
          />
        </label>
        <label>
          Secret access key
          <input
            type="password"
            value={secretAccessKey}
            onChange={(e) => setSecret(e.target.value)}
            autoComplete="off"
            required
          />
        </label>
        <ErrorLine text={error} />
        <button type="submit" className="primary" disabled={busy}>
          {busy ? "Testing the connection…" : "Test and connect"}
        </button>
      </form>
    </Page>
  );
}

export function Unreachable({
  state,
  onState,
}: {
  state: Extract<AppState, { stage: "unreachable" }>;
  onState: SetState;
}) {
  const { busy, error, run } = useAction();
  return (
    <Page title="Can't reach your bucket" lead={`Nautilus couldn't reach ${state.bucket}.`}>
      <p className="muted">{state.message}</p>
      <ErrorLine text={error} />
      <div className="row">
        <button
          className="primary"
          disabled={busy}
          onClick={() =>
            void run(
              async () => onState(await call("state")),
              (e) => explain(e, "other"),
            )
          }
        >
          Try again
        </button>
        <button
          disabled={busy}
          onClick={() =>
            void run(
              async () => onState(await call("disconnect")),
              (e) => explain(e, "other"),
            )
          }
        >
          Use a different bucket
        </button>
      </div>
    </Page>
  );
}

// ---- create vault ----

export function CreateVault({
  vanished,
  onCreated,
}: {
  vanished: boolean;
  onCreated: (words: string, s: AppState) => void;
}) {
  const [pass, setPass] = useState("");
  const [again, setAgain] = useState("");
  const [understood, setUnderstood] = useState(false);
  const [suggestion, setSuggestion] = useState(() => suggestPassphrase());
  const s = useMemo(() => strength(pass), [pass]);
  const { busy, error, run } = useAction();
  const strongEnough = s.score >= MIN_SCORE;
  const matches = pass === again;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(
      async () => {
        const r = await call("createVault", pass);
        onCreated(r.recoveryWords, r.state);
      },
      (err) => explain(err, "create"),
    );
  };

  return (
    <Page
      title="Create your vault"
      lead="Your passphrase encrypts everything before it leaves this computer. Nobody, including AWS and the Nautilus project, can reset it."
    >
      {vanished && (
        <div className="banner" role="alert">
          <p>
            <b>The vault this computer opened before is no longer there.</b> Someone deleted its
            vault file from the bucket, though the backups themselves may still be there. If you
            didn't expect this, don't create a new vault here: restore the file from a copy of the
            bucket, or contact whoever manages your AWS account.
          </p>
        </div>
      )}
      <form onSubmit={submit} className="form">
        <div className="suggestion">
          <p>
            We suggest this one. It was picked at random just now, which is much harder to guess
            than anything a person makes up. Write it down or save it in a password manager, then
            type it below.
          </p>
          <p className="mono" data-testid="suggested-passphrase">
            {suggestion}
          </p>
          <button type="button" className="link" onClick={() => setSuggestion(suggestPassphrase())}>
            Suggest another
          </button>
        </div>
        <label>
          Passphrase
          <input
            type="password"
            value={pass}
            onChange={(e) => setPass(e.target.value)}
            autoComplete="new-password"
            autoFocus
            required
          />
        </label>
        <div className="meter" aria-live="polite">
          <div className={`bar s${pass ? s.score : 0}`}>
            <span style={{ width: `${pass ? (s.score + 1) * 20 : 0}%` }} />
          </div>
          {pass && (
            <span>
              {s.label}
              {strongEnough ? "" : `: ${s.hint ?? "Make it longer, or use the suggested one."}`}
            </span>
          )}
        </div>
        <label>
          Type it again
          <input
            type="password"
            value={again}
            onChange={(e) => setAgain(e.target.value)}
            autoComplete="new-password"
            required
          />
        </label>
        {again && !matches && <p className="error">The passphrases don't match.</p>}
        <label className="check">
          <input
            type="checkbox"
            checked={understood}
            onChange={(e) => setUnderstood(e.target.checked)}
          />
          I understand that if I lose both my passphrase and my recovery key, my backups can't be
          recovered by anyone.
        </label>
        <ErrorLine text={error} />
        <button
          type="submit"
          className="primary"
          disabled={busy || !strongEnough || !matches || !understood}
        >
          {busy ? "Creating the vault…" : "Create vault"}
        </button>
        {busy && <p className="muted">Deriving your key takes a second or two.</p>}
      </form>
    </Page>
  );
}

// ---- recovery words: show once, then type back ----

export function RecoveryWords({
  words,
  replacing,
  onConfirm,
  onCancel,
}: {
  words: string;
  replacing: boolean;
  onConfirm: (typed: string) => Promise<void>;
  onCancel?: () => Promise<void>;
}) {
  const [step, setStep] = useState<"show" | "type">("show");
  const [typed, setTyped] = useState("");
  const { busy, error, run } = useAction();
  const list = words.split(" ");

  if (step === "show")
    return (
      <Page
        title={replacing ? "Your new recovery key" : "Your recovery key"}
        lead="These 24 words open your vault if you forget your passphrase. Write them down on paper, in order, and keep them somewhere safe. This is the only time Nautilus shows them."
      >
        <ol className="words" data-testid="recovery-words">
          {list.map((w, i) => (
            <li key={i}>{w}</li>
          ))}
        </ol>
        <ErrorLine text={error} />
        <div className="row">
          <button className="primary" onClick={() => setStep("type")} disabled={busy}>
            I've written them down
          </button>
          {onCancel && (
            <button
              disabled={busy}
              onClick={() => void run(onCancel, (err) => explain(err, "newWords"))}
            >
              Cancel
            </button>
          )}
        </div>
      </Page>
    );

  return (
    <Page
      title="Type your recovery key"
      lead={
        replacing
          ? "Type the 24 new words to confirm them. Your old recovery key stops working once they're confirmed."
          : "Type the 24 words to confirm you wrote them down correctly."
      }
    >
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          void run(
            () => onConfirm(typed),
            (err) => explain(err, replacing ? "newWords" : "words"),
          );
        }}
      >
        <textarea
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          rows={4}
          autoFocus
          spellCheck={false}
          aria-label="Recovery words"
        />
        <ErrorLine text={error} />
        <div className="row">
          <button type="submit" className="primary" disabled={busy}>
            Confirm
          </button>
          <button type="button" onClick={() => setStep("show")} disabled={busy}>
            Show the words again
          </button>
        </div>
      </form>
    </Page>
  );
}

// ---- unlock ----

export function Unlock({ onState, notice }: { onState: SetState; notice: string | null }) {
  const [mode, setMode] = useState<"passphrase" | "words">("passphrase");
  const [value, setValue] = useState("");
  const [changed, setChanged] = useState<"rolled-back" | "cant-tell" | null>(null);
  const { busy, error, run, setError } = useAction();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(
      async () =>
        onState(
          mode === "passphrase"
            ? await call("unlockWithPassphrase", value)
            : await call("unlockWithRecoveryWords", value),
        ),
      (err) => {
        const rollback = err instanceof BridgeError && err.name === "RollbackError";
        setChanged(!rollback ? null : CANT_TELL.test(err.message) ? "cant-tell" : "rolled-back");
        return explain(err, mode === "passphrase" ? "passphrase" : "words");
      },
    );
  };
  const switchTo = (m: typeof mode) => {
    setMode(m);
    setValue("");
    setError(null);
  };

  return (
    <Page title="Unlock your vault">
      <Notice text={notice} />
      <form onSubmit={submit} className="form">
        {mode === "passphrase" ? (
          <label>
            Passphrase
            <input
              type="password"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              autoComplete="current-password"
              autoFocus
              required
            />
          </label>
        ) : (
          <label>
            Recovery words
            <textarea
              value={value}
              onChange={(e) => setValue(e.target.value)}
              rows={4}
              spellCheck={false}
              autoFocus
              required
            />
          </label>
        )}
        <ErrorLine text={error} />
        <button type="submit" className="primary" disabled={busy}>
          {busy ? "Unlocking…" : "Unlock"}
        </button>
        {changed && error && (
          <button
            type="button"
            disabled={busy}
            onClick={() =>
              void run(
                async () => {
                  await call("acceptVaultChange");
                  setChanged(null);
                },
                (e) => explain(e, "other"),
              )
            }
          >
            {changed === "cant-tell"
              ? "I expected this. Let me unlock it"
              : "I restored this copy myself. Let me unlock it"}
          </button>
        )}
        <button
          type="button"
          className="link"
          onClick={() => switchTo(mode === "passphrase" ? "words" : "passphrase")}
        >
          {mode === "passphrase" ? "Use my recovery key instead" : "Use my passphrase instead"}
        </button>
      </form>
    </Page>
  );
}

// ---- unlocked ----

export function Home({
  state,
  notice,
  onState,
  onReplaceRecovery,
  children,
}: {
  state: Extract<AppState, { stage: "unlocked" }>;
  notice: string | null;
  onState: SetState;
  onReplaceRecovery: () => void;
  /** The backup, folder and restore sections. */
  children?: ReactNode;
}) {
  const { busy, error, run } = useAction();
  const { vault } = state;
  return (
    <Page title="Your vault is unlocked">
      <Notice text={notice} />
      {vault.damaged.passphrase && (
        <div className="banner" role="alert">
          <p>
            <b>Your passphrase may no longer open this vault.</b> Something other than Nautilus
            changed the part of the vault file it needs. Make sure you have your recovery key.
          </p>
        </div>
      )}
      {!vault.recoveryConfirmed && (
        <div className="banner" role="alert">
          {vault.damaged.recovery ? (
            <p>
              <b>Your recovery key may no longer open this vault.</b> Something other than Nautilus
              changed the part of the vault file it needs. Make a new recovery key and write it
              down. Backups won't start until you do.
            </p>
          ) : (
            <p>
              <b>Your recovery key was never confirmed.</b> Backups won't start until it is. Make a
              new recovery key and write it down.
            </p>
          )}
          <button className="primary" onClick={onReplaceRecovery} disabled={busy}>
            Make a new recovery key
          </button>
        </div>
      )}
      {children}
      <h2>Vault</h2>
      <dl className="facts">
        <dt>Bucket</dt>
        <dd>
          {state.bucket} ({state.region})
        </dd>
        <dt>Vault ID</dt>
        <dd className="mono">{vault.vaultId}</dd>
        <dt>Devices</dt>
        <dd>
          <ul>
            {vault.devices.map((d, i) => (
              <li key={i}>
                {d.name}
                {d.thisDevice && " (this computer)"}
              </li>
            ))}
          </ul>
        </dd>
        <dt>Without asking</dt>
        <dd>{state.unattended ? "On" : "Off"}</dd>
        <dt>Recovery key</dt>
        <dd>
          {vault.damaged.recovery
            ? "Damaged"
            : vault.recoveryConfirmed
              ? "Confirmed"
              : "Not confirmed"}
        </dd>
      </dl>
      <Unattended on={state.unattended} onState={onState} />
      <ErrorLine text={error} />
      <div className="row">
        <button
          className="primary"
          disabled={busy}
          onClick={() =>
            void run(
              async () => onState(await call("lock")),
              (e) => explain(e, "other"),
            )
          }
        >
          Lock
        </button>
        {vault.recoveryConfirmed && (
          <button onClick={onReplaceRecovery} disabled={busy}>
            Replace recovery key
          </button>
        )}
      </div>
    </Page>
  );
}

// ---- back up without asking (M1-19) ----

/** The design doc's warning: whoever can use this OS account can read the backups. */
export const UNATTENDED_WARNING =
  "Anyone who can use your account on this computer can then read all your backups, without " +
  "your passphrase or recovery words.";

function Unattended({ on, onState }: { on: boolean; onState: SetState }) {
  const [asking, setAsking] = useState(false);
  const { busy, error, run } = useAction();
  const set = (value: boolean) =>
    void run(
      async () => {
        onState(await call("setUnattended", value));
        setAsking(false);
      },
      (e) => explain(e, "other"),
    );
  return (
    <div className="unattended">
      {on ? (
        <>
          <p>
            <b>Backing up without asking.</b> This computer keeps the vault key, so Nautilus opens
            the vault by itself when it starts, when the computer wakes and when the screen unlocks,
            and backups run without your passphrase. If you lock it, it stays locked until you
            unlock it. {UNATTENDED_WARNING}
          </p>
          <button disabled={busy} onClick={() => set(false)}>
            Stop backing up without asking
          </button>
        </>
      ) : asking ? (
        <div className="banner" role="alert">
          <p>
            <b>Back up without asking?</b> Nautilus will keep the vault key in this computer&apos;s
            keychain, so backups run after a restart before you unlock it. {UNATTENDED_WARNING}{" "}
            Leave this off unless backups must run while nobody is there to unlock Nautilus.
          </p>
          <div className="row">
            <button disabled={busy} onClick={() => set(true)}>
              Keep the key on this computer
            </button>
            <button className="link" onClick={() => setAsking(false)}>
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <>
          <p className="muted">After a restart, backups wait until you unlock the vault.</p>
          <button disabled={busy} onClick={() => setAsking(true)}>
            Back up without asking…
          </button>
        </>
      )}
      <ErrorLine text={error} />
    </div>
  );
}
