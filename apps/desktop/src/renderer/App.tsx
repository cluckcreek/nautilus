import { useEffect, useState } from "react";
import type { AppState, CancelOutcome } from "../shared/api.js";
import { BackupScreens } from "./backups.js";
import { call, explain } from "./bridge.js";
import {
  Connect,
  CreateVault,
  Home,
  NoKeychain,
  RecoveryWords,
  Unlock,
  Unreachable,
} from "./screens.js";

/** Recovery words on screen: right after creating the vault, or while replacing the key. */
type ShowingWords = { words: string; replacing: boolean } | null;

/** What the user needs to know after giving up on a new recovery key. */
const CANCELLED: Record<CancelOutcome, string | null> = {
  unchanged: null,
  replaced:
    "The new recovery key had already been saved. The new words are the ones that work now, and the old ones don't. If you didn't keep the new words, replace the recovery key again.",
  unknown:
    "The vault locked before Nautilus could tell whether the new recovery key was saved. Keep both sets of words. Unlocking with each of them shows which one works.",
};

export function App() {
  const [state, setState] = useState<AppState | null>(null);
  const [words, setWords] = useState<ShowingWords>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    call("state").then(setState, (e) => setError(explain(e, "other")));
  }, []);

  if (error)
    return (
      <main className="page">
        <p className="error">{error}</p>
      </main>
    );
  if (!state) return <main className="page muted">Loading…</main>;

  if (words)
    return (
      <RecoveryWords
        words={words.words}
        replacing={words.replacing}
        onConfirm={async (typed) => {
          setState(
            words.replacing
              ? await call("confirmNewRecoveryKey", typed)
              : await call("confirmRecovery", typed),
          );
          setWords(null);
        }}
        {...(words.replacing
          ? {
              onCancel: async () => {
                // If an earlier try may have gone through, this finds out, or throws.
                const r = await call("cancelNewRecoveryKey");
                setNotice(CANCELLED[r.outcome]);
                setState(r.state);
                setWords(null);
              },
            }
          : {})}
      />
    );

  switch (state.stage) {
    case "no-keychain":
      return <NoKeychain message={state.message} />;
    case "connect":
      return <Connect onState={setState} />;
    case "unreachable":
      return <Unreachable state={state} onState={setState} />;
    case "create":
      return (
        <CreateVault
          vanished={state.vanished}
          onCreated={(w, s) => {
            setState(s);
            setWords({ words: w, replacing: false });
          }}
        />
      );
    case "unlock":
      return <Unlock onState={setState} notice={notice} />;
    case "unlocked":
      return (
        <Home
          state={state}
          notice={notice}
          onState={setState}
          onReplaceRecovery={() =>
            void call("newRecoveryKey").then(
              (r) => {
                setNotice(null);
                setWords({ words: r.recoveryWords, replacing: true });
              },
              (e) => setError(explain(e, "other")),
            )
          }
        >
          <BackupScreens />
        </Home>
      );
  }
}
