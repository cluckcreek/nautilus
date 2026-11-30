import { useEffect, useState } from "react";
import type { AppState } from "../shared/api.js";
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

export function App() {
  const [state, setState] = useState<AppState | null>(null);
  const [words, setWords] = useState<ShowingWords>(null);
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
              onCancel: () => {
                void call("discardNewRecoveryKey");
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
          onCreated={(w, s) => {
            setState(s);
            setWords({ words: w, replacing: false });
          }}
        />
      );
    case "unlock":
      return <Unlock onState={setState} />;
    case "unlocked":
      return (
        <Home
          state={state}
          onState={setState}
          onReplaceRecovery={() =>
            void call("newRecoveryKey").then(
              (r) => setWords({ words: r.recoveryWords, replacing: true }),
              (e) => setError(explain(e, "other")),
            )
          }
        />
      );
  }
}
