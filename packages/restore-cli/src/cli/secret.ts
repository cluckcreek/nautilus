/**
 * Reads the passphrase or recovery words: from the terminal without echo, or, when stdin isn't a
 * terminal (scripts, tests), as its first line. The secret is never logged or written anywhere.
 */
import { createInterface } from "node:readline";

export async function readSecret(prompt: string): Promise<string> {
  const stdin = process.stdin;
  if (!stdin.isTTY) {
    const rl = createInterface({ input: stdin, terminal: false });
    try {
      for await (const line of rl) return line;
      return "";
    } finally {
      rl.close();
    }
  }
  process.stderr.write(prompt);
  stdin.setRawMode(true);
  stdin.resume();
  stdin.setEncoding("utf8");
  let out = "";
  try {
    return await new Promise<string>((resolve, reject) => {
      const onData = (s: string) => {
        for (const c of s) {
          if (c === "\r" || c === "\n" || c === "\u0004") {
            stdin.off("data", onData);
            return resolve(out);
          }
          if (c === "\u0003") {
            stdin.off("data", onData);
            return reject(new Error("cancelled"));
          }
          if (c === "\u007f" || c === "\b") out = [...out].slice(0, -1).join("");
          else out += c;
        }
      };
      stdin.on("data", onData);
    });
  } finally {
    stdin.setRawMode(false);
    stdin.pause();
    process.stderr.write("\n");
  }
}
