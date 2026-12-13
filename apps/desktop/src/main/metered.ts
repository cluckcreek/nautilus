/**
 * Whether the connection is metered (M1-21), where the OS says so. Neither Electron nor Node
 * exposes it, so this asks the OS:
 * - Windows: the connection cost of the internet connection profile (WinRT, through PowerShell).
 *   Metered as Windows defines it: a fixed or variable cost, roaming, or over the data limit.
 * - macOS has no command for its "expensive" or Low Data Mode flags. This looks for the one case
 *   it can see: an iPhone's Personal Hotspot, whose network always has the gateway 172.20.10.1.
 * - Linux: can't tell (null). The bandwidth cap is the only control there.
 */
import { execFile } from "node:child_process";
import type { MeteredDetection } from "../shared/api.js";

export type Run = (file: string, args: readonly string[]) => Promise<string>;

const run: Run = (file, args) =>
  new Promise((resolve, reject) =>
    execFile(file, args, { timeout: 15_000, windowsHide: true }, (err, stdout) =>
      err ? reject(err) : resolve(stdout),
    ),
  );

const WINDOWS_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  "$p = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]::GetInternetConnectionProfile()",
  "if ($p -eq $null) { 'none' } else { $c = $p.GetConnectionCost(); \"$($c.NetworkCostType) $($c.Roaming) $($c.OverDataLimit)\" }",
].join("; ");

/** Parses the script's answer: `none`, or `<cost type> <roaming> <over the limit>`. */
export function parseWindows(out: string): boolean | null {
  const t = out.trim();
  if (t === "none") return false; // no internet connection: nothing to pay for
  const m = /^(\w+) (True|False) (True|False)$/.exec(t);
  if (!m) return null;
  const [, cost, roaming, over] = m;
  // "Unknown" is how Windows reports most unmetered connections too: only a stated cost counts.
  return cost === "Fixed" || cost === "Variable" || roaming === "True" || over === "True";
}

/** Parses `route -n get default`: an iPhone hotspot's network always has this gateway. */
export function parseMacRoute(out: string): boolean | null {
  const m = /^\s*gateway:\s*(\S+)/m.exec(out);
  if (!m) return /not in table/.test(out) ? false : null;
  return m[1] === "172.20.10.1";
}

/** True, false, or null when this OS doesn't say (or the check failed). */
export async function isMetered(
  platform: NodeJS.Platform = process.platform,
  exec: Run = run,
): Promise<boolean | null> {
  try {
    if (platform === "win32")
      return parseWindows(
        await exec("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", WINDOWS_SCRIPT]),
      );
    if (platform === "darwin") {
      try {
        return parseMacRoute(await exec("/sbin/route", ["-n", "get", "default"]));
      } catch (e) {
        // No default route (offline) makes route exit 1, saying so on stderr.
        const x = e as { stdout?: string; stderr?: string };
        return /not in table/.test(`${x.stdout ?? ""}${x.stderr ?? ""}`) ? false : null;
      }
    }
    return null;
  } catch {
    return null;
  }
}

/** Whether this OS can say: the UI tells Linux users the cap is their only control. */
export const canTellMetered = (platform: NodeJS.Platform = process.platform) =>
  platform === "win32" || platform === "darwin";

/**
 * How much of the truth isMetered sees: the OS's own answer (Windows), only an iPhone's Personal
 * Hotspot (macOS, which doesn't say), or nothing.
 */
export function meteredDetection(platform: NodeJS.Platform = process.platform): MeteredDetection {
  return platform === "win32" ? "os" : platform === "darwin" ? "iphone-hotspot" : "none";
}
