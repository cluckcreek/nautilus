import { describe, expect, it } from "vitest";
import { canTellMetered, isMetered, parseMacRoute, parseWindows } from "../src/main/metered.js";

describe("metered connections", () => {
  it("reads Windows' connection cost", () => {
    expect(parseWindows("Unrestricted False False\r\n")).toBe(false);
    expect(parseWindows("Unknown False False")).toBe(false);
    expect(parseWindows("Fixed False False")).toBe(true);
    expect(parseWindows("Variable False False")).toBe(true);
    expect(parseWindows("Unrestricted True False")).toBe(true); // roaming
    expect(parseWindows("Unrestricted False True")).toBe(true); // over the data limit
    expect(parseWindows("none")).toBe(false);
    expect(parseWindows("something else")).toBeNull();
  });

  it("sees an iPhone's Personal Hotspot on macOS", () => {
    const route = (gw: string) =>
      `   route to: default\ndestination: default\n       mask: default\n    gateway: ${gw}\n  interface: en0\n`;
    expect(parseMacRoute(route("172.20.10.1"))).toBe(true);
    expect(parseMacRoute(route("192.168.1.1"))).toBe(false);
    expect(parseMacRoute("route: writing to routing socket: not in table")).toBe(false);
    expect(parseMacRoute("")).toBeNull();
  });

  it("asks the right command on each OS, and can't tell on Linux", async () => {
    const asked: string[] = [];
    const exec = async (file: string) => {
      asked.push(file);
      return file.includes("powershell") ? "Fixed False False" : "    gateway: 172.20.10.1\n";
    };
    expect(await isMetered("win32", exec)).toBe(true);
    expect(await isMetered("darwin", exec)).toBe(true);
    expect(await isMetered("linux", exec)).toBeNull();
    expect(asked).toEqual(["powershell.exe", "/sbin/route"]);
    expect(canTellMetered("linux")).toBe(false);
    expect(canTellMetered("darwin") && canTellMetered("win32")).toBe(true);
  });

  it("says it can't tell when the check fails", async () => {
    const fail = async () => {
      throw Object.assign(new Error("boom"), { stdout: "", stderr: "" });
    };
    expect(await isMetered("win32", fail)).toBeNull();
    expect(await isMetered("darwin", fail)).toBeNull();
    const offline = async () => {
      throw Object.assign(new Error("exit 1"), {
        stderr: "route: writing to routing socket: not in table",
      });
    };
    expect(await isMetered("darwin", offline)).toBe(false);
  });

  // On the CI runners: the real commands work and give an answer.
  it.runIf(canTellMetered())(
    "gets an answer from this OS",
    async () => {
      expect(typeof (await isMetered())).toBe("boolean");
    },
    30_000,
  );
});
