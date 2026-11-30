/**
 * The only thing the page can reach: `window.nautilus`, one function per bridge method. Each
 * forwards its arguments to main, which validates them. No Node, no ipcRenderer, no events.
 */
import { contextBridge, ipcRenderer } from "electron";
import type { NautilusApi } from "../shared/api.js";
import { CHANNEL, METHOD_NAMES } from "../shared/method-names.js";

const api = Object.fromEntries(
  METHOD_NAMES.map((m) => [m, (...args: unknown[]) => ipcRenderer.invoke(CHANNEL, m, args)]),
) as unknown as NautilusApi;

contextBridge.exposeInMainWorld("nautilus", Object.freeze(api));
