import { MemoryStore } from "../src/index.js";
import { storeContract } from "./store.contract.js";

const shared = new MemoryStore();
storeContract("MemoryStore", () => shared);
