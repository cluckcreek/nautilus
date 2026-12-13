# Performance and resource budget (M1-20)

`pnpm bench` measures backup and restore on a seeded corpus against the S3 emulator
(`NAUTILUS_TEST_S3_ENDPOINT`; without it, an in-memory store whose objects count in the memory
figures). It backs up the corpus, backs it up again unchanged, edits it and backs it up a third
time, then restores the last snapshot and compares the result with the source. Each step records
its time, throughput, peak RSS, requests by kind and packs written. The nightly workflow runs it at
full size and fails if anything is over budget (`--check`).

```
pnpm bench [--gib 10] [--small-files 100000] [--seed 1] [--json out.json] [--md out.md] [--check]
```

The corpus: `--small-files` files of 100 B to 64 KiB (log-uniform, most of a few KiB) in folders of
100, then 1–32 MiB files for a third of the remaining bytes, a copy of every tenth of those (stored
once), and 64 MiB–2 GiB files for the rest. The edit rewrites one small file in a hundred and 1 MiB
in the middle of each large file.

## Budget

Defined in `packages/testkit/src/bench.ts` (`BUDGET`):

| What                 | Budget                                                                |
| -------------------- | --------------------------------------------------------------------- |
| Peak RSS of any step | < 500 MiB                                                             |
| Unchanged rerun      | < 60 s per 100k files; no pack or index uploads; ≤ 50 requests in all |
| First backup         | ≤ 40 PUTs per GiB stored (packs average 32 MiB), plus 10              |
| Restore              | equal to the source                                                   |

The design sets no numeric request-cost goal. At S3 Standard prices the measured first backup
costs about $0.0016 in PUTs for 10 GiB, and an unchanged hourly rerun 9 requests (2 of them PUTs), about $0.0003 a
day.

## Results

2026-12-13, Linux x64 (24 cores), Node 22.23.5, SeaweedFS on the same machine, seed 1:

Corpus: 100,207 files (100,000 small), 10.00 GiB.

| Step            | Time    | Throughput | Peak RSS  | PUT | GET  | LIST | HEAD | DELETE | Packs |
| --------------- | ------- | ---------- | --------- | --- | ---- | ---- | ---- | ------ | ----- |
| backup          | 213.6 s | 48 MiB/s   | 368.6 MiB | 312 | 1    | 2    | 3    | 1      | 308   |
| rerun-unchanged | 11.3 s  | 906 MiB/s  | 338.3 MiB | 2   | 1    | 2    | 3    | 1      | 0     |
| rerun-edited    | 54.4 s  | 188 MiB/s  | 389.0 MiB | 5   | 1    | 2    | 3    | 1      | 2     |
| restore         | 281.0 s | 36 MiB/s   | 490.6 MiB | 0   | 3994 | 1    | 0    | 0      |       |

Everything is within budget; the restore matched the source. The restore's peak is within 2% of
its limit, so a reading above 90% of a memory budget is printed as "near budget" (not a failure);
its time includes starting its process and unlocking the vault (well under a second). The unchanged rerun uploads only its
lock and the snapshot.

## Findings

- **Fixed: the chunker zeroed 16 MiB per file.** `Chunker.chunks()` allocated a 2 × 8 MiB buffer
  for every stream and wiped all of it at the end, so 100k small files meant 1.6 TB of zeroing and
  heavy GC. It now starts with 1 MiB, grows only for streams that need it, and wipes only what was
  written. First-backup throughput went from 20 to 47 MiB/s on a mixed 256 MiB corpus.
- **Fixed: S3 bodies were copied.** `S3Store.get`/`getRange` copied every response
  (`Buffer.from(Uint8Array)` copies); they now wrap the bytes.
- **Restore memory is bounded but close to the budget.** Measured in a process of its own (the
  benchmark restores in a child process, as the CLI or a freshly started app would), restore peaks
  at 460–490 MiB with 100k small files. About half of that is garbage V8 hasn't collected yet:
  with frequent forced GCs the same restore peaks at 250 MiB with 63 MiB of live buffers (one
  fetch batch). The chunk index costs about 35 MiB of heap per 100k chunks. Lowering `BATCH_BYTES`
  (restore.ts) is the first lever if it creeps up.
- **The process keeps what earlier steps freed.** After a backup of 100k files RSS stays at
  ~330 MiB with a 22 MiB JS heap: glibc keeps freed native memory (with `MALLOC_MMAP_THRESHOLD_`
  pinned it is ~75 MiB less). The app's core process runs on Electron's allocator, so this figure
  is Node's, not the app's.
- **Small-file restore is slow (7–8 MiB/s).** It writes one file at a time and fsyncs each one
  (restore.ts, `fh.sync()`); 100k files take most of the restore's 281 s. Writing several files at
  once, or syncing per folder, would help; not done here, as it changes M1-11's durability rules.
- **Chunking is the backup's CPU bound.** `cut` and `chunkId` are most of the CPU time left; the
  WASM chunker is the follow-up already noted for M1-02.
