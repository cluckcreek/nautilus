/**
 * S3Store.getRange against a stub client, for answers SeaweedFS and AWS never give: the checks
 * that a misbehaving server can't hand back the wrong bytes, and that each refusal frees the body.
 */
import type { S3Client } from "@aws-sdk/client-s3";
import { describe, expect, it, vi } from "vitest";
import { S3Store, type ByteRange } from "../src/index.js";
import { errorName } from "./helpers.js";

function stub(answer: {
  status?: number;
  contentRange?: string;
  contentLength?: number;
  etag?: string | undefined;
  body?: Uint8Array | null;
}) {
  const bytes = answer.body === undefined ? new Uint8Array(4) : answer.body;
  const Body = bytes && {
    destroy: vi.fn(),
    transformToByteArray: vi.fn(async () => bytes),
  };
  const client = {
    send: vi.fn(async () => ({
      $metadata: { httpStatusCode: answer.status ?? 206 },
      ContentRange: answer.contentRange,
      ContentLength: answer.contentLength ?? bytes?.length,
      ETag: "etag" in answer ? answer.etag : '"e"',
      Body,
    })),
  } as unknown as S3Client;
  return { store: new S3Store({ bucket: "b", region: "us-east-1", client }), Body };
}

const read = (s: S3Store, r: ByteRange) => errorName(() => s.getRange("k", r));

describe("S3Store.getRange against a misbehaving server", () => {
  it("returns a well-formed answer", async () => {
    const { store } = stub({ contentRange: "bytes 6-9/10" });
    const r = await store.getRange("k", { suffix: 4 });
    expect([r.body.length, r.size, r.etag]).toEqual([4, 10, '"e"']);
  });

  it("refuses a partial answer without Content-Range", async () => {
    const { store, Body } = stub({ status: 206 });
    expect(await read(store, { suffix: 4 })).toBe("NautilusError");
    expect(Body!.destroy).toHaveBeenCalled();
    expect(Body!.transformToByteArray).not.toHaveBeenCalled();
  });

  it("refuses a 200 carrying the whole object for a part of it", async () => {
    const { store, Body } = stub({ status: 200, body: new Uint8Array(10) });
    expect(await read(store, { start: 2, end: 6 })).toBe("NautilusError");
    expect(Body!.destroy).toHaveBeenCalled();
  });

  it("refuses bytes other than those asked for", async () => {
    const { store, Body } = stub({ contentRange: "bytes 0-3/10" });
    expect(await read(store, { start: 2, end: 6 })).toBe("NautilusError");
    expect(Body!.destroy).toHaveBeenCalled();
  });

  it("refuses a shortened range as outside the object", async () => {
    const { store, Body } = stub({ contentRange: "bytes 8-9/10", body: new Uint8Array(2) });
    expect(await read(store, { start: 8, end: 12 })).toBe("FormatError");
    expect(Body!.destroy).toHaveBeenCalled();
  });

  it("refuses a short body", async () => {
    const { store } = stub({ contentRange: "bytes 2-5/10", body: new Uint8Array(3) });
    expect(await read(store, { start: 2, end: 6 })).toBe("NautilusError");
  });

  it("frees the body when the ETag is missing", async () => {
    const { store, Body } = stub({ contentRange: "bytes 6-9/10", etag: undefined });
    expect(await read(store, { suffix: 4 })).toBe("NautilusError");
    expect(Body!.destroy).toHaveBeenCalled();
  });

  it("maps a 416 to FormatError", async () => {
    const client = {
      send: vi.fn(async () => {
        throw Object.assign(new Error("InvalidRange"), {
          name: "InvalidRange",
          $metadata: { httpStatusCode: 416 },
          $response: { headers: { "content-range": "bytes */10" } },
        });
      }),
    } as unknown as S3Client;
    const store = new S3Store({ bucket: "b", region: "us-east-1", client });
    await expect(store.getRange("k", { start: 10, end: 11 })).rejects.toThrow(
      /lies outside k, which has 10 bytes/,
    );
  });
});
