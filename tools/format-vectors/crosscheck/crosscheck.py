"""Checks docs/format/test-vectors with none of the libraries the Nautilus code uses.

generate.ts, verify.ts and @nautilus/core share sodium-native, cborg, @scure/bip39 and Node's
HKDF, so a bug in one of those, or a misreading of its parameters, would go unnoticed by all
three. This reader is written from docs/format/v1.md alone, using:

  BLAKE2b, SHA-256, HMAC (for HKDF)   Python's hashlib and hmac
  ChaCha20-Poly1305, Argon2id         OpenSSL, through pyca/cryptography
  HChaCha20, CBOR, padding, chunker   written out below
  BIP-39 word list                    Trezor's mnemonic package
  zstd                                python-zstandard (libzstd again: the one shared dependency)

Run with `pnpm vectors:crosscheck`.
"""

import base64
import hashlib
import hmac
import json
import re
import struct
import sys
import unicodedata
from pathlib import Path

import zstandard
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from mnemonic import Mnemonic

VECTORS = Path(__file__).resolve().parents[3] / "docs/format/test-vectors"
MIB = 1 << 20
WORDS = Mnemonic("english").wordlist


class FormatError(Exception):
    pass


class AuthError(Exception):
    pass


class UnsupportedError(Exception):
    pass


def need(ok, what):
    if not ok:
        raise FormatError(what)


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


# ---------- primitives (spec §4, §5) ----------


def blake2b(message, key=b""):
    return hashlib.blake2b(message, digest_size=32, key=key).digest()


def hkdf(ikm, info):
    prk = hmac.new(bytes(32), ikm, hashlib.sha256).digest()
    return hmac.new(prk, info.encode("ascii") + b"\x01", hashlib.sha256).digest()


def hchacha20(key, nonce16):
    s = list(struct.unpack("<16I", b"expand 32-byte k" + key + nonce16))

    def quarter(a, b, c, d):
        for x, y, z, rot in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & 0xFFFFFFFF
            v = s[z] ^ s[x]
            s[z] = ((v << rot) | (v >> (32 - rot))) & 0xFFFFFFFF

    for _ in range(10):
        for q in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)):
            quarter(*q)
        for q in ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            quarter(*q)
    return struct.pack("<8I", *s[0:4], *s[12:16])


def xchacha_open(key, nonce, ciphertext, aad):
    subkey = hchacha20(key, nonce[:16])
    try:
        return ChaCha20Poly1305(subkey).decrypt(bytes(4) + nonce[16:], ciphertext, aad)
    except InvalidTag:
        raise AuthError("authentication failed") from None


def check_kdf(opslimit, memlimit):
    need(is_int(opslimit) and is_int(memlimit), "kdf types")
    need(2 <= opslimit <= 10 and 64 * MIB <= memlimit <= 1024 * MIB, "kdf bounds")
    need(memlimit % 1024 == 0, "memlimit not a multiple of 1024")


def argon2id(passphrase, salt, opslimit, memlimit):
    check_kdf(opslimit, memlimit)
    kdf = Argon2id(
        salt=salt, length=32, iterations=opslimit, lanes=1, memory_cost=memlimit // 1024
    )
    return kdf.derive(unicodedata.normalize("NFKC", passphrase).encode())


def words_to_key(text):
    words = unicodedata.normalize("NFKD", text).lower().split()
    need(len(words) == 24, "word count")
    bits = 0
    for w in words:
        hits = [i for i, x in enumerate(WORDS) if x == w or (len(w) == 4 and x[:4] == w)]
        exact = [i for i in hits if WORDS[i] == w]
        need(hits, "unknown word")
        bits = bits << 11 | (exact or hits)[0]
    key = (bits >> 8).to_bytes(32, "big")
    need(hashlib.sha256(key).digest()[0] == bits & 0xFF, "checksum")
    return key


def subkeys(vk):
    names = {
        "data": "data",
        "chunkId": "chunk-id",
        "chunker": "chunker",
        "meta": "meta",
        "body": "body",
        "localDb": "local-db",
    }
    return {k: hkdf(vk, f"nautilus/v1/{v}") for k, v in names.items()}


def chunk_id(key, type_, payload):
    return blake2b(bytes([type_]) + payload, key)


def cut_points(gear, data):
    cuts, start = [], 0
    while start < len(data):
        size = len(data) - start
        cut = min(size, 8 << 20)
        if size > 256 << 10:
            h = 0
            for i in range(256 << 10, cut):
                h = (2 * h + gear[data[start + i]]) & 0xFFFFFFFFFFFFFFFF
                if h >> (64 - (22 if i < MIB else 18)) == 0:
                    cut = i + 1
                    break
        start += cut
        cuts.append(start)
    return cuts


# ---------- encodings (spec §3) ----------


def b64u(text):
    need(isinstance(text, str) and re.fullmatch(r"[A-Za-z0-9_-]*", text), "b64u alphabet")
    need(len(text) % 4 != 1, "b64u length")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    need(base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == text, "b64u not canonical")
    return raw


def cbor(data):
    """Strict deterministic CBOR. Text is str, bytes are bytes."""
    pos = 0

    def take(n):
        nonlocal pos
        need(pos + n <= len(data), "CBOR truncated")
        pos += n
        return data[pos - n : pos]

    def argument(info):
        if info < 24:
            return info
        need(info <= 27, "CBOR indefinite or reserved length")
        size = 1 << (info - 24)
        n = int.from_bytes(take(size), "big")
        need(n >= (24 if size == 1 else 1 << (4 * size)), "CBOR not shortest form")
        return n

    def item(level):
        first = take(1)[0]
        major, info = first >> 5, first & 31
        if major == 7:
            need(first in (0xF4, 0xF5, 0xF6), "CBOR float or simple value")
            return {0xF4: False, 0xF5: True, 0xF6: None}[first]
        need(major != 6, "CBOR tag")
        n = argument(info)
        if major <= 1:
            value = n if major == 0 else -1 - n
            need(abs(value) <= 2**53 - 1, "CBOR integer range")
            return value
        if major == 2:
            return take(n)
        if major == 3:
            try:
                return take(n).decode("utf-8")
            except UnicodeDecodeError:
                raise FormatError("CBOR text is not UTF-8") from None
        need(level <= 32, "CBOR nested too deeply")
        if major == 4:
            return [item(level + 1) for _ in range(n)]
        out, previous = {}, b""
        for _ in range(n):
            start = pos
            key = item(level + 1)
            encoded = data[start:pos]
            need(isinstance(key, str) and len(key.encode()) < 24, "CBOR map key")
            need(key != "__proto__", "CBOR reserved key")
            need(encoded > previous, "CBOR keys out of order or repeated")
            previous = encoded
            out[key] = item(level + 1)
        return out

    value = item(1)
    need(pos == len(data), "CBOR trailing bytes")
    return value


def cbor_body(data):
    value = cbor(data)
    need(isinstance(value, dict), "body is not a map")
    if not is_int(value.get("v")) or value["v"] != 1:
        raise UnsupportedError("body version")
    return value


def to_cbor(x):
    """Deterministic CBOR of a JSON value (spec §7.3, slot hash)."""

    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        size = next(s for s in (0, 1, 2, 3) if n < 1 << (8 << s))
        return bytes([major << 5 | 24 + size]) + n.to_bytes(1 << size, "big")

    if x is None or isinstance(x, bool):
        return {False: b"\xf4", True: b"\xf5", None: b"\xf6"}[x]
    if isinstance(x, int):
        return head(0, x) if x >= 0 else head(1, -1 - x)
    if isinstance(x, str):
        return head(3, len(x.encode())) + x.encode()
    if isinstance(x, list):
        return head(4, len(x)) + b"".join(map(to_cbor, x))
    return head(5, len(x)) + b"".join(
        k + v for k, v in sorted((to_cbor(k), to_cbor(v)) for k, v in x.items())
    )


# ---------- envelopes (spec §6) ----------

MAX_PAYLOAD = {
    0x01: 32,
    0x02: MIB,
    0x10: 8 * MIB,
    0x11: 4 * MIB,
    0x12: 4 * MIB,
    0x20: 16 * MIB,
    0x30: 64 * MIB,
    0x40: MIB,
    0x50: 16 * MIB,
    0x60: 16 * MIB,
    0x70: MIB,
    0x80: 4096,
}


def padded_length(type_, n):
    if type_ == 0x01:
        return -(-n // 64) * 64
    n += 40  # nonce and tag
    e = n.bit_length() - 1
    s = e.bit_length()
    g = max(1024, 1 << max(0, e - s))
    return -(-n // g) * g - 40


def unzstd(body, limit):
    need(body[:4] == bytes.fromhex("28b52ffd") and len(body) > 5, "not a zstd frame")
    need(body[4] & 3 == 0, "zstd dictionary ID")
    try:
        params = zstandard.get_frame_parameters(body)
        need(params.window_size <= max(1024, limit), "zstd window")
        d = zstandard.ZstdDecompressor(max_window_size=max(1024, limit)).decompressobj()
        out = d.decompress(body)
    except zstandard.ZstdError as e:
        raise FormatError(f"zstd: {e}") from None
    need(d.eof and d.unused_data == b"", "zstd frame truncated or followed by more")
    need(len(out) <= limit, "zstd output too long")
    return out


def open_envelope(env, expected, key, vault_id, name, chunk_id_key=None):
    need(len(env) >= 43, "envelope too short")
    if env[0] != 1:
        raise UnsupportedError("envelope version")
    if env[1] not in MAX_PAYLOAD:
        raise UnsupportedError("envelope type")
    need(env[1] == expected, "wrong type for this place")
    raw_name = name.encode()
    aad = b"nautilus" + env[:2] + vault_id + struct.pack(">H", len(raw_name)) + raw_name
    plain = xchacha_open(key, env[2:26], env[26:], aad)
    framed = plain.rstrip(b"\x00")
    need(framed[-1:] == b"\x80", "padding marker")
    framed = framed[:-1]
    need(len(plain) - len(framed) <= max(4096, len(plain) / 16), "padding too long")
    need(framed, "no flags byte")
    need(framed[0] in (0, 1), "reserved flags")
    payload = framed[1:]
    if framed[0]:
        payload = unzstd(payload, MAX_PAYLOAD[expected])
    need(len(payload) <= MAX_PAYLOAD[expected], "payload too long")
    if expected in (0x10, 0x11, 0x12) and f"chunk/{chunk_id(chunk_id_key, expected, payload).hex()}" != name:
        raise AuthError("chunk ID mismatch")
    return payload


# ---------- vault.json (spec §7) ----------


def parse_json(data):
    need(len(data) <= 2 * MIB, "vault.json too large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise FormatError("not UTF-8") from None
    need(not text.startswith("﻿"), "byte order mark")

    def encodable(x):
        try:
            return x.encode("utf-8")
        except UnicodeEncodeError:
            raise FormatError("unpaired surrogate") from None

    def unique(pairs):
        need(len({k for k, _ in pairs}) == len(pairs), "repeated key")
        for k, _ in pairs:
            need(len(encodable(k)) < 24 and k != "__proto__", "object key")
        return dict(pairs)

    def integer(text):
        need(text != "-0" and abs(int(text)) <= 2**53 - 1, "JSON integer")
        return int(text)

    def constant(_):
        raise FormatError("not JSON")

    try:
        doc = json.loads(text, object_pairs_hook=unique, parse_constant=constant, parse_float=constant, parse_int=integer)
    except ValueError:
        raise FormatError("not JSON") from None

    def depth(x):
        if isinstance(x, str):
            encodable(x)
        children = x.values() if isinstance(x, dict) else x if isinstance(x, list) else None
        return 0 if children is None else 1 + max(map(depth, children), default=0)

    need(depth(doc) <= 32, "nested too deeply")
    return doc


def parse_vault(data):
    doc = parse_json(data)
    need(isinstance(doc, dict), "not an object")
    if doc.get("format") != "nautilus-vault" or doc.get("version") != 1:
        raise UnsupportedError("format or version")
    requires = doc.get("requires")
    need(isinstance(requires, list) and all(isinstance(r, str) for r in requires), "requires")
    if requires:
        raise UnsupportedError("required feature")
    need(len(b64u(doc.get("vaultId"))) == 16, "vaultId")
    b64u(doc.get("body"))
    slots = doc.get("keySlots")
    need(isinstance(slots, list) and slots, "keySlots")
    for s in slots:
        need(isinstance(s, dict), "slot")
        need(all(isinstance(s.get(k), str) for k in ("id", "type", "wrappedKey")), "slot fields")
        need(len(b64u(s["id"])) == 8, "slot id")
    need(len({s["id"] for s in slots}) == len(slots), "repeated slot id")
    for t in ("passphrase", "recovery"):
        need(sum(s["type"] == t for s in slots) <= 8, "too many slots")
    return doc


def unlock(doc, how, secret):
    errors = []
    for slot in doc["keySlots"]:
        if slot["type"] != how:
            continue
        try:
            need(len(b64u(slot["wrappedKey"])) == 106, "wrapped key length")
            if how == "recovery":
                kek = hkdf(words_to_key(secret), "nautilus/v1/recovery-kek")
            else:
                kdf = slot.get("kdf")
                need(isinstance(kdf, dict), "kdf")
                if kdf.get("alg") != "argon2id13":
                    raise UnsupportedError("kdf alg")
                salt = b64u(kdf.get("salt"))
                need(len(salt) == 16, "salt")
                kek = argon2id(secret, salt, kdf.get("opslimit"), kdf.get("memlimit"))
            name = f"keyslot/{how}/{slot['id']}"
            vk = open_envelope(b64u(slot["wrappedKey"]), 0x01, kek, b64u(doc["vaultId"]), name)
            need(len(vk) == 32, "VK length")
            return vk
        except (FormatError, AuthError, UnsupportedError) as e:
            errors.append(e)
    raise next((e for e in errors if isinstance(e, AuthError)), None) or (
        errors[0] if errors else AuthError("no slot to try")
    )


def raw(x, size):
    need(isinstance(x, bytes) and len(x) == size, f"expected {size} bytes")


def text(x):
    need(isinstance(x, str), "expected text")


def uint(x):
    need(is_int(x) and x >= 0, "expected an unsigned integer")


def record(x):
    need(isinstance(x, dict), "expected a map")


def list_of(x, check_item):
    need(isinstance(x, list), "expected an array")
    for item in x:
        check_item(item)
    return x


def parse_snapshot(payload):
    """A snapshot payload (§10)."""
    s = cbor_body(payload)
    uint(s.get("time"))
    raw(s.get("device"), 16)

    def root(r):
        record(r)
        need(isinstance(r.get("path"), (str, bytes)), "root path")
        need(list_of(r.get("tree"), lambda i: raw(i, 32)), "root without tree pages")

    need(list_of(s.get("roots"), root), "no roots")
    if "parent" in s:
        raw(s["parent"], 32)
    if "tags" in s:
        list_of(s["tags"], text)
    if "stats" in s:
        record(s["stats"])
        for k in ("files", "bytes", "newBytes"):
            uint(s["stats"].get(k))
    return s


def open_vault_body(doc, vk):
    payload = open_envelope(
        b64u(doc["body"]), 0x02, subkeys(vk)["body"], b64u(doc["vaultId"]), "vault.json"
    )
    body = cbor_body(payload)
    need(is_int(body.get("rev")) and body["rev"] >= 1, "rev")
    history = list_of(body.get("history"), lambda h: raw(h, 32))
    need(len(history) == min(body["rev"] - 1, 64), "history length")
    list_of(body.get("requires"), text)
    for s in list_of(body.get("slots"), record):
        text(s.get("id")), text(s.get("type")), uint(s.get("created")), raw(s.get("hash"), 32)
    for d in list_of(body.get("devices"), record):
        raw(d.get("id"), 16), text(d.get("name")), raw(d.get("pub"), 32), uint(d.get("added"))
        uint(d.get("revoked", 0))
    for q in list_of(body.get("fileRequests"), record):
        raw(q.get("id"), 16), raw(q.get("pub"), 32), raw(q.get("priv"), 32)
        uint(q.get("created")), uint(q.get("expires")), text(q.get("folder"))
    text(body.get("recoveryConfirmed", ""))
    if body["requires"]:
        raise UnsupportedError("required feature")
    if body["requires"] != doc["requires"]:
        raise AuthError("requires lists differ")
    if [(s["id"], s["type"]) for s in body["slots"]] != [
        (s["id"], s["type"]) for s in doc["keySlots"]
    ]:
        raise AuthError("slot lists differ")
    damaged = [
        s["id"] for s, r in zip(doc["keySlots"], body["slots"]) if blake2b(to_cbor(s)) != r["hash"]
    ]
    return payload, damaged


# ---------- packs and trees (spec §8, §9) ----------


def read_pack(pack, name, keys, vault_id):
    need(len(pack) >= 4, "pack too short")
    start = len(pack) - 4 - int.from_bytes(pack[-4:], "big")
    need(start >= 0, "trailerLen")
    trailer = cbor_body(open_envelope(pack[start:-4], 0x20, keys["meta"], vault_id, name))
    chunks, end = {}, 0
    need(isinstance(trailer.get("chunks"), list) and trailer["chunks"], "trailer chunks")
    # Every record's place is checked before any is opened (§8.2).
    for loc in trailer["chunks"]:
        chunk_loc(loc)
        id_, type_, offset, length = loc
        need(offset == end and offset + length <= start, "record position")
        end = offset + length
    need(end == start, "bytes before the trailer")
    for id_, type_, offset, length in trailer["chunks"]:
        end = offset + length
        if type_ not in MAX_PAYLOAD:
            raise UnsupportedError("record type")
        need(type_ in (0x10, 0x11, 0x12), "record is not a chunk")
        env = bytes([1, type_]) + pack[offset:end]
        key = keys["data" if type_ == 0x10 else "meta"]
        chunks[id_] = open_envelope(env, type_, key, vault_id, f"chunk/{id_.hex()}", keys["chunkId"])
    return chunks


MIN_RECORD = 2 + 24 + 16 + 1 - 2  # the shortest envelope (§6.2) less its first two bytes


def chunk_loc(loc):
    need(isinstance(loc, list) and len(loc) == 4, "chunk-loc")
    id_, type_, offset, length = loc
    raw(id_, 32), uint(type_), uint(offset), uint(length)
    need(length >= MIN_RECORD, "record too short")


def parse_index(payload):
    """An index file payload (§8.3)."""
    x = cbor_body(payload)

    def index_pack(p):
        record(p)
        raw(p.get("pack"), 32)
        need(list_of(p.get("chunks"), chunk_loc), "no chunks")
        end = 0
        for _, _, offset, length in p["chunks"]:
            need(offset >= end, "records out of order or overlapping")
            end = offset + length

    list_of(x.get("packs"), index_pack)
    if "supersedes" in x:
        list_of(x["supersedes"], lambda n: raw(n, 32))
    return x


def file_chunks(e, load):
    need(("chunks" in e) != ("chunkLists" in e), "either chunks or chunkLists")
    if "chunks" in e:
        return list_of(e["chunks"], lambda i: raw(i, 32))
    out = []
    need(list_of(e["chunkLists"], lambda i: raw(i, 32)), "empty chunkLists")
    for i in e["chunkLists"]:
        part = list_of(cbor_body(load(i, 0x12)).get("chunks"), lambda c: raw(c, 32))
        need(part, "empty chunk list")
        out += part
    return out


def read_tree(page_ids, load, above=frozenset()):
    need(list_of(page_ids, lambda i: raw(i, 32)), "folder without pages")
    need(not above & set(page_ids), "tree contains itself")
    out, previous = [], b""
    for page_id in page_ids:
        for e in list_of(cbor_body(load(page_id, 0x11)).get("entries"), record):
            need(isinstance(e.get("name"), (str, bytes)), "entry name type")
            name = e["name"].encode() if isinstance(e["name"], str) else e["name"]
            need(name not in (b"", b".", b"..") and not set(name) & {0, 0x2F}, "entry name")
            need(name > previous, "entries out of order")
            previous = name
            raw(e.get("id"), 16), uint(e.get("mode"))
            need(e["mode"] <= 0o7777, "mode")
            mtime = e.get("mtime")
            need(isinstance(mtime, list) and len(mtime) == 2 and is_int(mtime[0]), "mtime")
            uint(mtime[1])
            need(mtime[1] < 10**9, "nanoseconds")
            out.append(e)
            if e.get("kind") == "file":
                uint(e.get("size"))
                file_chunks(e, load)
            elif e.get("kind") == "dir":
                out += read_tree(e.get("tree"), load, above | set(page_ids))
            else:
                need(e.get("kind") == "symlink", "entry kind")
                need(isinstance(e.get("target"), (str, bytes)), "symlink")
    return out


# ---------- the checks ----------

passed, failed = 0, []


def check(label, fn, error=None):
    """Runs fn: it must return a true value, or raise the named error class."""
    global passed
    try:
        got = None if fn() else "wrong result"
        if error:
            got = f"expected {error}, got success"
    except (FormatError, AuthError, UnsupportedError) as e:
        got = None if type(e).__name__ == error else f"{type(e).__name__}: {e}"
    except Exception as e:  # anything untyped is a failure of this reader or of the vector
        got = f"{type(e).__name__}: {e}"
    if got:
        failed.append(f"{label}: {got}")
    else:
        passed += 1


def load(name):
    return json.loads((VECTORS / name).read_text("utf-8"))


h = bytes.fromhex


def main():
    p = load("primitives.json")
    keys = subkeys(h(p["subkeys"]["vk"]))
    for name, key in keys.items():
        check(f"subkey {name}", lambda: key.hex() == p["subkeys"][name])
    rec = p["recovery"]
    check("recovery KEK", lambda: hkdf(h(rec["entropy"]), "nautilus/v1/recovery-kek").hex() == rec["recoveryKek"])
    for c in rec["acceptedInputs"]:
        check("recovery words", lambda: words_to_key(c["input"]).hex() == c["entropy"])
    for c in rec["rejectedInputs"]:
        check(f"recovery words, {c['reason']}", lambda: words_to_key(c["input"]), "FormatError")
    for c in p["argon2id"]:
        check(f"argon2id {c['label']}", lambda: argon2id(h(c["passphraseUtf8"]).decode(), h(c["salt"]), c["opslimit"], c["memlimit"]).hex() == c["kek"])
    for c in p["argon2idBounds"]:
        check("argon2id bounds", lambda: check_kdf(c["opslimit"], c["memlimit"]) is None, None if c["ok"] else "FormatError")
    for c in p["chunkIds"]:
        check("chunk ID", lambda: chunk_id(h(c["key"]), c["type"], h(c["payload"])).hex() == c["id"])
    for c in p["paddedLengths"]:
        check(f"padded length {c['unpadded']}", lambda: padded_length(c["type"], c["unpadded"]) == c["padded"])
    gear = p["gearTable"]
    check("gear table", lambda: [blake2b(b"gear" + bytes([i]), h(gear["key"]))[:8].hex() for i in range(256)] == gear["entries"])

    table = [int(x, 16) for x in gear["entries"]]
    for c in p["cutPoints"]["cases"]:

        def cuts():
            if "byte" in c:
                data = bytes([c["byte"]]) * c["length"]
            else:
                blocks = range(-(-c["length"] // 32))
                data = b"".join(blake2b(h(c["seed"]) + struct.pack(">I", i)) for i in blocks)
            return cut_points(table, data[: c["length"]]) == c["cuts"]

        check(f"cut points, {c['label']}", cuts)

    c_ = load("cbor.json")

    def item_bytes(c):
        return b"".join(h(x) * n for x, n in c["parts"]) if "parts" in c else h(c["hex"])

    for c in c_["accepted"]:
        check(f"cbor {c['label']}", lambda: cbor(item_bytes(c)) or True)
    for c in c_["rejected"]:
        check(f"cbor {c['label']}", lambda: cbor(item_bytes(c)), c["error"])
    for c in c_["bodies"]:
        check(f"cbor body {c['label']}", lambda: cbor_body(h(c["hex"])), c["error"])

    e = load("envelope.json")
    vid = h(e["vaultId"])
    for c in e["positive"]:
        check(f"envelope {c['label']}", lambda: open_envelope(h(c["envelope"]), c["type"], keys[c["key"]], vid, c["name"], keys["chunkId"]).hex() == c["payload"])
    for c in e["negative"]:
        check(f"envelope {c['label']}", lambda: open_envelope(h(c["envelope"]), c["expectedType"], keys[c["key"]], vid, c["name"], keys["chunkId"]), c["error"])

    vi = load("vault-inputs.json")
    secrets = {"passphrase": vi["passphrase"], "recovery": vi["recoveryWords"]}
    doc = parse_vault((VECTORS / "vault.json").read_bytes())
    for how, secret in secrets.items():
        check(f"vault {how}", lambda: unlock(doc, how, secret).hex() == vi["vk"])
    check("vault wrong passphrase", lambda: unlock(doc, "passphrase", vi["wrongPassphrase"]), "AuthError")
    check("vault body", lambda: open_vault_body(doc, h(vi["vk"])) == (h(vi["body"]["payload"]), []))
    for c in load("vault-variants.json")["cases"]:
        data = h(c["hex"]) if "hex" in c else c["text"].encode("utf-8")
        data = data.ljust(c.get("padToBytes", 0), b" ")

        def variant():
            d = parse_vault(data)
            vk = unlock(d, c["unlock"], secrets[c["unlock"]])
            _, damaged = open_vault_body(d, vk)
            return vk.hex() == vi["vk"] and damaged == c["damaged"]

        check(f"vault variant, {c['label']}", variant, c["error"])

    t = load("trees.json")

    def tree(c):
        def page(i, type_):
            return h(c["pages" if type_ == 0x11 else "chunkLists"][i.hex()])

        entries = read_tree([h(x) for x in c["root"]], page)
        if "chunks" in c:
            need([len(file_chunks(e, page)) for e in entries] == c["chunks"], "chunk counts")
        return entries

    for c in t["accepted"]:
        check(f"tree {c['label']}", lambda: len(tree(c)) == c["entries"])
    for c in t["rejected"]:
        check(f"tree {c['label']}", lambda: tree(c), c["error"])

    pk = load("pack.json")
    vid, name = h(pk["vaultId"]), pk["pack"]["key"]
    chunks = read_pack(h(pk["pack"]["bytes"]), name, keys, vid)
    check("pack records", lambda: [c.hex() for c in chunks] == list(pk["pack"]["chunkIds"].values()))
    for c in pk["malformed"]:
        check(f"pack {c['label']}", lambda: read_pack(h(c["bytes"]), name, keys, vid), c["error"])
    for kind, type_ in (("index", 0x30), ("snapshot", 0x40)):
        c = pk[kind]
        check(kind, lambda: open_envelope(h(c["envelope"]), type_, keys["meta"], vid, c["key"]).hex() == c["payload"])
    check("index parses", lambda: parse_index(h(pk["index"]["payload"])) is not None)
    for c in pk["malformedIndexes"]:
        check(f"index {c['label']}", lambda: parse_index(h(c["payload"])), c["error"])
    for c in pk["malformedSnapshots"]:
        check(f"snapshot {c['label']}", lambda: parse_snapshot(h(c["payload"])), c["error"])
    root = parse_snapshot(h(pk["snapshot"]["payload"]))["roots"][0]

    def restore():
        got = []
        for e in read_tree(root["tree"], lambda i, _: chunks[i]):
            r = {k: e[k] for k in ("kind", "mode", "mtime")}
            r["path"] = f"{root['path']}/{e['name']}"
            if e["kind"] == "file":
                r["content"] = b"".join(chunks[i] for i in file_chunks(e, None)).hex()
            else:
                r["target"] = e["target"]
            got.append(r)
        return got == pk["expectedRestore"]

    check("restore", restore)

    for f in failed:
        print(f"FAIL {f}")
    print(f"{passed}/{passed + len(failed)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
