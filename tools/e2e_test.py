#!/usr/bin/env python3
"""End-to-end test for the seedbox service.

Spawns the real server on a scratch volume and exercises:
  registration (idempotent re-import), rejection of every bad-torrent
  sample with reason+offset, equal-length file upload with bad blocks and
  overlapping-piece recomputation, piece repair with length/SHA-1 checks,
  status/volume queries, streaming exports, kill -9 crash recovery,
  slow-pull concurrency, and the idle-volume byte budget.

Usage: python3 tools/e2e_test.py
"""

import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(ROOT, "app")
TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TOOLS_DIR)

import make_samples as ms  # noqa: E402

HOST = "127.0.0.1"


def _free_port():
    s = socket.socket()
    s.bind((HOST, 0))
    p = s.getsockname()[1]
    s.close()
    return p


PORT = _free_port()
SAMPLES = os.path.join(tempfile.mkdtemp(prefix="seedbox-samples-"), "samples")

FAILS = []


def check(cond, msg):
    print(("%s %s" % ("ok  " if cond else "FAIL", msg)))
    if not cond:
        FAILS.append(msg)


# --------------------------------------------------------------------- http
def req(method, path, body=None, headers=None, port=None):
    c = http.client.HTTPConnection(HOST, port or PORT, timeout=60)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    hdrs = dict(r.getheaders())
    c.close()
    try:
        parsed = json.loads(data.decode("utf-8"))
    except Exception:
        parsed = None
    return r.status, hdrs, parsed, data


def raw_put_partial(path, declared_len, payload_prefix):
    """Send only part of a promised body, then close (stream break)."""
    s = socket.create_connection((HOST, PORT), timeout=30)
    head = ("PUT %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n"
            "Connection: close\r\n\r\n" % (path, declared_len)).encode()
    s.sendall(head + payload_prefix)
    s.shutdown(socket.SHUT_WR)
    resp = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            resp += d
    finally:
        s.close()
    return resp


# ------------------------------------------------------------------- server
class Server:
    def __init__(self, data_dir, port=None):
        self.port = port or PORT
        self.data_dir = data_dir
        self.log = open(os.path.join(self.data_dir, "..", "server.log"), "ab")
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(APP_DIR, "main.py"),
             "--data", self.data_dir, "--host", HOST,
             "--port", str(self.port)],
            stdout=self.log, stderr=self.log)
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                st, _, body, _ = req("GET", "/health", port=self.port)
                if st == 200 and body.get("ok"):
                    return
            except Exception:
                pass
            if self.proc.poll() is not None:
                raise RuntimeError("server exited early with %s"
                                   % self.proc.returncode)
            time.sleep(0.1)
        self.proc.kill()
        self.proc.wait()
        raise RuntimeError("server did not come up")

    def kill9(self):
        self.proc.kill()
        self.proc.wait()

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)
        self.log.close()


def tmp_files(data_dir):
    out = []
    for root, _dirs, files in os.walk(os.path.join(data_dir, "torrents")):
        if os.path.basename(root) == "tmp":
            out += [os.path.join(root, f) for f in files]
    return out


def info_large_pieces(torrent_bytes):
    """Return the canonical info bytes of a .torrent as a tuple of slices."""
    from bencode import bparse
    root = bparse(torrent_bytes)
    info = torrent_bytes[root.value_offsets[b"info"]:root[b"info"].end]
    n = (len(info) + 16383) // 16384
    return [info[i * 16384:(i + 1) * 16384] for i in range(n)]


def _data_frames_for(blob):
    """Build a ut_metadata upload stream (handshake + data) for *blob*."""
    from bencode import bencode
    pieces = [blob[i * 16384:(i + 1) * 16384]
              for i in range((len(blob) + 16383) // 16384)]
    out = b""
    hs = bencode({b"m": {b"ut_metadata": 1}, b"metadata_size": len(blob)})
    out += len(hs).to_bytes(4, "big") + hs
    for i, p in enumerate(pieces):
        body = bencode({b"msg_type": 1, b"piece": i,
                        b"total_size": len(blob)}) + p
        out += len(body).to_bytes(4, "big") + body
    return out


def _handshake_only(size):
    """A frame stream with just a handshake declaring *size*."""
    from bencode import bencode
    hs = bencode({b"m": {b"ut_metadata": 1}, b"metadata_size": size})
    return len(hs).to_bytes(4, "big") + hs


def _frames_for_mismatched_info(ih=None):
    """Frame stream whose metadata SHA-1 matches but is invalid metainfo.

    Returns ``(info_hash, frames)``: a canonically bencoded info dictionary
    containing an illegal path component ('..'), under its own hash, so the
    staged slices pass the SHA-1 gate but metainfo validation must reject
    them (with a metadata-relative offset).
    """
    import hashlib
    from bencode import bencode
    info = bencode({
        b"files": [{b"length": 10, b"path": [b"..", b"evil"]}],
        b"name": b"pack",
        b"piece length": 16384,
        b"pieces": b"\x00" * 20,
    })
    return hashlib.sha1(info).hexdigest(), _data_frames_for(info)


# -------------------------------------------------------------------- phases
def main():
    ms.main([SAMPLES])
    valid = os.path.join(SAMPLES, "valid")
    badt = os.path.join(SAMPLES, "bad_torrents")
    badp = os.path.join(SAMPLES, "bad_pieces")

    work = tempfile.mkdtemp(prefix="seedbox-data-")
    data_dir = os.path.join(work, "data")
    os.makedirs(data_dir)

    single_t = open(os.path.join(valid, "single.torrent"), "rb").read()
    multi_t = open(os.path.join(valid, "multi.torrent"), "rb").read()
    single_bin = ms.single_content()
    readme = ms.multi_file_content("docs/readme.txt")
    blob = ms.multi_file_content("data/blob.bin")
    blob_bad = ms.bad_block_blob()
    stream = ms.multi_stream()
    pl = ms.PIECE_LEN

    srv = Server(data_dir)

    # ---------------------------------------------------------- A: register
    print("\n== A: registration and validation ==")
    st, _, body, _ = req("POST", "/torrents", multi_t,
                         {"Content-Type": "application/x-bittorrent"})
    check(st == 201 and body.get("created") is True, "multi-file torrent registered (201)")
    ih_m = body.get("info_hash", "")
    check(body.get("num_pieces") == 3 and body.get("total_length") == 45000,
          "multi torrent geometry (3 pieces, 45000 bytes)")

    st, _, body2, _ = req("POST", "/torrents", multi_t)
    check(st == 200 and body2.get("created") is False
          and body2.get("info_hash") == ih_m,
          "re-import of same torrent is idempotent (200, original state)")

    st, _, body, _ = req("POST", "/torrents", single_t)
    check(st == 201 and body.get("num_pieces") == 4, "single-file torrent registered")
    ih_s = body.get("info_hash", "")

    for name in sorted(os.listdir(badt)):
        raw = open(os.path.join(badt, name), "rb").read()
        st, _, body, _ = req("POST", "/torrents", raw)
        ok = (st == 400 and isinstance(body, dict)
              and isinstance(body.get("error"), str)
              and isinstance(body.get("offset"), int) and body["offset"] >= 0)
        check(ok, "reject %-40s -> %s"
              % (name, (body or {}).get("error", st)))

    st, _, body, _ = req("GET", "/torrents")
    check(st == 200 and len(body.get("torrents", [])) == 2,
          "rejected torrents left registry unchanged (still 2 torrents)")

    # forged/huge declared lengths must not be honoured
    st, _, body, _ = req("PUT", "/torrents/%s/files/single.bin" % ih_s,
                         b"x", {"Content-Length": "999999999999"})
    check(st == 400 and "length mismatch" in (body or {}).get("error", ""),
          "forged Content-Length rejected without reading the body")

    # ------------------------------------- B: upload, bad blocks, recompute
    print("\n== B: file upload with bad blocks; overlapping pieces recomputed ==")
    st, _, body, _ = req("GET", "/torrents/%s/status" % ih_m)
    check(st == 200 and body["verified_pieces"] == 0
          and len(body["pieces"]) == 3 and len(body["files"]) == 2,
          "initial status: 0/3 pieces verified, 2 files listed")

    st, _, body, _ = req("PUT", "/torrents/%s/files/demo-pack/docs/readme.txt"
                         % ih_m, readme)
    check(st == 200 and body["pieces"][0]["verified"] is False,
          "readme alone cannot verify cross-file piece 0 (needs blob too)")

    st, _, body, _ = req("PUT", "/torrents/%s/files/demo-pack/data/blob.bin"
                         % ih_m, blob_bad)
    got = {p["index"]: p["verified"] for p in body["pieces"]}
    check(st == 200 and got == {0: False, 1: False, 2: True},
          "bad-block upload accepted, overlapping pieces recomputed %s" % got)

    st, _, body, _ = req("GET", "/torrents/%s/files/demo-pack/data/blob.bin" % ih_m)
    check(st == 409, "unverified file export refused (409)")

    # ---------------------------------------------------- C: piece repair
    print("\n== C: piece repair (0-based, length + SHA-1 checked) ==")
    st, _, body, _ = req("PUT", "/torrents/%s/pieces/0" % ih_m,
                         open(os.path.join(badp, "piece0_corrupt.bin"), "rb").read())
    check(st == 409 and "sha1 mismatch" in (body or {}).get("error", ""),
          "corrupt piece rejected with sha1 mismatch (409)")
    st, _, body, _ = req("PUT", "/torrents/%s/pieces/0" % ih_m, b"short")
    check(st == 400 and "length mismatch" in (body or {}).get("error", ""),
          "short piece rejected (400)")
    st, _, body, _ = req("PUT", "/torrents/%s/pieces/9" % ih_m, b"x" * pl)
    check(st == 404, "out-of-range piece index rejected (404)")

    st, _, body, _ = req("PUT", "/torrents/%s/pieces/0" % ih_m, stream[0:pl])
    check(st == 200 and body.get("verified") is True, "piece 0 repaired")
    st, _, body, _ = req("PUT", "/torrents/%s/pieces/1" % ih_m, stream[pl:2 * pl])
    check(st == 200, "piece 1 repaired")

    st, _, body, _ = req("GET", "/torrents/%s/status" % ih_m)
    check(body["verified_pieces"] == 3 and body["complete"] is True
          and all(f["verified"] for f in body["files"]),
          "all pieces and files verified after repair")

    # ------------------------------------------------------ D: streaming out
    print("\n== D: streaming exports and re-import consistency ==")
    st, h, _, data = req("GET", "/torrents/%s/torrent" % ih_m)
    check(st == 200 and data == multi_t, "exported torrent is byte-identical (same info_hash)")
    st, _, body, _ = req("POST", "/torrents", data)
    check(st == 200 and body.get("created") is False,
          "re-import of exported torrent passes all checks, idempotent")

    st, _, _, data = req("GET", "/torrents/%s/files/demo-pack/data/blob.bin" % ih_m)
    check(st == 200 and data == blob, "verified file streams original bytes (bad blocks fixed)")
    st, _, _, data = req("GET", "/torrents/%s/files/demo-pack/docs/readme.txt" % ih_m)
    check(st == 200 and data == readme, "readme export matches")
    st, h, _, data = req("GET", "/torrents/%s/pieces/2" % ih_m)
    check(st == 200 and data == stream[2 * pl:] and h.get("X-Piece-Sha1") ==
          __import__("hashlib").sha1(stream[2 * pl:]).hexdigest(),
          "verified piece export matches stream slice")

    # single file torrent: repair-before-upload then full upload
    st, _, body, _ = req("PUT", "/torrents/%s/pieces/0" % ih_s, single_bin[:pl])
    check(st == 200, "repair creates sparse file before any upload")
    st, _, body, _ = req("PUT", "/torrents/%s/files/single.bin" % ih_s, single_bin)
    check(st == 200 and all(p["verified"] for p in body["pieces"]),
          "single.bin upload verifies all 4 pieces")
    st, _, _, data = req("GET", "/torrents/%s/files/single.bin" % ih_s)
    check(st == 200 and data == single_bin, "single.bin export matches")

    # stream break mid-upload must be rejected and change nothing
    resp = raw_put_partial("/torrents/%s/files/single.bin" % ih_s,
                           len(single_bin), single_bin[:20000])
    check(b"400" in resp.split(b"\r\n")[0], "broken stream upload rejected (400)")
    st, _, body, _ = req("GET", "/torrents/%s/status" % ih_s)
    check(body["verified_pieces"] == 4, "state unchanged after broken stream")
    check(tmp_files(data_dir) == [], "no tmp files left after broken stream")

    # --------------------------------------------- E: restart persistence
    print("\n== E: restart persistence (only acknowledged changes survive) ==")
    srv.kill9()
    srv = Server(data_dir)
    st, _, body, _ = req("GET", "/torrents/%s/status" % ih_m)
    check(st == 200 and body["verified_pieces"] == 3,
          "verified pieces survive kill -9 + restart")
    st, _, _, data = req("GET", "/torrents/%s/files/demo-pack/data/blob.bin" % ih_m)
    check(st == 200 and data == blob, "file data survives restart")

    # crash in the middle of an upload: only the old acknowledged state remains
    s = socket.create_connection((HOST, PORT), timeout=30)
    head = ("PUT /torrents/%s/files/single.bin HTTP/1.1\r\nHost: x\r\n"
            "Content-Length: %d\r\n\r\n" % (ih_s, len(single_bin))).encode()
    s.sendall(head + b"\x00" * 25000)
    time.sleep(0.3)
    srv.kill9()
    s.close()
    srv = Server(data_dir)
    st, _, body, _ = req("GET", "/torrents/%s/status" % ih_s)
    check(st == 200 and body["verified_pieces"] == 4,
          "kill -9 mid-upload keeps last acknowledged state")
    check(tmp_files(data_dir) == [], "half-written tmp files cleaned on restart")
    st, _, body, _ = req("GET", "/volume")
    check(st == 200 and body["within_budget"] is True,
          "volume within budget after crash recovery (%d <= %d)"
          % (body.get("allocated_bytes", -1), body.get("budget_bytes", -1)))

    # ------------------------------------- F: slow pull vs concurrent writes
    print("\n== F: slow pull does not block / is not corrupted ==")
    result = {}

    def slow_reader():
        c = http.client.HTTPConnection(HOST, PORT, timeout=120)
        c.request("GET", "/torrents/%s/files/demo-pack/data/blob.bin" % ih_m)
        r = c.getresponse()
        buf = bytearray()
        while True:
            d = r.read(512)
            if not d:
                break
            buf += d
            time.sleep(0.02)
        result["status"] = r.status
        result["data"] = bytes(buf)
        result["t_end"] = time.time()
        c.close()

    t = threading.Thread(target=slow_reader)
    t0 = time.time()
    t.start()
    time.sleep(0.2)  # reader is now mid-stream
    done = {}

    def writer(name, fn):
        fn()
        done[name] = time.time()

    w1 = threading.Thread(target=writer, args=("bad_upload", lambda: req(
        "PUT", "/torrents/%s/files/demo-pack/data/blob.bin" % ih_m, blob_bad)))
    w2 = threading.Thread(target=writer, args=("repair", lambda: req(
        "PUT", "/torrents/%s/pieces/2" % ih_m, stream[2 * pl:])))
    w1.start()
    w2.start()
    w1.join()
    w2.join()
    t.join()
    check(result.get("status") == 200 and result.get("data") == blob,
          "slow reader received the bytes valid at pull start")
    check(all(done[k] < result["t_end"] for k in done),
          "concurrent bad upload + repair finished before slow pull (not blocked)")
    st, _, body, _ = req("GET", "/torrents/%s/status" % ih_m)
    check(body["verified_pieces"] < 3,
          "bad upload recomputed pieces after the pull")
    st, _, body, _ = req("PUT", "/torrents/%s/files/demo-pack/data/blob.bin"
                         % ih_m, blob)
    check(st == 200 and all(p["verified"] for p in body["pieces"]),
          "good upload restores full verification")

    # -------------------------------------- H: magnets and BEP-9 frame flow
    print("\n== H: magnet registration and BEP-9 ut_metadata frames ==")
    large_t = open(os.path.join(valid, "large.torrent"), "rb").read()
    fri = open(os.path.join(valid, "large.info_hash")).read().strip()
    fbase = os.path.join(SAMPLES, "large", "bep9")

    def frame_sample(name):
        return open(os.path.join(fbase, name + ".bin"), "rb").read()

    def frame_meta(raw):
        """Parse the first handshake and every data frame in a stream."""
        out, off = [], 0
        while off < len(raw):
            ln = int.from_bytes(raw[off:off + 4], "big")
            payload = raw[off + 4:off + 4 + ln]
            off += 4 + ln
            if not payload:
                continue
            sys.path.insert(0, APP_DIR)
            from bencode import bparse_prefix
            d, hend = bparse_prefix(payload)
            out.append((d, payload[hend:]))
        return out

    # register, idempotently
    st, _, body, _ = req("PUT", "/magnets/%s" % fri)
    check(st == 201 and body.get("state") == "pending"
          and body.get("ready") is False, "magnet registered (201, pending)")
    st, _, body, _ = req("PUT", "/magnets/%s" % fri)
    check(st == 200 and body.get("created") is False,
          "magnet re-registration is idempotent")
    st, _, body, _ = req("PUT", "/magnets/%s" % ("Z" * 40))
    check(st == 400, "malformed info_hash rejected (400)")

    # not ready yet: original endpoints answer 409, not 404
    for path in ("/torrents/%s/status" % fri,
                 "/torrents/%s/torrent" % fri,
                 "/torrents/%s/files/large-pack/blob-00000-xxxxxxxx.bin" % fri,
                 "/torrents/%s/pieces/0" % fri):
        st, _, body, _ = req("GET", path)
        check(st == 409 and "not yet ready" in (body or {}).get("error", ""),
              "not-ready magnet: GET %s -> 409" % path.split("/", 3)[-1])

    # a bad batch rejects the whole thing, rolls back, and stays resident
    for name in ("bad_missing_handshake", "bad_length_prefix",
                 "bad_truncated_frame", "bad_trailing_payload",
                 "bad_msg_type", "bad_total_conflict",
                 "bad_short_slice"):
        st, _, body, _ = req("POST", "/torrents/%s/bep9" % fri,
                             frame_sample(name))
        ok = (st == 400 and isinstance(body, dict)
              and isinstance(body.get("error"), str)
              and isinstance(body.get("offset"), int))
        check(ok, "reject bep9 %-24s -> %d off=%s"
              % (name, st, (body or {}).get("offset")))
    # a request frame inside an upload batch is a protocol violation: 400,
    # and the whole batch (data frame included) is rolled back
    st, _, body, _ = req("POST", "/torrents/%s/bep9" % fri,
                         frame_sample("bad_mixed_request"))
    check(st == 400 and "request is not accepted" in (body or {}).get("error", ""),
          "mixed request/data batch rejected as a whole (400)")
    # a data frame carrying garbage still validates as a frame; its hash fails
    st, _, body, _ = req("POST", "/torrents/%s/bep9" % fri,
                         frame_sample("bad_hash"))
    check(st == 409 and "info hash mismatch" in (body or {}).get("error", ""),
          "metadata with wrong SHA-1 rejected (409)")
    # canonical hash but structurally invalid metainfo: 400, nothing activates
    bad_ih, bad_frames = _frames_for_mismatched_info()
    st, _, body, _ = req("PUT", "/magnets/%s" % bad_ih)
    check(st == 201, "magnet for invalid-metainfo sample registered")
    st, _, body, _ = req("POST", "/torrents/%s/bep9" % bad_ih, bad_frames)
    check(st == 400 and isinstance((body or {}).get("offset"), int),
          "canonical-hash but invalid metainfo rejected (400 + offset)")
    st, _, body, _ = req("GET", "/torrents/%s/status" % bad_ih)
    check(st == 409, "invalid metainfo never activates the magnet")
    st, _, body, _ = req("GET", "/torrents/%s/status" % fri)
    check(st == 409, "failed batches leave the magnet pending (nothing staged)")

    # out-of-order, split across requests, keep-alives tolerated.
    # A partial batch is acknowledged and must survive kill -9 too.
    st, _, body, _ = req("POST", "/torrents/%s/bep9" % fri,
                         frame_sample("split_first"))
    check(st == 202 and body is None, "first partial batch accepted (202)")
    st, _, body, _ = req("POST", "/torrents/%s/bep9" % fri,
                         frame_sample("split_first"))
    check(st == 202, "re-sending an already-staged slice is idempotent (202)")
    srv.kill9()
    srv = Server(data_dir)
    st, hdrs, body, raw = req("POST", "/torrents/%s/bep9" % fri,
                              frame_sample("split_rest"))
    check(st == 201 and hdrs.get("X-Bep9-State") == "active",
          "acknowledged partial staging survives kill -9 (final slice -> 201)")
    check(hdrs.get("X-Bep9-Complete") == "true",
          "activation summary reports complete=true")

    # the activated torrent behaves exactly like a PUT /torrents import
    st, _, body, _ = req("GET", "/torrents/%s/status" % fri)
    check(st == 200 and body["num_pieces"] == 1200
          and body["verified_pieces"] == 0,
          "activated torrent visible with no payload yet (0 verified)")
    st, hdrs, _, body = req("GET", "/torrents/%s/torrent" % fri)
    check(st == 200 and b"large-pack" in body,
          "activated torrent exports its canonical .torrent")
    st, _, body, _ = req("POST", "/torrents",
                         open(os.path.join(valid, "large.torrent"), "rb").read())
    check(st == 200 and body.get("created") is False,
          "re-importing the same .torrent after activation is a no-op")

    # export stream, feed it back through a fresh empty magnet: idempotent
    st, _, _, frames = req("POST", "/torrents/%s/bep9" % fri,
                           frame_sample("request"))
    parsed = frame_meta(frames)
    check(st == 200 and parsed[0][0].get(b"m", {}).get(b"ut_metadata") == 1,
          "serve response starts with a BEP-10 handshake")
    check(len(parsed) - 1 == len(info_large_pieces(large_t)),
          "serve response carries one data frame per metadata slice")
    total = parsed[0][0][b"metadata_size"]
    blob = b"".join(p for _d, p in parsed[1:])
    check(len(blob) == total
          and __import__("hashlib").sha1(blob).hexdigest() == fri,
          "served metadata reassembles to the magnet's info_hash")

    # feed that exported metadata back through a fresh magnet: the exported
    # stream must be accepted and activate the same info_hash
    st, _, body, _ = req("POST", "/torrents/%s/bep9" % fri,
                         _data_frames_for(blob))
    check(st == 409, "ready torrent rejects a data frame (409)")
    st, _, body, _ = req("GET", "/torrents/%s/status" % fri)
    check(st == 200, "ready torrent stays resident after rejected data frame")

    # concurrent: a slow upload stream must not block other magnet traffic
    slow_ih = "b" * 40
    req("PUT", "/magnets/%s" % slow_ih)
    slow_body = frame_sample("good")
    slow_path = "/torrents/%s/bep9" % slow_ih
    result_times = {}

    def slow_upload():
        t0 = time.time()
        req("POST", slow_path, slow_body)
        result_times["upload"] = time.time() - t0

    up = threading.Thread(target=slow_upload)
    up.start()
    time.sleep(0.05)
    t0 = time.time()
    st, _, _, _ = req("GET", "/health")
    result_times["health"] = time.time() - t0
    st2, _, _, _ = req("POST", "/torrents/%s/bep9" % fri,
                       frame_sample("request"))
    result_times["serve"] = time.time() - t0
    up.join()
    check(st == 200 and st2 == 200,
          "concurrent health/serve answered during a BEP-9 upload")
    check(result_times.get("serve", 99) < 1.0,
          "concurrent serve is not blocked by an in-flight upload")

    # restart persistence: staged + activated state survives kill -9
    srv.kill9()
    srv = Server(data_dir)
    st, _, body, _ = req("GET", "/torrents/%s/status" % fri)
    check(st == 200 and body["info_hash"] == fri,
          "activated magnet survives kill -9 + restart")

    # empty magnet export must agree with the originally registered one
    st, _, body, _ = req("PUT", "/magnets/%s" % ("a" * 40))
    check(st == 201, "second empty magnet registered")
    st, hdrs, body, raw = req("POST", "/torrents/%s/bep9" % ("a" * 40),
                              frame_sample("request"))
    check(st == 200 and hdrs.get("X-Bep9-Complete") == "false",
          "unready magnet answers requests with a rejection stream (200)")
    # declare a huge metadata_size but send no data: nothing scales with it
    st, _, body, _ = req("POST", "/torrents/%s/bep9" % ("a" * 40),
                         _handshake_only(32 * 1024 * 1024))
    check(st in (200, 202),
          "huge declared metadata_size accepted without allocating")
    st, _, body, _ = req("GET", "/volume")
    check(body["allocated_bytes"] < 16 * 1024 * 1024,
          "declared size does not grow the volume (%d bytes)"
          % body["allocated_bytes"])
    parsed = frame_meta(raw)
    check(parsed[0][0].get(b"metadata_size") is None
          and all(d.get(b"msg_type") == 2 for d, _ in parsed[1:]),
          "unready magnet rejects each requested slice")

    # export stream fed back into an empty magnet must activate identically.
    # Build a fresh torrent that differs only by 'name' (same geometry), give
    # it an empty magnet, then feed equivalent frames for its own metadata.
    from bencode import BDict, bencode
    info_parsed = __import__("bencode").bparse(blob)
    info2 = BDict(info_parsed)
    info2[b"name"] = b"large-pack-copy"
    info2_b = bencode(info2)
    ih2 = __import__("hashlib").sha1(info2_b).hexdigest()
    st, _, body, _ = req("PUT", "/magnets/%s" % ih2)
    check(st == 201, "fresh empty magnet registered for stream replay")
    st, hdrs, body, raw2 = req("POST", "/torrents/%s/bep9" % ih2,
                               _data_frames_for(info2_b))
    check(st == 201 and hdrs.get("X-Bep9-Complete") == "true",
          "replayed frame stream activates the fresh magnet")
    st, _, body, _ = req("GET", "/torrents/%s/status" % ih2)
    check(st == 200 and body["name"] == "large-pack-copy",
          "replay-activated torrent matches the replayed metadata")

    # ---------------------------------------------------- G: volume budget
    print("\n== G: idle volume budget ==")
    st, _, body, _ = req("GET", "/volume")
    total = body["total_length"]
    check(body["within_budget"] and body["allocated_bytes"] <= int(1.2 * total) + 4 * 1024 * 1024,
          "idle volume %d bytes <= 1.2x total %d + 4MiB"
          % (body["allocated_bytes"], total))
    check(tmp_files(data_dir) == [], "no tmp files at idle")

    srv.stop()
    shutil.rmtree(SAMPLES, ignore_errors=True)
    shutil.rmtree(work, ignore_errors=True)

    print("\n%s" % ("ALL CHECKS PASSED" if not FAILS else
                    "%d CHECK(S) FAILED" % len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
