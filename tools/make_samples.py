#!/usr/bin/env python3
"""Generate sample .torrent files (valid + bad) and bad-piece samples.

Usage:  python3 tools/make_samples.py [output_dir]   (default: samples/)

Everything is deterministic so the end-to-end test can regenerate and
verify payloads byte for byte.
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "app"))
from bencode import bencode  # noqa: E402

PIECE_LEN = 16384

# ---------------------------------------------------------------- payloads
SINGLE_NAME = "single.bin"
SINGLE_LEN = 50000                       # 4 pieces: 3*16384 + 848
MULTI_NAME = "demo-pack"
MULTI_FILES = [("docs/readme.txt", 5000), ("data/blob.bin", 40000)]


def pattern(seed, n):
    """Deterministic pseudo-random bytes (32-byte digest blocks)."""
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out += hashlib.sha256(seed + ctr.to_bytes(8, "big")).digest()
        ctr += 1
    return bytes(out[:n])


def file_bytes(relpath, n):
    return pattern(b"seedbox:" + relpath.encode("utf-8"), n)


def single_content():
    return file_bytes(SINGLE_NAME, SINGLE_LEN)


def multi_file_content(relpath):
    for p, n in MULTI_FILES:
        if p == relpath:
            return file_bytes(p, n)
    raise KeyError(relpath)


def multi_stream():
    return b"".join(file_bytes(p, n) for p, n in MULTI_FILES)


# ---------------------------------------------------------------- builders
def make_single_torrent():
    content = single_content()
    pieces = b"".join(
        hashlib.sha1(content[i:i + PIECE_LEN]).digest()
        for i in range(0, len(content), PIECE_LEN))
    info = {b"name": SINGLE_NAME.encode(), b"piece length": PIECE_LEN,
            b"length": SINGLE_LEN, b"pieces": pieces}
    return bencode({b"info": info})


def make_multi_torrent():
    stream = multi_stream()
    pieces = b"".join(
        hashlib.sha1(stream[i:i + PIECE_LEN]).digest()
        for i in range(0, len(stream), PIECE_LEN))
    files = [{b"length": n,
              b"path": [c.encode() for c in p.split("/")]}
             for p, n in MULTI_FILES]
    info = {b"name": MULTI_NAME.encode(), b"piece length": PIECE_LEN,
            b"files": files, b"pieces": pieces}
    return bencode({b"announce": b"http://tracker.example/announce",
                    b"info": info})


def _bstr(b):
    return str(len(b)).encode() + b":" + b


def _raw_torrent(info_body, prefix=b"", suffix=b""):
    """Hand-assembled torrent bytes: d4:info<info_body>e, optionally wrapped."""
    return prefix + b"d4:info" + info_body + b"e" + suffix


def _info_pair(k, vraw):
    return _bstr(k) + vraw


def _int(i):
    return b"i" + str(i).encode() + b"e"


def bad_torrents(valid_single):
    """Return {filename: bytes} of .torrent samples that must be rejected."""
    out = {}

    # 1. bad header: first byte is not 'd'
    out["bad_header.torrent"] = b"x" + valid_single[1:]
    # 1b. valid bencode but the top level is not a dictionary
    out["bad_header_not_a_dict.torrent"] = b"4:spam"

    # 2. non-canonical bencode: dictionary keys out of order
    #    ('pieces' before 'piece length' is wrong: 'piece length' < 'pieces')
    info = (b"d"
            + _info_pair(b"length", _int(16))
            + _info_pair(b"name", _bstr(b"t"))
            + _info_pair(b"pieces", _bstr(b"\x00" * 20))
            + _info_pair(b"piece length", _int(PIECE_LEN))
            + b"e")
    out["noncanonical_key_order.torrent"] = _raw_torrent(info)

    # 2b. non-canonical bencode: integer with a leading zero
    info = (b"d"
            + _info_pair(b"length", _int(16))
            + _info_pair(b"name", _bstr(b"t"))
            + _info_pair(b"piece length", b"i016384e")
            + _info_pair(b"pieces", _bstr(b"\x00" * 20))
            + b"e")
    out["noncanonical_integer.torrent"] = _raw_torrent(info)

    # 3. out-of-bounds truncation: cut off mid string
    out["truncated.torrent"] = valid_single[:-13]

    # 4. trailing bytes after the top-level value
    out["trailing_bytes.torrent"] = valid_single + b"TRAILING"

    # 5. nesting deeper than the parser limit
    out["deep_nesting.torrent"] = b"l" * 300 + b"e" * 300

    # 6. illegal paths
    def multi_with_path(comps):
        return bencode({b"info": {
            b"name": b"pack",
            b"piece length": PIECE_LEN,
            b"pieces": b"\x00" * 20,
            b"files": [{b"length": 10, b"path": comps}],
        }})
    out["illegal_path_dotdot.torrent"] = multi_with_path([b"..", b"evil"])
    out["illegal_path_empty.torrent"] = multi_with_path([b"sub", b""])
    out["illegal_path_slash.torrent"] = multi_with_path([b"a/b"])
    out["illegal_path_absolute.torrent"] = multi_with_path([b"/etc/passwd"])

    # 7. conflicting paths
    dup = bencode({b"info": {
        b"name": b"pack", b"piece length": PIECE_LEN,
        b"pieces": b"\x00" * 20,
        b"files": [{b"length": 5, b"path": [b"a", b"f"]},
                   {b"length": 5, b"path": [b"a", b"f"]}],
    }})
    out["conflicting_paths_duplicate.torrent"] = dup
    fvd = bencode({b"info": {
        b"name": b"pack", b"piece length": PIECE_LEN,
        b"pieces": b"\x00" * 40,
        b"files": [{b"length": 5, b"path": [b"a"]},
                   {b"length": 5, b"path": [b"a", b"f"]}],
    }})
    out["conflicting_paths_file_vs_dir.torrent"] = fvd

    # 8. pieces mismatch: one hash too few for the declared length
    short = b"\x00" * 20 * 3           # 3 hashes but 50000 bytes needs 4
    info = (b"d"
            + _info_pair(b"length", _int(SINGLE_LEN))
            + _info_pair(b"name", _bstr(b"t.bin"))
            + _info_pair(b"piece length", _int(PIECE_LEN))
            + _info_pair(b"pieces", _bstr(short))
            + b"e")
    out["pieces_mismatch.torrent"] = _raw_torrent(info)

    # 9. bonus semantic failures
    info = (b"d"
            + _info_pair(b"length", _int(16))
            + _info_pair(b"name", _bstr(b"t"))
            + _info_pair(b"piece length", _int(PIECE_LEN))
            + b"e")
    out["missing_pieces.torrent"] = _raw_torrent(info)
    info = (b"d"
            + _info_pair(b"length", _int(16))
            + _info_pair(b"name", _bstr(b"t"))
            + _info_pair(b"piece length", _int(0))
            + _info_pair(b"pieces", _bstr(b""))
            + b"e")
    out["zero_piece_length.torrent"] = _raw_torrent(info)
    return out


def bad_pieces():
    """Bad-piece set for the valid single-file torrent."""
    content = single_content()
    p0 = content[:PIECE_LEN]
    corrupt = bytearray(p0)
    corrupt[100] ^= 0xFF
    corrupt[2000] ^= 0x01
    return {
        "piece0_corrupt.bin": bytes(corrupt),   # right length, wrong SHA-1
        "piece0_short.bin": p0[:100],           # too short
        "piece0_long.bin": p0 + b"EXTRA",       # too long
    }


def bad_block_blob():
    """data/blob.bin with a 16 KiB hole zeroed out (bad blocks)."""
    blob = bytearray(multi_file_content("data/blob.bin"))
    blob[8000:24000] = b"\x00" * 16000
    return bytes(blob)


# ------------------------------------------------------- BEP-9 frame samples
def info_bytes_of(torrent_bytes):
    """Return the canonical ``info`` dictionary bytes from a .torrent."""
    from bencode import bparse
    root = bparse(torrent_bytes)
    return torrent_bytes[root.value_offsets[b"info"]:root[b"info"].end]


def _frame(payload):
    return len(payload).to_bytes(4, "big") + payload


def _hs(size):
    from bencode import bencode as b
    return _frame(b({b"m": {b"ut_metadata": 1}, b"metadata_size": size}))


def _data(piece, total, blob):
    from bencode import bencode as b
    start = piece * PIECE_LEN
    return _frame(b({b"msg_type": 1, b"piece": piece, b"total_size": total})
                  + blob[start:start + PIECE_LEN])


def _req(piece):
    from bencode import bencode as b
    return _frame(b({b"msg_type": 0, b"piece": piece}))


def bep9_frames(torrent_bytes, info_body=None):
    """Return named ut_metadata frame streams for *torrent_bytes*.

    The metadata is the torrent's canonical ``info`` dictionary, sliced into
    16 KiB ut_metadata pieces (one or more slices, depending on size).
    *info_body* overrides the extracted info bytes when the caller built
    the info dictionary separately.
    """
    from bencode import bencode as b
    info = info_body if info_body is not None else info_bytes_of(torrent_bytes)
    size = len(info)
    total_pieces = max(1, (size + PIECE_LEN - 1) // PIECE_LEN)
    last = total_pieces - 1
    reqs = _hs(size) + b"".join(_req(i) for i in range(total_pieces))
    good = _hs(size) + b"".join(_data(i, size, info)
                                for i in range(total_pieces))
    reversed_ = _hs(size) + b"".join(_data(i, size, info)
                                     for i in range(last, -1, -1))
    split_first = _hs(size) + b"".join(_data(i, size, info) for i in range(last))
    split_rest = _hs(size) + _data(last, size, info)
    keepalive = (_hs(size) + _frame(b"")
                 + b"".join(_data(i, size, info) for i in range(total_pieces))
                 + _frame(b""))
    # A conflicting total_size on a later slice (piece index still valid).
    other = size + 5000
    bad_total = (_hs(size) + _data(0, size, info)
                 + _frame(b({b"msg_type": 1, b"piece": 1,
                             b"total_size": other})
                          + info[PIECE_LEN:2 * PIECE_LEN]))
    if size > PIECE_LEN:
        bad_hash = b"".join(
            _frame(b({b"msg_type": 1, b"piece": i, b"total_size": size})
                   + b"\x00" * min(PIECE_LEN, size - i * PIECE_LEN))
            for i in range(total_pieces))
        bad_hash = _hs(size) + bad_hash
        bad_short = _hs(size) + _frame(
            b({b"msg_type": 1, b"piece": 0, b"total_size": size}) + b"x" * 10)
    else:
        bad_hash = _hs(size) + _frame(
            b({b"msg_type": 1, b"piece": 0, b"total_size": size})
            + b"\x00" * size)
        bad_short = _hs(size) + _frame(
            b({b"msg_type": 1, b"piece": 0, b"total_size": size}) + b"x" * 10)
    return {
        "info": info, "size": size, "npieces": total_pieces,
        "request": reqs,
        "good": good,
        "reversed": reversed_,
        "split_first": split_first,
        "split_rest": split_rest,
        "keepalive": keepalive,
        # --- bad frames: each must be rejected with reason + offset
        "bad_missing_handshake": _data(0, size, info),
        "bad_length_prefix": b"\x00\x00",
        "bad_truncated_frame": good[:-10],
        "bad_trailing_payload": _frame(b({b"msg_type": 0, b"piece": 0})
                                       + b"EXTRA"),
        "bad_piece_index": _hs(size) + _req(5),
        "bad_msg_type": _hs(size) + _frame(b({b"msg_type": 9, b"piece": 0})),
        "bad_total_conflict": bad_total,
        "bad_short_slice": bad_short,
        "bad_handshake_shape": _frame(b({b"m": {b"ut_metadata": 1}})
                                      + b"junk") + _data(0, size, info),
        "bad_mixed_request": _hs(size) + _data(0, size, info) + _req(1),
        "bad_hash": bad_hash,
    }


def make_large_torrent(n_files=1200, file_len=1):
    """A valid multi-file torrent whose ``info`` dictionary exceeds 16 KiB.

    Metadata for this torrent is three ut_metadata slices, so the sample
    frame streams exercise real multi-piece out-of-order reassembly.
    """
    files = [{b"length": file_len,
              b"path": [b"blob-%05d-%s.bin" % (i, b"x" * 8)]}
             for i in range(n_files)]
    total = n_files * file_len
    pieces = b"".join(
        hashlib.sha1(bytes([i % 256]) * file_len).digest()
        for i in range(n_files))
    info = {b"name": b"large-pack", b"piece length": file_len,
            b"files": files, b"pieces": pieces}
    body = bencode(info)  # info only, for the metadata stream
    return bencode({b"announce": b"http://tracker.example/announce",
                    b"info": info}), body


def write_bep9_samples(out_dir, torrent_bytes, info_body=None):
    d = os.path.join(out_dir, "bep9")
    os.makedirs(d, exist_ok=True)
    for name, blob in bep9_frames(torrent_bytes, info_body).items():
        if isinstance(blob, bytes):
            _w(os.path.join(d, "%s.bin" % name), blob)
    return d


# ------------------------------------------------------------------- main
def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    out_dir = argv[0] if argv else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "samples")
    valid = os.path.join(out_dir, "valid")
    badt = os.path.join(out_dir, "bad_torrents")
    badp = os.path.join(out_dir, "bad_pieces")
    for d in (valid, badt, badp):
        os.makedirs(d, exist_ok=True)

    single_t = make_single_torrent()
    multi_t = make_multi_torrent()
    _w(os.path.join(valid, "single.torrent"), single_t)
    _w(os.path.join(valid, "multi.torrent"), multi_t)
    _w(os.path.join(valid, SINGLE_NAME), single_content())
    for rel, _n in MULTI_FILES:
        p = os.path.join(valid, MULTI_NAME, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        _w(p, multi_file_content(rel))

    for name, data in bad_torrents(single_t).items():
        _w(os.path.join(badt, name), data)
    for name, data in bad_pieces().items():
        _w(os.path.join(badp, name), data)
    _w(os.path.join(badp, "multi_blob_badblocks.bin"), bad_block_blob())
    write_bep9_samples(out_dir, single_t)
    large_t, large_info = make_large_torrent()
    lop = os.path.join(valid, "large.torrent")
    _w(lop, large_t)
    write_bep9_samples(os.path.join(out_dir, "large"), large_t, large_info)
    _w(os.path.join(valid, "large.info_hash"),
       hashlib.sha1(large_info).hexdigest().encode())
    info_hash = hashlib.sha1(info_bytes_of(single_t)).hexdigest()
    _w(os.path.join(valid, "single.info_hash"), info_hash.encode())
    info_hash_m = hashlib.sha1(info_bytes_of(multi_t)).hexdigest()
    _w(os.path.join(valid, "multi.info_hash"), info_hash_m.encode())

    print("samples written to %s" % os.path.abspath(out_dir))


def _w(path, data):
    with open(path, "wb") as f:
        f.write(data)


if __name__ == "__main__":
    main()
