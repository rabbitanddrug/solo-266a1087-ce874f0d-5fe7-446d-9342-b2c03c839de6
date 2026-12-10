"""BEP-10 handshake and BEP-9 (ut_metadata) frame handling.

Wire format inside one ``POST /torrents/<ih>/bep9`` body::

    +--------+---------------------------------------------+
    | len:4  | payload: ``len`` bytes (big-endian length)   |
    +--------+---------------------------------------------+

* ``len == 0`` is a keep-alive and carries no payload.
* The first non-empty frame must be a BEP-10 extension handshake, e.g.
  ``d1:md11:ut_metadatai1ee13:metadata_sizei1234ee``.
* A metadata request is ``{'msg_type': 0, 'piece': n}`` (no payload).
* A metadata data frame is ``{'msg_type': 1, 'piece': n,
  'total_size': N}`` followed by exactly the 16 KiB slice for piece *n*
  (the last slice may be shorter).
* A rejection is ``{'msg_type': 2, 'piece': n}`` (no payload).

The metadata being exchanged is the canonical bencoded ``info`` dictionary
of the torrent; SHA-1 over it must equal the magnet's info hash.  Slices are
staged on disk, one file per piece, so memory use does not depend on the
declared metadata size or on the torrent payload length.
"""

import hashlib
import json
import os
import re
import threading
import uuid

from bencode import (
    BencodeError, BDict, bencode, bparse_prefix)
from torrentmeta import TorrentError, parse_torrent

PIECE_SIZE = 16 * 1024                 # ut_metadata slice size
MAX_METADATA_SIZE = 32 * 1024 * 1024   # declared metadata cap
MAX_FRAME_PAYLOAD = PIECE_SIZE + 4096  # one frame: header + 16 KiB slice
MAX_BATCH_FRAMES = 1 << 20
MAX_SERVE_BYTES = 8 * 1024 * 1024      # response cap for one request batch

_HEX40 = re.compile(r"^[0-9a-f]{40}$")


class FrameError(Exception):
    """Protocol error in a frame stream; carries a body byte offset."""

    def __init__(self, reason, offset, code=400):
        self.reason = reason
        self.offset = offset
        self.code = code
        super().__init__("%s (at byte offset %d)" % (reason, offset))


class HashMismatch(FrameError):
    def __init__(self, reason, offset=0):
        super().__init__(reason, offset, code=409)


def valid_info_hash(ih):
    return bool(_HEX40.match(ih or ""))


def metadata_pieces(size):
    return 0 if size <= 0 else (size + PIECE_SIZE - 1) // PIECE_SIZE


def piece_length(size, index):
    """Length of metadata slice *index* for a metadata blob of *size*."""
    return min(PIECE_SIZE, size - index * PIECE_SIZE)


# -------------------------------------------------------------------- frames
def encode_frame(payload):
    return len(payload).to_bytes(4, "big") + payload


def handshake_frame(metadata_size=None):
    hs = {b"m": {b"ut_metadata": 1}}
    if metadata_size is not None:
        hs[b"metadata_size"] = metadata_size
    return encode_frame(bencode(hs))


def data_frame(index, total_size, data):
    hdr = bencode({b"msg_type": 1, b"piece": index,
                   b"total_size": total_size})
    return encode_frame(hdr + data)


def reject_frame(index):
    return encode_frame(bencode({b"msg_type": 2, b"piece": index}))


def _voff(d, key):
    return d.value_offsets.get(key, d.offset)


# --------------------------------------------------------------- batch plan
class BatchPlan:
    """A fully validated frame body, decided before any response is sent."""

    __slots__ = ("frames", "handshake", "size", "slices")

    def __init__(self):
        # [(payload_len, header_dict_or_None, payload_start, header_end)]
        self.frames = []
        self.handshake = None   # BDict of the first non-empty frame
        self.size = None        # agreed metadata_size, if declared
        self.slices = {}        # piece index -> data length in this batch


def plan_body(direction, body):
    """Parse and validate an entire frame body up front.

    *direction* is ``'store'`` (we accept metadata data frames) or
    ``'serve'`` (we answer metadata requests).  Every violation raises
    ``FrameError`` with an offset into *body* before anything is written or
    sent, so a bad batch is rejected as a whole.
    """
    plan = BatchPlan()
    n = len(body)
    off = 0
    while off < n:
        if off + 4 > n:
            raise FrameError("truncated frame: %d byte(s) left, need a "
                             "4-byte length" % (n - off), off)
        flen = int.from_bytes(body[off:off + 4], "big")
        pstart = off + 4
        if flen > MAX_FRAME_PAYLOAD:
            raise FrameError("frame length %d exceeds the %d-byte limit"
                             % (flen, MAX_FRAME_PAYLOAD), off)
        if pstart + flen > n:
            raise FrameError(
                "truncated frame: header declares %d bytes but only %d remain"
                % (flen, n - pstart), off)
        if flen == 0:
            plan.frames.append((0, None, pstart, pstart))
            off = pstart
            continue
        payload = body[pstart:pstart + flen]
        try:
            d, hend = bparse_prefix(payload)
        except BencodeError as e:
            raise FrameError("bad frame: " + e.reason, pstart + e.offset)
        if not isinstance(d, BDict):
            raise FrameError("bad frame: payload must start with a bencode "
                             "dictionary", pstart)
        plan.frames.append((flen, d, pstart, pstart + hend))
        off = pstart + flen
        if len(plan.frames) > MAX_BATCH_FRAMES:
            raise FrameError("too many frames in one batch", off)

    first = next((i for i, f in enumerate(plan.frames) if f[0] != 0), None)
    if first is None:
        raise FrameError("missing handshake: the body carries no frames", 0)
    flen, d, pstart, hend = plan.frames[first]
    payload = body[pstart:pstart + flen]
    plan.handshake = d
    plan.size = _parse_handshake(d, hend - pstart, payload, pstart)
    for i, (flen, d, pstart, hend) in enumerate(plan.frames):
        if i == first or flen == 0:
            continue
        payload = body[pstart:pstart + flen]
        msg = _parse_message(d, hend - pstart, payload, pstart)
        if direction == "serve":
            if msg[0] == 1:
                raise FrameError(
                    "data frame rejected: this torrent is already registered; "
                    "only metadata requests are accepted", pstart, code=409)
            if msg[0] == 2:
                raise FrameError("rejection frame not expected from a "
                                 "peer", pstart)
            continue
        if msg[0] == 0:
            raise FrameError("metadata request is not accepted while "
                             "uploading metadata", pstart)
        if msg[0] == 2:
            raise FrameError("rejection frame not expected from a peer",
                             pstart)
        _mt, piece, total, ndata = msg
        if plan.size is None:
            plan.size = total
        elif total != plan.size:
            raise FrameError("length conflict: total_size changed from %d "
                             "to %d" % (plan.size, total), pstart)
        prev = plan.slices.get(piece)
        if prev is not None and prev != ndata:
            raise FrameError("length conflict: piece %d appears twice with "
                             "different lengths" % piece, pstart)
        plan.slices[piece] = ndata
    return plan


def _parse_handshake(d, header_len, payload, base):
    if b"msg_type" in d or b"m" not in d:
        raise FrameError("missing handshake: the first frame must be a "
                         "BEP-10 handshake", base)
    m = d[b"m"]
    if not isinstance(m, BDict):
        raise FrameError("bad handshake: 'm' must be a dictionary",
                         base + _voff(d, b"m"))
    if b"ut_metadata" not in m:
        raise FrameError("bad handshake: 'm' has no 'ut_metadata' entry",
                         base + m.offset)
    ut = m[b"ut_metadata"]
    if not isinstance(ut, int) or isinstance(ut, bool) or ut <= 0:
        raise FrameError("bad handshake: 'ut_metadata' must be a positive "
                         "integer", base + _voff(m, b"ut_metadata"))
    if header_len != len(payload):
        raise FrameError("trailing bytes after handshake header",
                         base + header_len)
    size = d.get(b"metadata_size")
    if size is None:
        return None
    if not isinstance(size, int) or isinstance(size, bool):
        raise FrameError("bad handshake: 'metadata_size' must be an integer",
                         base + _voff(d, b"metadata_size"))
    if size < 0 or size > MAX_METADATA_SIZE:
        raise FrameError("metadata_size %d is outside [0,%d]"
                         % (size, MAX_METADATA_SIZE),
                         base + _voff(d, b"metadata_size"))
    return size


def _parse_message(d, header_len, payload, base):
    """Validate a ut_metadata message; return (type, piece, total, ndata)."""
    mt = d.get(b"msg_type")
    if not isinstance(mt, int) or isinstance(mt, bool):
        raise FrameError("bad frame: missing or invalid 'msg_type'",
                         base + _voff(d, b"msg_type"))
    piece = d.get(b"piece")
    if not isinstance(piece, int) or isinstance(piece, bool) or piece < 0:
        raise FrameError("bad frame: missing or invalid 'piece'",
                         base + _voff(d, b"piece"))
    if mt in (0, 2):
        if header_len != len(payload):
            raise FrameError("trailing bytes after message header",
                             base + header_len)
        return mt, piece, None, 0
    if mt != 1:
        raise FrameError("bad frame: unknown msg_type %d" % mt,
                         base + _voff(d, b"msg_type"))
    total = d.get(b"total_size")
    if not isinstance(total, int) or isinstance(total, bool) or total < 0:
        raise FrameError("bad frame: missing or invalid 'total_size'",
                         base + _voff(d, b"total_size"))
    if total > MAX_METADATA_SIZE:
        raise FrameError("total_size %d exceeds the %d-byte limit"
                         % (total, MAX_METADATA_SIZE),
                         base + _voff(d, b"total_size"))
    npieces = metadata_pieces(total)
    if piece >= npieces:
        raise FrameError(
            "piece index %d out of range for metadata_size %d (%d pieces)"
            % (piece, total, npieces), base + _voff(d, b"piece"))
    want = piece_length(total, piece)
    got = len(payload) - header_len
    if got < want:
        raise FrameError(
            "truncated piece data: piece %d needs %d bytes but the frame "
            "carries %d" % (piece, want, got), base + len(payload))
    if got > want:
        raise FrameError(
            "trailing bytes: piece %d needs %d bytes but the frame carries "
            "%d" % (piece, want, got), base + header_len + want)
    return mt, piece, total, want


# ------------------------------------------------------------- staging area
def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write(path, data):
    tmp = os.path.join(os.path.dirname(path), ".tmp-" + uuid.uuid4().hex)
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, path)
        _fsync_dir(os.path.dirname(path))
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


class MagnetStaging:
    """Filesystem staging area for one pending magnet (metadata upload)."""

    def __init__(self, mdir, info_hash_hex, metadata_size=None,
                 pieces=None):
        self.dir = mdir
        self.info_hash_hex = info_hash_hex
        self.lock = threading.Lock()
        self.metadata_size = metadata_size
        self.pieces = set(pieces or ())

    # ------------------------------------------------------------------ paths
    def pieces_dir(self):
        return os.path.join(self.dir, "pieces")

    def tmp_dir(self):
        return os.path.join(self.dir, "tmp")

    def state_path(self):
        return os.path.join(self.dir, "state.json")

    def piece_path(self, index):
        return os.path.join(self.pieces_dir(), str(index))

    def ensure_dirs(self):
        os.makedirs(self.pieces_dir(), exist_ok=True)
        os.makedirs(self.tmp_dir(), exist_ok=True)

    # ------------------------------------------------------------------ state
    def save_locked(self):
        data = json.dumps({
            "version": 1,
            "info_hash": self.info_hash_hex,
            "metadata_size": self.metadata_size,
            "pieces": sorted(self.pieces),
        }, separators=(",", ":")).encode("ascii")
        _atomic_write(self.state_path(), data)

    def _wipe(self):
        for sub in (self.pieces_dir(), self.tmp_dir()):
            for name in list(os.listdir(sub)):
                try:
                    os.unlink(os.path.join(sub, name))
                except OSError:
                    pass
        self.pieces = set()
        self.metadata_size = None

    def clear_locked(self):
        """Roll back staged bytes without publishing a new state file.

        The last acknowledged state.json still describes the previously
        acknowledged staging area; startup reconciliation drops anything it
        does not name, so unacknowledged bytes never survive a restart.
        """
        self._wipe()

    def reset_locked(self):
        """Drop staged bytes and acknowledge the empty staging area."""
        self._wipe()
        self.save_locked()

    @classmethod
    def load(cls, mdir, info_hash_hex):
        """Restore a staging area, dropping slices the state does not name."""
        with open(os.path.join(mdir, "state.json"), "rb") as f:
            st = json.loads(f.read().decode("ascii"))
        if st.get("info_hash") != info_hash_hex:
            raise ValueError("staging directory does not match info_hash")
        size = st.get("metadata_size")
        if size is not None and (not isinstance(size, int) or isinstance(
                size, bool) or not 0 <= size <= MAX_METADATA_SIZE):
            raise ValueError("bad staged metadata_size")
        pieces = []
        for raw in st.get("pieces", []):
            try:
                pieces.append(int(raw))
            except (TypeError, ValueError):
                continue
        if size is not None:
            pieces = [i for i in pieces if 0 <= i < metadata_pieces(size)]
        else:
            pieces = []
        stg = cls(mdir, info_hash_hex, size, pieces)
        stg.ensure_dirs()
        for index in list(stg.pieces):
            try:
                ok = (os.path.getsize(stg.piece_path(index))
                      == piece_length(size, index))
            except OSError:
                ok = False
            if not ok:
                stg.pieces.discard(index)
                try:
                    os.unlink(stg.piece_path(index))
                except OSError:
                    pass
        for name in list(os.listdir(stg.pieces_dir())):
            try:
                index = int(name)
            except ValueError:
                index = None
            if index is None or index not in stg.pieces:
                try:
                    os.unlink(os.path.join(stg.pieces_dir(), name))
                except OSError:
                    pass
        for name in list(os.listdir(stg.tmp_dir())):
            try:
                os.unlink(os.path.join(stg.tmp_dir(), name))
            except OSError:
                pass
        return stg

    # --------------------------------------------------------------- staging
    def is_complete_locked(self):
        if self.metadata_size is None:
            return False
        for index in range(metadata_pieces(self.metadata_size)):
            try:
                if os.path.getsize(self.piece_path(index)) != \
                        piece_length(self.metadata_size, index):
                    return False
            except OSError:
                return False
        return True

    def staged_bytes(self):
        """Bytes currently occupied by staged slices."""
        total = 0
        for index in list(self.pieces):
            try:
                total += os.path.getsize(self.piece_path(index))
            except OSError:
                pass
        return total

    def assemble_locked(self):
        parts = []
        for index in range(metadata_pieces(self.metadata_size)):
            with open(self.piece_path(index), "rb") as f:
                parts.append(f.read())
        return b"".join(parts)

    def write_batch_locked(self, incoming, size):
        """Commit validated slices durably; called under the lock.

        Each slice is written tmp+fsync+rename, so acknowledged staging only
        ever contains complete slices.  A size that conflicts with the
        acknowledged one raises before anything is written.
        """
        if size is not None:
            if self.metadata_size is not None and size != self.metadata_size:
                raise FrameError(
                    "length conflict: staged metadata_size is %d but this "
                    "batch declares %d" % (self.metadata_size, size), 0)
            if size == 0 and metadata_pieces(size) == 0 and not incoming:
                if self.metadata_size is None:
                    self.metadata_size = 0
                    self.save_locked()
                return
            if self.metadata_size is None:
                self.metadata_size = size
        for index, data in incoming.items():
            want = (None if self.metadata_size is None
                    else piece_length(self.metadata_size, index)
                    if index < metadata_pieces(self.metadata_size) else None)
            if want is None:
                raise FrameError(
                    "piece index %d out of range for metadata_size %d"
                    % (index, self.metadata_size or 0), 0)
            if len(data) != want:
                raise FrameError(
                    "length conflict: piece %d is %d bytes, expected %d"
                    % (index, len(data), want), 0)
            tmp = os.path.join(self.tmp_dir(), uuid.uuid4().hex)
            try:
                with open(tmp, "wb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.rename(tmp, self.piece_path(index))
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            self.pieces.add(index)
        _fsync_dir(self.pieces_dir())
        self.save_locked()


# --------------------------------------------------------------- validation
def validate_info(info, expected_hex):
    """Check SHA-1 and canonical metainfo of assembled *info* bytes."""
    if not isinstance(info, bytes) or len(info) == 0:
        raise FrameError("empty metadata", 0)
    got = hashlib.sha1(info).hexdigest()
    if got != expected_hex:
        raise HashMismatch("info hash mismatch: metadata hashes to %s, "
                           "magnet is %s" % (got, expected_hex))
    raw = b"d4:info" + info + b"e"
    try:
        return parse_torrent(raw)
    except TorrentError as e:
        off = e.offset - 6
        raise TorrentError(e.reason, off if 0 <= off <= len(info) else 0)


# ------------------------------------------------------------ batch execute
def _incoming(plan, body):
    """Extract raw slice bytes from validated data frames."""
    out = {}
    for flen, d, pstart, hend in plan.frames:
        if flen == 0 or d is plan.handshake or d.get(b"msg_type") != 1:
            continue
        out[d[b"piece"]] = body[hend:pstart + flen]
    return out


def run_store(stg, body):
    """Execute an upload batch against *stg*; all-or-nothing.

    Returns a summary.  On any ``FrameError``/``TorrentError`` the staged
    bytes are rolled back to the last acknowledged state and the error is
    re-raised; a non-complete but valid batch becomes the acknowledged
    staged state.  A complete batch is hash- and metainfo-validated before
    the caller activates it.
    """
    plan = plan_body("store", body)  # validate before touching disk
    with stg.lock:
        try:
            incoming = _incoming(plan, body)
            stg.write_batch_locked(incoming, plan.size)
            complete = stg.is_complete_locked()
            if complete:
                validate_info(stg.assemble_locked(), stg.info_hash_hex)
        except (FrameError, TorrentError):
            stg.clear_locked()
            raise
        return {"metadata_size": stg.metadata_size,
                "pieces": sorted(stg.pieces), "complete": complete,
                "metadata": stg.assemble_locked() if complete else None}


def _answer(plan, size, slice_for):
    """Response frames: handshake first, then data or reject per request."""
    out = [handshake_frame(size)]
    npieces = metadata_pieces(size)
    total = len(out[0])
    for flen, d, pstart, hend in plan.frames:
        if flen == 0 or d is plan.handshake:
            continue
        index = d[b"piece"]
        if index >= npieces:
            frame = reject_frame(index)
        else:
            frame = data_frame(index, size, slice_for(index))
        total += len(frame)
        if total > MAX_SERVE_BYTES:
            raise FrameError("too many metadata requests in one batch "
                             "(response would exceed %d bytes)"
                             % MAX_SERVE_BYTES, pstart, code=413)
        out.append(frame)
    return b"".join(out)


def run_serve(stg, body):
    """Answer metadata requests from a pending magnet's staging area."""
    plan = plan_body("serve", body)
    with stg.lock:
        if not stg.is_complete_locked():
            out = [handshake_frame(stg.metadata_size)]
            for flen, d, pstart, hend in plan.frames:
                if flen == 0 or d is plan.handshake:
                    continue
                out.append(reject_frame(d[b"piece"]))
            return b"".join(out)
        size = stg.metadata_size

        def slice_for(index):
            with open(stg.piece_path(index), "rb") as f:
                return f.read()
        return _answer(plan, size, slice_for)


def serve_from_torrent(meta, body):
    """Answer metadata requests for an already registered torrent."""
    info = meta.info_bytes
    plan = plan_body("serve", body)
    return _answer(plan, len(info),
                   lambda i: info[i * PIECE_SIZE:(i + 1) * PIECE_SIZE])


# ------------------------------------------------------------ body sniffing
def detect_direction(body):
    """Classify a body as a metadata upload ('store') or request ('serve').

    Only the handshake and keep-alives -> 'serve' (yields a handshake back).
    Any data frame ('msg_type' 1) -> 'store'.  Any other concrete message
    (request or rejection) -> 'serve'.  Frames that do not parse are
    classified as 'store' so the full batch validation reports the error.
    """
    off = 0
    n = len(body)
    first = True
    while off + 4 <= n:
        flen = int.from_bytes(body[off:off + 4], "big")
        pstart = off + 4
        if flen == 0:
            off = pstart
            continue
        if pstart + flen > n:
            return "store" if not first else "serve"
        first = False
        try:
            d, _ = bparse_prefix(body[pstart:pstart + flen])
        except BencodeError:
            return "store"
        if isinstance(d, BDict):
            mt = d.get(b"msg_type")
            if isinstance(mt, int) and not isinstance(mt, bool):
                return "store" if mt == 1 else "serve"
        off = pstart + flen
    return "serve"


def first_data_offset(body):
    """Body offset of the first data frame (used for 409 ready rejection)."""
    off = 0
    n = len(body)
    while off + 4 <= n:
        flen = int.from_bytes(body[off:off + 4], "big")
        pstart = off + 4
        if flen and pstart + flen <= n:
            try:
                d, _ = bparse_prefix(body[pstart:pstart + flen])
            except BencodeError:
                d = None
            if isinstance(d, BDict) and d.get(b"msg_type") == 1:
                return off
        off = pstart + flen
    return 0
