#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pqcrypto==1.0.0", "pycryptodome>=3.20", "cryptography>=42"]
# ///
"""Measure only the three missing MobiHeal fast-path table rows on Linux.

Run: python3 measure_remaining.py
The default repeats 100 measured handovers per mode for each of ten seeds.
The output directory contains the raw measurements, run configuration,
summary.json and remaining_metrics.tex for the evaluation section.
Temporary databases are on the same filesystem as --out.

The four-message endpoints below use the native implementation from the
archived mobiheal_results.py, SHA-256
beccb83f839cfc59bec2ff2ead57640c6f4c9ebc0fe0750a367e14badb66e38d.
No other project file is needed. Normal execution runs only the storage
and provisioning measurements. Seeds randomize scheduling, while keys and
nonces come from the original implementation's cryptographic randomness.
"""
# MIT License
#
# Copyright (c) 2026 Md. Borhan Uddin
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.


import argparse
import contextlib
import csv
import hashlib
import hmac
import importlib.metadata
import importlib.util
import itertools
import json
import os
import platform
import random
import re
import secrets
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import venv
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

MODES = ("C", "P", "S")
LEVELS = (1, 2, 4, 8)
SOURCE_SHA256 = "beccb83f839cfc59bec2ff2ead57640c6f4c9ebc0fe0750a367e14badb66e38d"


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=Path("remaining_results"),
                        help="Parent for a new run directory and the temporary databases.")
    parser.add_argument("--seeds", type=int, default=10, help="Seeds starting at 2601.")
    parser.add_argument("--sessions", type=int, default=100, help="Measured handovers per seed per mode.")
    parser.add_argument("--warmup", type=int, default=10, help="Unmeasured handovers per seed per mode.")
    parser.add_argument("--provision-repeats", type=int, default=5,
                        help="Timed constructions per seed and grid cell after one warm-up.")
    args = parser.parse_args()
    if min(args.seeds, args.sessions, args.provision_repeats) < 1 or args.warmup < 0:
        parser.error("Counts must be positive. Warm-up may be zero.")
    if args.sessions + args.warmup > 1024:
        parser.error("Warm-up plus measured sessions cannot exceed the 1,024 available one-use keys.")
    return args


def ensure_runtime():
    modules = ("pqcrypto", "Crypto", "cryptography")
    if all(importlib.util.find_spec(name) for name in modules):
        if importlib.metadata.version("pqcrypto") == "1.0.0":
            return
    minor = f"{sys.version_info.major}.{sys.version_info.minor}"
    args = [str(Path(__file__).resolve()), *sys.argv[1:]]
    # Reuse a working environment from the paper's full runner, if available.
    for base in dict.fromkeys((Path.cwd(), Path(__file__).resolve().parent)):
        candidate = base / ".mobiheal-tools" / f"experiments-{minor}" / "bin" / "python"
        if candidate.is_file() and Path(sys.prefix).resolve() != candidate.parents[1].resolve():
            probe = "from pqcrypto.kem import ml_kem_768; from Crypto.Hash import KMAC256; from cryptography.hazmat.primitives.ciphers.aead import AESGCM; from importlib.metadata import version; assert version('pqcrypto') == '1.0.0'"
            if subprocess.run([str(candidate), "-c", probe], capture_output=True).returncode == 0:
                os.execv(str(candidate), [str(candidate), *args])
    envdir = Path.cwd() / ".mobiheal-tools" / f"remaining-{minor}"
    if Path(sys.prefix).resolve() == envdir.resolve():
        raise SystemExit("Could not load the native crypto packages in the benchmark environment.")
    python = envdir / "bin" / "python"
    if not python.is_file():
        venv.EnvBuilder(with_pip=True).create(envdir)
    subprocess.run([str(python), "-m", "pip", "install", "pqcrypto==1.0.0",
                    "pycryptodome>=3.20", "cryptography>=42"], check=True)
    os.execv(str(python), [str(python), *args])


if __name__ == "__main__":
    cli = parse_args()
    if not sys.platform.startswith("linux"):
        raise SystemExit("The allocated disk metric uses Linux stat.st_blocks. Run this benchmark on Linux.")
    ensure_runtime()

from Crypto.Hash import KMAC256
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqcrypto.kem import ml_kem_768 as kem
from pqcrypto.sign import ml_dsa_65 as dsa

STAGES = (
    "vehicle_m0_ms",
    "rsu_offer_ms",
    "vehicle_m2_ms",
    "rsu_complete_ms",
    "vehicle_accept_ms",
)
RID = b"RSU-0001"
SIG_N = 3309
PK_N = 1184
CT_N = 1088
clock = time.perf_counter_ns


def elapsed(start):
    return (clock() - start) / 1e6


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def h(data):
    return hashlib.sha3_384(data).digest()


def u64(i):
    return int(i).to_bytes(8, "big")


def integer(b):
    return int.from_bytes(b, "big")


def label(name):
    return b"MOBIHEAL-" + name.encode("ascii")


def canon(*items):
    parts = []
    for x in items:
        if isinstance(x, bytes):
            tag, data = b"B", x
        elif isinstance(x, int):
            tag, data = b"I", u64(x)
        elif isinstance(x, tuple):
            tag, data = b"L", canon(*x)
        elif hasattr(x, "fields"):
            tag, data = b"M", canon(*x.fields())
        else:
            raise TypeError(type(x))
        parts.extend((tag, len(data).to_bytes(4, "big"), data))
    return b"".join(parts)


def mac(key, data, name, n=32):
    return KMAC256.new(key=key, data=data, mac_len=n, custom=label(name)).digest()


def keypair(alg):
    return tuple(map(bytes, alg.keygen()))


def signed(sk, data):
    return bytes(dsa.sign(sk, data))


def verify(pk, data, signature):
    try:
        dsa.verify(pk, data, signature)
    except (ValueError, RuntimeError) as exc:
        raise ValueError("invalid ML-DSA signature") from exc


def credentials(root, rid, w, c, a):
    ctx = canon(rid, w, c, a)
    return mac(root, ctx, "PID")[:16], mac(root, ctx, "AUTH")


def leaf(rid, e, j, pk):
    return h(label("KEM") + canon(rid, e, j, pk))


def parent(a, b):
    return h(label("MERKLE-NODE") + canon(a, b))


def tree(nodes):
    layers = [nodes]
    while len(nodes) > 1:
        nodes = [
            parent(nodes[i], nodes[min(i + 1, len(nodes) - 1)])
            for i in range(0, len(nodes), 2)
        ]
        layers.append(nodes)
    return layers


def proof(layers, j):
    siblings = []
    pos = j - 1
    for layer in layers[:-1]:
        siblings.append(layer[min(pos ^ 1, len(layer) - 1)])
        pos //= 2
    return tuple(siblings)


def proof_root(rid, e, j, pk, siblings):
    node = leaf(rid, e, j, pk)
    pos = j - 1
    for other in siblings:
        node = parent(other, node) if pos % 2 else parent(node, other)
        pos //= 2
    return node


@dataclass(frozen=True)
class M0:
    pid: bytes
    w: int
    n0: bytes
    tag: bytes

    def fields(self):
        return self.pid, self.w, self.n0, self.tag

    def wire(self):
        return self.pid + u64(self.w) + self.n0 + self.tag


@dataclass(frozen=True)
class M1:
    rid: bytes
    e: int
    w: int
    j: int
    nr: bytes
    pk: bytes
    path: tuple
    tag: bytes

    def fields(self):
        return self.rid, self.e, self.w, self.j, self.nr, self.pk, self.path, self.tag

    def wire(self):
        return (
            self.rid
            + u64(self.e)
            + u64(self.w)
            + u64(self.j)
            + self.nr
            + self.pk
            + b"".join(self.path)
            + self.tag
        )


@dataclass(frozen=True)
class M2:
    pid: bytes
    nv: bytes
    ct: bytes
    pre: bytes
    finish: bytes

    def fields(self):
        return self.pid, self.nv, self.ct, self.pre, self.finish

    def wire(self):
        return self.pid + self.nv + self.ct + self.pre + self.finish


@dataclass(frozen=True)
class M3:
    sid: bytes
    tag: bytes

    def fields(self):
        return self.sid, self.tag

    def wire(self):
        return self.sid + self.tag


def decode(i, b, mode, B):
    auth_len = SIG_N if mode == "S" else 32
    if i == 0:
        check(len(b) == 40 + auth_len, "M0 length")
        return M0(b[:16], integer(b[16:24]), b[24:40], b[40:])
    if i == 1:
        depth = (B - 1).bit_length()
        n = SIG_N if mode in ("P", "S") else 48 * depth
        tag_len = 0 if mode == "S" else 16
        offset = 48 + PK_N
        check(len(b) == offset + n + tag_len, "M1 length")
        auth = b[offset : offset + n]
        path = (
            (auth,)
            if mode in ("P", "S")
            else tuple(auth[k : k + 48] for k in range(0, n, 48))
        )
        return M1(
            b[:8],
            integer(b[8:16]),
            integer(b[16:24]),
            integer(b[24:32]),
            b[32:48],
            b[48:offset],
            path,
            b[offset + n :],
        )
    if i == 2:
        check(len(b) == 32 + CT_N + auth_len + 32, "M2 length")
        return M2(b[:16], b[16:32], b[32 : 32 + CT_N], b[32 + CT_N : -32], b[-32:])
    check(i == 3 and len(b) == 80, "M3 length")
    return M3(b[:48], b[48:])


def request_hash(rid, m):
    return h(label("ADMIT-CTX") + canon(rid, m.w, m.pid, m.n0))


def offer_hash(m0, e, j, nr, pk):
    return h(label("OFFER-CTX") + canon(h(canon(m0)), e, j, nr, pk))


def th2(m0, m1, pid, nv, ct):
    return h(label("TH2") + canon(m0, m1, pid, nv, ct))


def mixed(a, z, t, mode):
    kz = mac(z, t, "KEM-MIX")
    if mode == "S":
        return kz
    return bytes(x ^ y for x, y in zip(mac(a, t, "AUTH-MIX"), kz, strict=True))


def final_keys(k, m0, m1, m2):
    th = h(label("TH") + canon(m0, m1, m2))
    sid = h(label("SID") + canon(m1.rid, m1.e, m1.w, m1.j, m2.pid, th))
    return M3(sid, mac(mac(k, th, "CONF-R"), th + sid, "FIN-R")), mac(k, th, "APP")


def seal(key, aad, data):
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def unseal(key, aad, data):
    return AESGCM(key).decrypt(data[:12], data[12:], aad)


@dataclass(frozen=True)
class Cert:
    subject: bytes
    pk: bytes
    expiry: int
    signature: bytes

    def body(self):
        return canon(self.subject, self.pk, self.expiry)

    def wire(self):
        return canon(self.body(), self.signature)


def certify(ca_sk, subject, pk):
    c = Cert(subject, pk, int(time.time()) + 86400, b"")
    return replace(c, signature=signed(ca_sk, label("CERT") + c.body()))


def certify_check(cert, ca_pk, subject, revoked=()):
    check(
        cert.subject == subject
        and cert.expiry > time.time()
        and subject not in revoked,
        "certificate subject/expiry/revocation",
    )
    verify(ca_pk, label("CERT") + cert.body(), cert.signature)


@dataclass(frozen=True)
class Descriptor:
    rid: bytes
    e: int
    B: int
    root: bytes
    expiry: int
    signature: bytes
    cert: Cert

    def body(self):
        return canon(self.rid, self.e, self.B, self.root, self.expiry)

    def cold(self):
        return len(self.cert.wire()) + (
            len(canon(self.body(), self.signature)) if self.signature else 0
        )


@dataclass
class VehicleIdentity:
    root: bytes
    wrap: bytes
    sigpk: bytes = b""
    sigsk: bytes = b""
    cert: Cert | None = None

    @classmethod
    def fresh(cls, ca=None):
        if ca is None:
            return cls(secrets.token_bytes(32), secrets.token_bytes(32))
        pk, sk = keypair(dsa)
        return cls(
            secrets.token_bytes(32),
            secrets.token_bytes(32),
            pk,
            sk,
            certify(ca, b"VEHICLE-" + h(pk)[:16], pk),
        )


def connect(path):
    c = sqlite3.connect(path, timeout=90, isolation_level=None, check_same_thread=False)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=FULL")
    return c


@contextmanager
def atomic(conn):
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


class Vehicle:
    def __init__(self, path, identity, ca_pk, mode="C"):
        self.c = connect(path)
        self.id = identity
        self.ca = ca_pk
        self.mode = mode
        self.lock = threading.RLock()
        self.c.executescript(
            "CREATE TABLE IF NOT EXISTS vehicle(id INTEGER PRIMARY KEY,c INTEGER,pending BLOB,m3 BLOB,key BLOB); INSERT OR IGNORE INTO vehicle VALUES(1,0,NULL,NULL,NULL); CREATE TABLE IF NOT EXISTS epochs(r BLOB PRIMARY KEY,e INTEGER);"
        )

    def row(self):
        return self.c.execute(
            "SELECT c,pending,m3,key FROM vehicle WHERE id=1"
        ).fetchone()

    @property
    def counter(self):
        return self.row()[0]

    def descriptor(self, d, expected, revoked=()):
        certify_check(d.cert, self.ca, expected, revoked)
        check(d.rid == expected and d.expiry > time.time(), "descriptor context/expiry")
        if self.mode not in ("P", "S"):
            verify(d.cert.pk, d.body(), d.signature)
        # P/S authenticate the epoch and index using the signature on the live offer.
        with self.lock, atomic(self.c):
            old = self.c.execute("SELECT e FROM epochs WHERE r=?", (d.rid,)).fetchone()
            check(not old or d.e >= old[0], "old epoch")
            self.c.execute("INSERT OR REPLACE INTO epochs VALUES(?,?)", (d.rid, d.e))
        return d

    def material(self, rid, w, c, attempt):
        if self.mode == "S":
            return h(canon(self.id.sigpk, rid, w, attempt))[:16], self.id.sigpk
        return credentials(self.id.root, rid, w, c, attempt)

    def start(self, rid, w, a=0):
        c, pending, _, _ = self.row()
        check(pending is None, "unresolved M2")
        pid, A = self.material(rid, w, c, a)
        m = M0(pid, w, secrets.token_bytes(16), b"")
        rh = request_hash(rid, m)
        tag = (
            signed(self.id.sigsk, label("BASE-S-M0") + rh)
            if self.mode == "S"
            else mac(A, rh, "ADMIT")
        )
        return {"m0": replace(m, tag=tag), "A": A, "rid": rid, "counter": c}

    def send(self, ctx, m1, d):
        with self.lock:
            m0, A = ctx["m0"], ctx["A"]
            check(
                ctx["rid"] == d.rid == m1.rid
                and m1.w == m0.w
                and m1.e == d.e
                and 1 <= m1.j <= d.B
                and d.expiry > time.time(),
                "offer context",
            )
            oh = offer_hash(m0, m1.e, m1.j, m1.nr, m1.pk)
            if self.mode != "S":
                check(hmac.compare_digest(m1.tag, mac(A, oh, "OFFER", 16)), "offer tag")
            if self.mode in ("P", "S"):
                verify(
                    d.cert.pk,
                    label("SIGNED-OFFER") + canon(m1.rid, m1.w, oh),
                    m1.path[0],
                )
            else:
                check(
                    len(m1.path) == (d.B - 1).bit_length()
                    and proof_root(m1.rid, m1.e, m1.j, m1.pk, m1.path) == d.root,
                    "Merkle proof",
                )
            c, pending, _, _ = self.row()
            check(c == ctx["counter"], "counter changed")
            binding = h(canon(m0, m1))
            if pending is not None:
                packed = unseal(self.id.wrap, b"pending", pending)
                check(packed[:48] == binding, "other pending M2")
                return decode(2, packed[160:], self.mode, d.B)
            ct, z = map(bytes, kem.encaps(m1.pk))
            nv = secrets.token_bytes(16)
            t = th2(m0, m1, m0.pid, nv, ct)
            k = mixed(A, z, t, self.mode)
            tag = (
                signed(self.id.sigsk, label("BASE-S-M2") + t)
                if self.mode == "S"
                else mac(A, t, "PREAUTH")
            )
            m2 = M2(m0.pid, nv, ct, tag, mac(mac(k, t, "CONF-V"), t + tag, "FIN-V"))
            expected, key = final_keys(k, m0, m1, m2)
            stored = seal(
                self.id.wrap, b"pending", binding + expected.wire() + key + m2.wire()
            )
            with atomic(self.c):
                check(
                    self.c.execute(
                        "UPDATE vehicle SET pending=? WHERE id=1 AND c=? AND pending IS NULL",
                        (stored, c),
                    ).rowcount
                    == 1,
                    "pending state raced",
                )
            return m2

    def retry(self):
        pending = self.row()[1]
        check(pending is not None, "no pending M2")
        return decode(2, unseal(self.id.wrap, b"pending", pending)[160:], self.mode, 1)

    def accept(self, m3, hook=None):
        with self.lock, atomic(self.c):
            c, pending, prior, wrapped = self.row()
            wire = m3.wire()
            if pending is None:
                check(prior == wire, "unexpected M3")
                return unseal(self.id.wrap, m3.sid, wrapped), False
            packed = unseal(self.id.wrap, b"pending", pending)
            check(hmac.compare_digest(packed[48:128], wire), "confirmation")
            key = packed[128:160]
            self.c.execute(
                "UPDATE vehicle SET c=?,pending=NULL,m3=?,key=? WHERE id=1",
                (c + 1, wire, seal(self.id.wrap, m3.sid, key)),
            )
            if hook:
                hook("before_vehicle_commit")
        if hook:
            hook("after_vehicle_commit")
        return key, True

    def close(self):
        self.c.close()


class Target:
    def __init__(
        self, path, rid, B, mode, ca, wrap, signkeys=None, epoch=1, reopen=False
    ):
        check(len(rid) == 8 and B > 0, "target format")
        self.rid, self.B, self.mode, self.e = rid, B, mode, epoch
        self.c = connect(path)
        self.lock = threading.RLock()
        self.wrap = wrap
        self.ca = ca[0]
        self.signkeys = signkeys or keypair(dsa)
        self.counts = dict(alloc=0, decap=0, busy=0)
        self.timing = {}
        self.d = None
        self.c.executescript("""CREATE TABLE IF NOT EXISTS pool(j INTEGER PRIMARY KEY,pk BLOB,sk BLOB,state TEXT);
        CREATE INDEX IF NOT EXISTS pool_state ON pool(state,j);
        CREATE TABLE IF NOT EXISTS grp(g BLOB PRIMARY KEY,status TEXT,next INTEGER);
        CREATE TABLE IF NOT EXISTS rec(pid BLOB PRIMARY KEY,g BLOB,w INTEGER,A BLOB,attempt INTEGER,state TEXT,j INTEGER,m0 BLOB,m1 BLOB,m2h BLOB,m3 BLOB,expiry REAL);
        CREATE INDEX IF NOT EXISTS rec_group ON rec(g,state);
        CREATE TABLE IF NOT EXISTS app(sid BLOB PRIMARY KEY,g BLOB,sealed BLOB);
        CREATE TABLE IF NOT EXISTS queue(g BLOB PRIMARY KEY,sid BLOB,token BLOB,acked INTEGER);
        """)
        if reopen:
            self.recover()
        else:
            with atomic(self.c):
                for j in range(1, B + 1):
                    pk, sk = keypair(kem)
                    self.c.execute("INSERT INTO pool VALUES(?,?,?,'free')", (j, pk, sk))
        keys = self.c.execute("SELECT j,pk FROM pool ORDER BY j").fetchall()
        check(len(keys) == B, "pool size")
        merkle = mode not in ("P", "S")
        self.layers = (
            tree([leaf(rid, epoch, j, pk) for j, pk in keys]) if merkle else []
        )
        issuance = clock()
        cert = certify(ca[1], rid, self.signkeys[0])
        self.cert_issue_ms = elapsed(issuance)
        root = self.layers[-1][0] if merkle else b""
        d = Descriptor(rid, epoch, B, root, int(time.time()) + 3600, b"", cert)
        self.d = (
            replace(d, signature=signed(self.signkeys[1], d.body())) if merkle else d
        )

    def provision(self, v, w, q=2):
        if self.mode == "S":
            certify_check(v.id.cert, self.ca, v.id.cert.subject)
        g = secrets.token_bytes(16)
        rows = [v.material(self.rid, w, v.counter, a) for a in range(q)]
        with self.lock, atomic(self.c):
            self.c.execute("INSERT INTO grp VALUES(?,'idle',0)", (g,))
            self.c.executemany(
                "INSERT INTO rec(pid,g,w,A,attempt,state) VALUES(?,?,?,?,?,'new')",
                [(p, g, w, k, a) for a, (p, k) in enumerate(rows)],
            )
        return g

    def abandon(self, pid):
        # Caller holds both the target lock and the write transaction.
        row = self.c.execute(
            "SELECT j,g FROM rec WHERE pid=? AND state='offered'", (pid,)
        ).fetchone()
        if row:
            self.c.execute(
                "UPDATE pool SET state='abandoned',sk=NULL WHERE j=?", (row[0],)
            )
            self.c.execute("UPDATE rec SET state='expired' WHERE pid=?", (pid,))
            self.c.execute("UPDATE grp SET status='idle' WHERE g=?", (row[1],))

    def recover(self):
        with self.lock, atomic(self.c):
            for (pid,) in self.c.execute(
                "SELECT pid FROM rec WHERE state='offered'"
            ).fetchall():
                self.abandon(pid)

    def offer(self, m, hook=None):
        with self.lock:
            row = self.c.execute(
                "SELECT rec.g,w,A,attempt,rec.state,m0,m1,expiry,grp.status,grp.next FROM rec JOIN grp USING(g) WHERE pid=?",
                (m.pid,),
            ).fetchone()
            if row is None:
                return "unknown", None
            g, w, A, a, state, old, reply, expiry, group, nxt = row
            if w != m.w:
                return "window", None
            if state == "offered" and old == m.wire() and time.time() < expiry:
                return "cached", decode(1, reply, self.mode, self.B)
            rh = request_hash(self.rid, m)
            if self.mode == "S":
                try:
                    verify(A, label("BASE-S-M0") + rh, m.tag)
                except ValueError:
                    return "bad admission", None
            elif not hmac.compare_digest(mac(A, rh, "ADMIT"), m.tag):
                return "bad admission", None
            active = self.c.execute(
                "SELECT pid,expiry FROM rec WHERE g=? AND state='offered'", (g,)
            ).fetchone()
            if active and time.time() >= active[1]:
                with atomic(self.c):
                    self.abandon(active[0])
                group = "idle"
            if state != "new" or group != "idle" or a != nxt:
                return "spent or conflicting", None
            row = self.c.execute(
                "SELECT j,pk FROM pool WHERE state='free' ORDER BY j LIMIT 1"
            ).fetchone()
            if row is None:
                self.counts["busy"] += 1
                busy = canon(m, b"BUSY", self.e)
                tag = (
                    signed(self.signkeys[1], label("BUSY") + busy)
                    if self.mode == "S"
                    else mac(A, busy, "BUSY", 16)
                )
                return "busy", tag
            j, pk = row
            nr = secrets.token_bytes(16)
            oh = offer_hash(m, self.e, j, nr, pk)
            path = (
                (
                    signed(
                        self.signkeys[1], label("SIGNED-OFFER") + canon(self.rid, w, oh)
                    ),
                )
                if self.mode in ("P", "S")
                else proof(self.layers, j)
            )
            m1 = M1(
                self.rid,
                self.e,
                w,
                j,
                nr,
                pk,
                path,
                b"" if self.mode == "S" else mac(A, oh, "OFFER", 16),
            )
            with atomic(self.c):
                check(
                    self.c.execute(
                        "UPDATE pool SET state='reserved' WHERE j=? AND state='free'",
                        (j,),
                    ).rowcount
                    == 1,
                    "reservation raced",
                )
                self.c.execute(
                    "UPDATE rec SET state='offered',j=?,m0=?,m1=?,expiry=? WHERE pid=?",
                    (j, m.wire(), m1.wire(), time.time() + 120, m.pid),
                )
                self.c.execute(
                    "UPDATE grp SET status='offered',next=next+1 WHERE g=?", (g,)
                )
                start = clock()
            self.timing["offer_commit_ms"] = elapsed(start)
            self.counts["alloc"] += 1
            if hook:
                hook("after_reservation")
            return "offered", m1

    def finish(self, m, hook=None):
        with self.lock:
            row = self.c.execute(
                "SELECT g,A,state,j,m0,m1,m2h,m3,expiry FROM rec WHERE pid=?", (m.pid,)
            ).fetchone()
            if row is None:
                return "unknown", None, None
            g, A, state, j, m0raw, m1raw, old, reply, expiry = row
            wire = m.wire()
            if state == "done" and h(wire) == old:
                return "cached", decode(3, reply, self.mode, self.B), None
            if state != "offered":
                return "not active", None, None
            if time.time() >= expiry:
                with atomic(self.c):
                    self.abandon(m.pid)
                return "expired", None, None
            m0, m1 = (
                decode(0, m0raw, self.mode, self.B),
                decode(1, m1raw, self.mode, self.B),
            )
            t = th2(m0, m1, m.pid, m.nv, m.ct)
            if self.mode == "S":
                try:
                    verify(A, label("BASE-S-M2") + t, m.pre)
                except ValueError:
                    return "bad preauth", None, None
            elif not hmac.compare_digest(mac(A, t, "PREAUTH"), m.pre):
                return "bad preauth", None, None
            sk = self.c.execute(
                "SELECT sk FROM pool WHERE j=? AND state='reserved'", (j,)
            ).fetchone()
            check(sk and sk[0], "lost reservation")
            start = clock()
            z = bytes(kem.decaps(sk[0], m.ct))
            self.timing["decap_ms"] = elapsed(start)
            self.counts["decap"] += 1
            if hook:
                hook("during_M2")
            k = mixed(A, z, t, self.mode)
            tag = mac(mac(k, t, "CONF-V"), t + m.pre, "FIN-V")
            if not hmac.compare_digest(tag, m.finish):
                with atomic(self.c):
                    self.abandon(m.pid)
                return "bad confirmation", None, None
            m3, key = final_keys(k, m0, m1, m)
            self.timing.update(wrap_ms=0.0, app_insert_ms=0.0, report_insert_ms=0.0)
            if self.mode != "A":
                start = clock()
                sealed = seal(self.wrap, m3.sid, key)
                self.timing["wrap_ms"] = elapsed(start)
                token = secrets.token_bytes(16)
            begin = clock()
            with atomic(self.c):
                self.c.execute("UPDATE pool SET state='spent',sk=NULL WHERE j=?", (j,))
                self.c.execute(
                    "UPDATE rec SET state='done',m2h=?,m3=? WHERE pid=?",
                    (h(wire), m3.wire(), m.pid),
                )
                self.c.execute("UPDATE grp SET status='done' WHERE g=?", (g,))
                if self.mode != "A":
                    start = clock()
                    self.c.execute("INSERT INTO app VALUES(?,?,?)", (m3.sid, g, sealed))
                    self.timing["app_insert_ms"] = elapsed(start)
                    if hook:
                        hook("mid_transaction")
                    start = clock()
                    self.c.execute(
                        "INSERT INTO queue VALUES(?,?,?,0)", (g, m3.sid, token)
                    )
                    self.timing["report_insert_ms"] = elapsed(start)
                start = clock()
            self.timing["completion_commit_ms"] = elapsed(start)
            self.timing["completion_transaction_ms"] = elapsed(begin)
            if hook:
                hook("after_completion")
            return "complete", m3, key

    def restored(self, sid):
        row = self.c.execute("SELECT sealed FROM app WHERE sid=?", (sid,)).fetchone()
        check(row is not None, "missing app key")
        return unseal(self.wrap, sid, row[0])

    def close(self):
        self.c.close()


def session(v, r, d, w, link=None):
    times = {}
    sizes = []
    begin = clock()

    def deliver(i, m, start):
        wire = m.wire()
        local = elapsed(start)
        sizes.append(len(wire))
        if link is not None:
            wire = link.transfer(i, wire)
        decode_start = clock()
        obj = decode(i, wire, r.mode, r.B)
        times[STAGES[i]] = local + elapsed(decode_start)
        return obj

    start = clock()
    ctx = v.start(r.rid, w)
    m0 = deliver(0, ctx["m0"], start)
    start = clock()
    with r.lock:
        status, m1 = r.offer(m0)
        oc = r.timing.get("offer_commit_ms", 0.0)
    check(status == "offered", status)
    m1 = deliver(1, m1, start)
    start = clock()
    m2 = deliver(2, v.send(ctx, m1, d), start)
    start = clock()
    with r.lock:
        status, m3, rsu_key = r.finish(m2)
        detail = r.timing.copy()
    check(status == "complete", status)
    m3 = deliver(3, m3, start)
    start = clock()
    vkey, advance = v.accept(m3)
    times[STAGES[4]] = elapsed(start)
    wall = elapsed(begin)
    check(advance and hmac.compare_digest(vkey, rsu_key), "endpoint agreement")
    times.update(detail, offer_commit_ms=oc)
    times.update(
        vehicle_ms=sum(times[STAGES[i]] for i in (0, 2, 4)),
        rsu_ms=sum(times[STAGES[i]] for i in (1, 3)),
    )
    return dict(
        **times,
        local_ms=times["vehicle_ms"] + times["rsu_ms"],
        elapsed_ms=wall,
        **{"M" + str(i): n for i, n in enumerate(sizes)},
        warm_bytes=sum(sizes),
        cold_bytes=sum(sizes)
        + d.cold()
        + (len(v.id.cert.wire()) if r.mode == "S" else 0),
        completed=True,
    )


@contextmanager
def pair(path, B=8, mode="C", rid=RID, ca=None, ident=None):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    ca = ca or keypair(dsa)
    ident = ident or VehicleIdentity.fresh(ca[1] if mode == "S" else None)
    v = Vehicle(path / "vehicle.db", ident, ca[0], mode)
    r = None
    try:
        r = Target(path / "target.db", rid, B, mode, ca, secrets.token_bytes(32))
        d = v.descriptor(r.d, rid)
        yield v, r, d
    finally:
        v.close()
        if r:
            r.close()


# Supplemental measurement entry point

DB_FILES = ("target.db", "target.db-wal", "vehicle.db", "vehicle.db-wal")


def checkpoint(vehicle, target):
    for connection in (target.c, vehicle.c):
        status = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if status != (0, 0, 0):
            raise RuntimeError(f"Could not truncate the WAL at the measurement boundary: {status}")


def footprint(directory):
    """Both apparent file length and 512-byte blocks allocated by the filesystem."""
    snapshot = {}
    for name in DB_FILES:
        try:
            info = (directory / name).stat()
        except FileNotFoundError:
            if not name.endswith("-wal"):
                raise
            snapshot[name] = (0, 0)
        else:
            snapshot[name] = (info.st_size, 512 * info.st_blocks)
    return snapshot


def allocated(snapshot):
    return sum(block_bytes for length, block_bytes in snapshot.values())


def measure_storage(vehicle, target, descriptor, directory, seed, mode, args):
    rows = []
    for trial in range(-args.warmup, args.sessions):
        window = 10_000 * seed + trial
        group = target.provision(vehicle, window, q=1)
        if trial < 0:
            session(vehicle, target, descriptor, window)
            continue
        checkpoint(vehicle, target)
        before = footprint(directory)
        handover = session(vehicle, target, descriptor, window)
        live = footprint(directory)
        checkpoint(vehicle, target)
        retained = footprint(directory)
        # Read the actual stored BLOBs for this committed group. The logical
        # metric excludes SQLite headers, indexes and the integer ack flag,
        # matching the previously published configuration-B measurement.
        records = target.c.execute("""
            SELECT length(a.sid) + length(a.g) + length(a.sealed),
                   length(q.g) + length(q.sid) + length(q.token), length(r.m3),
                   r.m3
              FROM app AS a
              JOIN queue AS q ON q.g = a.g AND q.sid = a.sid
              JOIN rec AS r ON r.g = a.g AND r.state = 'done'
             WHERE a.g = ? AND q.acked = 0
        """, (group,)).fetchall()
        if not handover["completed"] or len(records) != 1:
            raise RuntimeError("Expected one committed application, report and completed record.")
        app, report, cached, reply = records[0]
        if vehicle.row()[2] != reply or cached != handover["M3"]:
            raise RuntimeError("The target's cached reply differs from the vehicle's accepted reply.")
        row = dict(seed=seed, mode=mode, trial=trial, application_B=app, report_B=report,
                   cached_M3_B=cached, live_growth_B=allocated(live) - allocated(before),
                   retained_growth_B=allocated(retained) - allocated(before))
        for stage, snapshot in (("before", before), ("live", live), ("retained", retained)):
            for name, (length, blocks) in snapshot.items():
                key = name.replace(".", "_").replace("-", "_")
                row[f"{stage}_{key}_length_B"] = length
                row[f"{stage}_{key}_allocated_B"] = blocks
        rows.append(row)
    return rows


def provision_payload(vehicle, candidates, attempts):
    """Canonical sender-side record construction, with an enrolled vehicle.

    This is the paper's C envelope, applied to each mode's native material().
    A group handle, window, attempt list and expiry are encoded for each target.
    In S, the native authorization field is the vehicle's certified public key.
    The fixed-width public key is repeated per record in this encoding.
    No certificate is issued, sent or validated inside this timing boundary.
    """
    start = time.perf_counter_ns()
    messages = []
    for index in range(candidates):
        rid = u64(index)
        pairs = tuple(vehicle.material(rid, 10, 0, attempt) for attempt in range(attempts))
        messages.append(canon(secrets.token_bytes(16), 10, pairs, 11))
    duration = (time.perf_counter_ns() - start) / 1e6
    return duration, sum(map(len, messages))


def measure_provisioning(vehicle, target, seed, mode, repeats):
    if mode == "S":
        certify_check(vehicle.id.cert, target.ca, vehicle.id.cert.subject)
    grid = list(itertools.product(LEVELS, repeat=2))
    for m, q in grid:
        provision_payload(vehicle, m, q)
    rng = random.Random(seed)
    rows = []
    for repeat in range(repeats):
        rng.shuffle(grid)
        for m, q in grid:
            duration, size = provision_payload(vehicle, m, q)
            rows.append(dict(seed=seed, mode=mode, repeat=repeat, candidates=m, attempts=q,
                             construction_ms=duration, payload_B=size))
    return rows


def host_info(directory):
    with Path("/proc/cpuinfo").open() as stream:
        cpu = next((line.partition(":")[2].strip() for line in stream
                    if line.split(":", 1)[0].strip() in ("model name", "Hardware")), platform.machine())
    cpu = re.sub(r"\((?:R|TM)\)", "", cpu, flags=re.IGNORECASE)
    cpu = re.sub(r"\bINTEL\b", "Intel", cpu)
    cpu = re.sub(r"\bXEON\b", "Xeon", cpu)
    cpu = re.sub(r"\bPLATINUM\b", "Platinum", cpu)
    os_name = platform.freedesktop_os_release().get("PRETTY_NAME", platform.system())
    try:
        fs = subprocess.run(["findmnt", "--first-only", "-n", "-o", "FSTYPE", "--target", str(directory)],
                            capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        fs = "filesystem type unavailable"
    return dict(cpu=cpu, os=os_name, kernel=platform.release(), architecture=platform.machine(),
                filesystem=fs, sqlite=sqlite3.sqlite_version, python=platform.python_version(),
                packages={p: importlib.metadata.version(p)
                          for p in ("pqcrypto", "pycryptodome", "cryptography")})


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def summarize(storage, provisioning, args):
    summary = {}
    grid_rows = []
    for mode in MODES:
        sessions = [r for r in storage if r["mode"] == mode]
        logical = {(r["application_B"], r["report_B"], r["cached_M3_B"]) for r in sessions}
        if len(sessions) != args.seeds * args.sessions or len(logical) != 1:
            raise RuntimeError(f"{mode}: missing sessions or variable logical field sizes")
        this_grid = []
        for m, q in itertools.product(LEVELS, repeat=2):
            samples = [r for r in provisioning if (r["mode"], r["candidates"], r["attempts"]) == (mode, m, q)]
            sizes = {r["payload_B"] for r in samples}
            if len(samples) != args.seeds * args.provision_repeats or len(sizes) != 1:
                raise RuntimeError(f"{mode}, m={m}, q={q}: incomplete or inconsistent grid cell")
            cell = dict(mode=mode, candidates=m, attempts=q, samples=len(samples),
                        mean_ms=statistics.fmean(r["construction_ms"] for r in samples),
                        payload_B=sizes.pop())
            this_grid.append(cell)
        times = [c["mean_ms"] for c in this_grid]
        sizes = [c["payload_B"] for c in this_grid]
        summary[mode] = dict(completed=len(sessions), logical_bytes=list(logical.pop()),
                             live_growth_B=statistics.fmean(r["live_growth_B"] for r in sessions),
                             retained_growth_B=statistics.fmean(r["retained_growth_B"] for r in sessions),
                             provisioning_cell_mean_ms_range=[min(times), max(times)],
                             provisioning_payload_B_range=[min(sizes), max(sizes)])
        grid_rows.extend(this_grid)
    return summary, grid_rows


def tex_escape(value):
    replacements = {"\\": r"\textbackslash{}", "&": r"\&", "%": r"\%", "$": r"\$",
                    "#": r"\#", "_": r"\_", "{": r"\{", "}": r"\}", "~": r"\textasciitilde{}",
                    "^": r"\textasciicircum{}"}
    return "".join(replacements.get(c, c) for c in str(value))


def tex_results(summary, host, args):
    fields, disk, prep = [], [], []
    for mode in MODES:
        s = summary[mode]
        fields.append(" / ".join(map(str, s["logical_bytes"])))
        disk.append(f'{s["live_growth_B"]:,.0f} / {s["retained_growth_B"]:,.0f}')
        low, high = s["provisioning_cell_mean_ms_range"]
        small, large = s["provisioning_payload_B_range"]
        prep.append(f"{low:.3f}--{high:.3f} / {small:,}--{large:,}")
    lines = [
        "% Generated by measure_remaining.py. Place next to evaluation.tex in Overleaf.",
        r"\def\MobiSupplementHost{" + tex_escape(f'{host["cpu"]}, {host["os"]}, {host["filesystem"]}, SQLite {host["sqlite"]}') + "}",
        r"\def\MobiSupplementN{" + f"{args.seeds * args.sessions:,}" + "}",
        r"\def\MobiSupplementCellN{" + f"{args.seeds * args.provision_repeats:,}" + "}",
        r"\def\MobiSupplementRows{%",
    ]
    for label_text, values in (
        (r"Logical bytes, app / report / cached $M_3$", fields),
        ("DB+WAL growth, live / retained (B/session)", disk),
        ("Provisioning, mean ms / payload bytes", prep),
    ):
        lines.append(" & ".join([label_text, *values]) + r" \\")
    lines.append("}")
    return "\n".join(lines) + "\n"


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def run(args):
    import zipfile
    args.out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    out = Path(tempfile.mkdtemp(prefix=stamp + "-", dir=args.out.resolve()))
    host = host_info(out)
    print(f"Audit directory: {out}", flush=True)
    print(f'{host["cpu"]}, {host["os"]}, {host["filesystem"]}, SQLite {host["sqlite"]}', flush=True)
    storage, provisioning = [], []
    environment = dict(
        host=host, started_utc=stamp, script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        native_source_sha256=SOURCE_SHA256, pool_size=1024, modes=MODES,
        seeds=list(range(2601, 2601 + args.seeds)), warmup_handovers_per_seed=args.warmup,
        measured_handovers_per_seed=args.sessions, grid_levels=LEVELS,
        repeats_per_seed_and_cell=args.provision_repeats,
        physical_boundary="Linux allocated blocks times 512 for target.db, vehicle.db and both WALs. "
                          "Before: after provisioning and TRUNCATE checkpoint. Live: after M3 acceptance, "
                          "before another checkpoint. Retained: after the next TRUNCATE checkpoint. "
                          "SHM excluded. Mean of signed differences from before; not cumulative I/O.",
        provisioning_boundary="Warm sender-side canonical record construction for one vehicle/window. "
                              "One group/window/attempt-list/expiry envelope per candidate. S serializes "
                              "the native 1952-byte public key per attempt. Enrollment, certificate "
                              "transmission/verification, network I/O and database installation excluded.",
    )
    write_json(out / "environment.json", environment)
    for seed in environment["seeds"]:
        modes = list(MODES)
        random.Random(seed).shuffle(modes)
        for mode in modes:
            # The audited databases are created on the output filesystem.
            with tempfile.TemporaryDirectory(dir=out) as temp:
                directory = Path(temp)
                with pair(directory, B=1024, mode=mode) as (vehicle, target, descriptor):
                    for connection in (vehicle.c, target.c):
                        check(connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal", "WAL required")
                        check(connection.execute("PRAGMA synchronous").fetchone()[0] == 2, "FULL required")
                    environment["sqlite_pragmas"] = {
                        name: target.c.execute("PRAGMA " + name).fetchone()[0]
                        for name in ("page_size", "journal_mode", "synchronous", "wal_autocheckpoint")}
                    provisioning.extend(measure_provisioning(vehicle, target, seed, mode, args.provision_repeats))
                    storage.extend(measure_storage(vehicle, target, descriptor, directory, seed, mode, args))
        print(f"Seed {seed}: C, P and S complete", flush=True)
    summary, cells = summarize(storage, provisioning, args)
    write_csv(out / "storage_sessions.csv", storage)
    write_csv(out / "provisioning_observations.csv", provisioning)
    write_csv(out / "provisioning_grid.csv", cells)
    write_json(out / "environment.json", environment)
    write_json(out / "summary.json", summary)
    tex = tex_results(summary, host, args)
    (out / "remaining_metrics.tex").write_text(tex, encoding="utf-8")
    files = sorted(p for p in out.iterdir() if p.is_file())
    manifest = out / "manifest.json"
    write_json(manifest, {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files})
    archive = out / "remaining_results.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        for path in [*files, manifest]:
            bundle.write(path, path.name)
    print("\n" + tex, flush=True)
    print(f"Overleaf override: {out / 'remaining_metrics.tex'}\nRaw results: {archive}", flush=True)


if __name__ == "__main__":
    run(cli)
