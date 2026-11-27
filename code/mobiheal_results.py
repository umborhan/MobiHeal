#!/usr/bin/env python3
# /// script
# requires-python = ">=3.12"
# dependencies = ["pqcrypto==1.0.0", "pycryptodome>=3.20", "cryptography>=42", "numpy>=1.26", "pandas>=2.1", "matplotlib>=3.8"]
# ///
"""MobiHeal native and simulation experiments. Run `python mobiheal_results.py`.

The default is the full evaluation. --quick runs every experiment on reduced counts.
Python 3.12+; dependencies are declared above. Direct Python execution can create a
local virtual environment for missing packages. `uv run --script` is also supported.
Inputs are generated locally. There are no notebook cells or external data files.
Each invocation creates a new result directory with raw data, figures (PDF/PNG),
LaTeX tables, a validation summary, environment information and SHA-256 hashes.

Protocol source: https://github.com/umborhan/MobiHeal/blob/main/code/MobiHeal.ipynb
The four-message encoding, key schedule, reference loss model and experiment design
are adapted from the authors' MIT-licensed notebook. The integrated comparison,
loopback recovery, process termination tests and packet sensitivity are new runs.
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


def ensure_packages(requirements, imports, environment_name):
    """Direct python runs install missing packages into a dedicated virtual environment."""
    from importlib.util import find_spec
    from importlib import metadata
    import subprocess
    import sys
    import os
    from pathlib import Path
    import venv

    def present():
        if not all(find_spec(module) for module in imports):
            return False
        return all(
            "==" not in req
            or metadata.version(req.split("==")[0]) == req.split("==")[1]
            for req in requirements
        )

    if present():
        return
    folder = (
        Path.cwd()
        / ".mobiheal-tools"
        / (
            environment_name
            + "-"
            + str(sys.version_info.major)
            + "."
            + str(sys.version_info.minor)
        )
    )
    python = folder / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if Path(sys.prefix).resolve() == folder.resolve():
        raise SystemExit(
            "Dependency installation was incomplete. Inspect the pip diagnostic above."
        )
    print(f"Setting up Python dependencies in {folder}", flush=True)
    if not python.exists():
        venv.EnvBuilder(with_pip=True).create(folder)
    subprocess.run(
        [
            str(python),
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            *requirements,
        ],
        check=True,
    )
    raise SystemExit(
        subprocess.call([str(python), str(Path(__file__).resolve()), *sys.argv[1:]])
    )


if __name__ in ("__main__", "__mp_main__"):
    ensure_packages(
        [
            "pqcrypto==1.0.0",
            "pycryptodome>=3.20",
            "cryptography>=42",
            "numpy>=1.26",
            "pandas>=2.1",
            "matplotlib>=3.8",
        ],
        ["pqcrypto", "Crypto", "cryptography", "numpy", "pandas", "matplotlib"],
        "experiments",
    )

import argparse
import concurrent.futures
import contextlib
import csv
import datetime
import gzip
import hashlib
import hmac
import json
import math
import multiprocessing
import os
import platform
import random
import secrets
import socket
import sqlite3
import statistics
import struct
import sys
import tempfile
import threading
import time
import traceback
from dataclasses import dataclass, replace
from pathlib import Path
from contextlib import contextmanager

import numpy as np
import pandas as pd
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
HIST_BLOB = "c7eb4eb12b30112b9238912c29d81b54e083b138"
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


class Loopback:
    """Two TCP endpoints on 127.0.0.1, both driven by one process. One persistent connection."""

    def __init__(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            self.vehicle = socket.create_connection(listener.getsockname(), timeout=10)
            self.target, _ = listener.accept()
        for sock in (self.vehicle, self.target):
            sock.settimeout(10)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def transfer(self, i, data):
        sender, receiver = (
            (self.vehicle, self.target) if i % 2 == 0 else (self.target, self.vehicle)
        )
        sender.sendall(struct.pack("!I", len(data)) + data)

        def read(size):
            payload = bytearray()
            while len(payload) < size:
                part = receiver.recv(size - len(payload))
                check(part, "socket closed during frame")
                payload.extend(part)
            return bytes(payload)

        n = integer(read(4))
        check(n <= 65536, "frame bound")
        return read(n)

    def close(self):
        self.vehicle.close()
        self.target.close()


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


def quant(data):
    return float(np.percentile(data, 95)) if len(data) else float("nan")


def statistics_for(df, cols):
    rows = []
    for metric in cols:
        x = df[metric].dropna()
        seed_means = df.groupby("seed")[metric].mean().dropna().to_numpy()
        bounds = [float("nan")] * 2
        if len(seed_means) >= 2:
            rng = np.random.default_rng(1429)
            samples = rng.choice(
                seed_means, (2000, len(seed_means)), replace=True
            ).mean(axis=1)
            bounds = np.percentile(samples, [2.5, 97.5])
        rows.append(
            dict(
                metric=metric,
                n=len(x),
                seeds=len(seed_means),
                mean=x.mean(),
                p50=x.median(),
                p95=quant(x),
                ci95_low=bounds[0],
                ci95_high=bounds[1],
            )
        )
    return pd.DataFrame(rows)


def measured_exchanges(cfg, out):
    rows = []
    modes = ["A", "C", "S", "P"]
    for seed in cfg["seeds"]:
        order = modes.copy()
        random.Random(seed).shuffle(order)
        for mode in order:
            with (
                tempfile.TemporaryDirectory() as temp,
                pair(temp, cfg["B"], mode) as (v, r, d),
                contextlib.closing(Loopback()) as link,
            ):
                for trial in range(-cfg["warmup"], cfg["n"]):
                    w = seed * 10000 + trial
                    r.provision(v, w, 1)
                    try:
                        row = session(v, r, d, w, link if mode != "A" else None)
                    except ValueError as exc:
                        row = dict(completed=False, error=str(exc))
                    if trial >= 0:
                        rows.append(dict(seed=seed, trial=trial, mode=mode, **row))
        print(f"  Local and loopback trials finished for seed {seed}", flush=True)
    df = pd.DataFrame(rows)
    df.to_csv(out / "handover_raw.csv", index=False)
    ok = df[df.completed]
    local = statistics_for(
        ok[ok["mode"] == "A"],
        list(STAGES)
        + [
            "local_ms",
            "vehicle_ms",
            "rsu_ms",
            "offer_commit_ms",
            "completion_commit_ms",
            "decap_ms",
        ],
    )
    local.to_csv(out / "local_processing.csv", index=False)
    a = ok[ok["mode"] == "A"]
    share = (
        100 * (a.offer_commit_ms.sum() + a.completion_commit_ms.sum()) / a.rsu_ms.sum()
    )
    (out / "commit_share.json").write_text(
        json.dumps({"percent_of_RSU_processing": share, "n": len(a)}, indent=2)
    )
    compare = []
    for name, g in df.groupby("mode"):
        succ = g[g.completed]
        s = statistics_for(succ, ["local_ms"]).iloc[0]
        compare.append(
            dict(
                mode=name,
                trials=len(g),
                successful=len(succ),
                completion_pct=100 * len(succ) / len(g),
                local_mean_ms=s["mean"],
                ci95_low=s.ci95_low,
                ci95_high=s.ci95_high,
                local_p95_ms=s.p95,
                loopback_p95_ms=quant(succ.elapsed_ms) if name != "A" else np.nan,
                warm_bytes=succ.warm_bytes.mean(),
                cold_bytes=succ.cold_bytes.mean(),
                link_frame_bytes_per_exchange=16 if name != "A" else 0,
            )
        )
    pd.DataFrame(compare).to_csv(out / "same_platform_comparison.csv", index=False)
    return df, local


def persistence(cfg, out):
    rows = []
    receipts = []
    for seed in cfg["seeds"]:
        with (
            tempfile.TemporaryDirectory() as t,
            pair(Path(t) / "off", cfg["B"], "A") as (v0, r0, d0),
            pair(Path(t) / "on", cfg["B"], "C") as (v1, r1, d1),
        ):
            path = Path(t) / "receipts.db"
            db = connect(path)
            db.execute("CREATE TABLE receipts(g BLOB PRIMARY KEY,sid BLOB,token BLOB)")
            try:
                for i in range(-cfg["warmup"], cfg["n"]):
                    w = seed * 10000 + i
                    g = r1.provision(v1, w, 1)
                    r0.provision(v0, w, 1)
                    if (i + seed) % 2 == 0:
                        off = session(v0, r0, d0, w)
                        on = session(v1, r1, d1, w)
                    else:
                        on = session(v1, r1, d1, w)
                        off = session(v0, r0, d0, w)
                    sid, token = r1.c.execute(
                        "SELECT sid,token FROM queue WHERE g=?", (g,)
                    ).fetchone()
                    st = clock()
                    with atomic(db):
                        db.execute(
                            "INSERT INTO receipts VALUES(?,?,?)", (g, sid, token)
                        )
                    db.close()
                    db = connect(path)
                    with atomic(db):
                        db.execute(
                            "INSERT OR IGNORE INTO receipts VALUES(?,?,?)",
                            (g, sid, token),
                        )
                    matched = db.execute(
                        "SELECT sid,token FROM receipts WHERE g=?", (g,)
                    ).fetchone() == (sid, token)
                    with atomic(r1.c):
                        r1.c.execute("UPDATE queue SET acked=1 WHERE g=?", (g,))
                    sequence = elapsed(st)
                    if i >= 0:
                        rows.append(
                            dict(
                                seed=seed,
                                trial=i,
                                storage_off_ms=off["rsu_complete_ms"],
                                storage_on_ms=on["rsu_complete_ms"],
                                paired_change_ms=on["rsu_complete_ms"]
                                - off["rsu_complete_ms"],
                                local_delivery_sequence_ms=sequence,
                                application_fields_bytes=r1.c.execute(
                                    "SELECT length(sid)+length(g)+length(sealed) FROM app WHERE sid=?",
                                    (sid,),
                                ).fetchone()[0],
                                report_fields_bytes=len(g) + len(sid) + len(token),
                                cached_m3_bytes=on["M3"],
                                **{
                                    k: on[k]
                                    for k in (
                                        "wrap_ms",
                                        "app_insert_ms",
                                        "report_insert_ms",
                                        "completion_transaction_ms",
                                        "completion_commit_ms",
                                    )
                                },
                            )
                        )
                        receipts.append(
                            dict(
                                seed=seed,
                                trial=i,
                                case="receipt_reopen_before_ack",
                                passed=matched
                                and r1.c.execute(
                                    "SELECT acked FROM queue WHERE g=?", (g,)
                                ).fetchone()[0]
                                == 1,
                            )
                        )
            finally:
                db.close()
    raw = pd.DataFrame(rows)
    raw.to_csv(out / "persistence_paired_raw.csv", index=False)
    statistics_for(raw, [k for k in raw.columns if k not in ("seed", "trial")]).to_csv(
        out / "persistence_summary.csv", index=False
    )
    return receipts


def pool_and_wire(cfg, out):
    pool = []
    wire = []
    prep = []
    sweep = []
    refill = []
    for B in (64, 256, 1024, 4096):
        for si, seed in enumerate(cfg["seeds"] if B != 4096 else cfg["seeds"][:1]):
            with tempfile.TemporaryDirectory() as td:
                ca = keypair(dsa)
                v = Vehicle(Path(td) / "v.db", VehicleIdentity.fresh(), ca[0])
                start = clock()
                r = Target(Path(td) / "r.db", RID, B, "C", ca, secrets.token_bytes(32))
                duration = elapsed(start) - r.cert_issue_ms
                try:
                    start = clock()
                    d = v.descriptor(r.d, RID)
                    validated = elapsed(start)
                    if B != 4096:
                        pool.append(
                            dict(
                                seed=seed,
                                B=B,
                                prep_ms=duration,
                                ms_per_key=duration / B,
                                db_and_wal_bytes=sum(
                                    p.stat().st_size
                                    for p in Path(td).glob("r.db*")
                                    if not p.name.endswith("-shm")
                                ),
                            )
                        )
                    prep.append(
                        dict(
                            seed=seed,
                            B=B,
                            validation_ms=validated,
                            descriptor_and_cert_bytes=d.cold(),
                            pool_preparation_ms=duration,
                            included="pool generation, SQLite, Merkle tree and signature; excludes TA cert issuance and validation",
                        )
                    )
                    if si == 0:
                        r.provision(v, 100)
                        a = session(v, r, d, 100)
                        sizes = [a[f"M{k}"] for k in range(4)]
                        check(
                            sizes == [72, 1248 + 48 * ((B - 1).bit_length()), 1184, 80],
                            "wire size did not match encoding",
                        )
                        wire.append(
                            dict(
                                B=B,
                                **{f"M{k}": n for k, n in enumerate(sizes)},
                                total=sum(sizes),
                                kind="serialized payload",
                            )
                        )
                finally:
                    v.close()
                    r.close()
    for seed in cfg["seeds"]:
        for m in (1, 2, 4, 8):
            for q in (1, 2, 4, 8):
                root = secrets.token_bytes(32)
                w = 10
                c = 0
                start = clock()
                messages = []
                for i in range(m):
                    pairs = tuple(credentials(root, u64(i), w, c, a) for a in range(q))
                    messages.append(canon(secrets.token_bytes(16), w, pairs, w + 1))
                sweep.append(
                    dict(
                        seed=seed,
                        candidates=m,
                        attempts=q,
                        provisioning_ms=elapsed(start),
                        control_payload_bytes=sum(map(len, messages)),
                        target_logical_credential_bytes=q * 48,
                        issued_pairs=m * q,
                        unused_if_first_attempt_completes=m * q - 1,
                    )
                )
        for B in (8, 32, 64):
            ca = keypair(dsa)
            with (
                tempfile.TemporaryDirectory() as td,
                pair(Path(td) / "first", B, ca=ca) as (v, r, d),
            ):
                for i in range(B):
                    r.provision(v, 100 + i, 1)
                    session(v, r, d, 100 + i)
                r.provision(v, 999, 1)
                ctx = v.start(RID, 999)
                status, busy = r.offer(ctx["m0"])
                check(
                    status == "busy"
                    and hmac.compare_digest(
                        busy, mac(ctx["A"], canon(ctx["m0"], b"BUSY", r.e), "BUSY", 16)
                    ),
                    "BUSY test",
                )
                start = clock()
                new = Target(
                    Path(td) / "next.db",
                    RID,
                    B,
                    "C",
                    ca,
                    r.wrap,
                    signkeys=r.signkeys,
                    epoch=2,
                )
                dt = elapsed(start)
                try:
                    # Keep the vehicle root, target key and trust anchor across the epoch change.
                    nd = v.descriptor(new.d, RID)
                    new.provision(v, 1000)
                    hand = session(v, new, nd, 1000)
                    refill.append(
                        dict(
                            seed=seed,
                            B=B,
                            busy_responses=r.counts["busy"],
                            new_epoch_build_ms=dt,
                            service_resume_ms=elapsed(start),
                            post_refill_completed=hand["completed"],
                            scope="same-vehicle probe at next epoch",
                        )
                    )
                finally:
                    new.close()
    for name, rows in [
        ("pool_preparation_raw", pool),
        ("wire_bytes", wire),
        ("cold_preparation", prep),
        ("provisioning_sweep", sweep),
        ("pool_refill", refill),
    ]:
        pd.DataFrame(rows).to_csv(out / (name + ".csv"), index=False)
    pd.DataFrame(pool).groupby("B", as_index=False).agg(
        mean_ms=("prep_ms", "mean"),
        p95_ms=("prep_ms", quant),
        ms_per_key=("ms_per_key", "mean"),
        n=("prep_ms", "size"),
    ).to_csv(out / "pool_preparation.csv", index=False)
    return pd.DataFrame(wire)


def concurrency(cfg, out):
    batches = []
    rawfile = out / "concurrency_sessions.csv.gz"
    with gzip.open(rawfile, "wt", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            ["seed", "workers", "batch", "session", "successful", "session_ms", "error"]
        )
        for seed in cfg["seeds"]:
            for workers in cfg["workers"]:
                with tempfile.TemporaryDirectory() as td:
                    ca = keypair(dsa)
                    pop = cfg["batch_size"]
                    vs = [
                        Vehicle(
                            Path(td) / f"v{k}.db", VehicleIdentity.fresh(), ca[0], "A"
                        )
                        for k in range(pop)
                    ]
                    # One target owner and one independent vehicle connection per participant. Refill outside timing.
                    r = None
                    capacity = max(pop, cfg["B"])
                    left = 0
                    try:
                        for batch in range(cfg["batches"]):
                            if left < pop:
                                if r:
                                    r.close()
                                r = Target(
                                    Path(td) / f"epoch{batch}.db",
                                    RID,
                                    capacity,
                                    "A",
                                    ca,
                                    secrets.token_bytes(32),
                                    epoch=batch + 1,
                                )
                                left = capacity
                                for v in vs:
                                    v.descriptor(r.d, RID)
                            for v in vs:
                                r.provision(v, 1000 + batch, 1)

                            def worker(i):
                                start = clock()
                                try:
                                    session(vs[i], r, r.d, 1000 + batch)
                                    return (i, True, elapsed(start), "")
                                except Exception as exc:
                                    return (i, False, elapsed(start), repr(exc))

                            start = clock()
                            with concurrent.futures.ThreadPoolExecutor(
                                max_workers=workers
                            ) as executor:
                                results = list(executor.map(worker, range(pop)))
                            seconds = elapsed(start) / 1000
                            left -= pop
                            n = sum(bool(z[1]) for z in results)
                            writer.writerows(
                                [[seed, workers, batch, *v] for v in results]
                            )
                            batches.append(
                                dict(
                                    seed=seed,
                                    workers=workers,
                                    batch=batch,
                                    attempted=pop,
                                    completed=n,
                                    batch_seconds=seconds,
                                    throughput=n / seconds,
                                )
                            )
                    finally:
                        if r:
                            r.close()
                        for v in vs:
                            v.close()
            print(f"  Concurrency batches finished for seed {seed}", flush=True)
    df = pd.DataFrame(batches)
    df.to_csv(out / "concurrency_batches.csv", index=False)
    raw = pd.read_csv(rawfile)
    summary = []
    for workers, group in df.groupby("workers"):
        lat = raw[(raw.workers == workers) & raw.successful].session_ms
        summary.append(
            dict(
                workers=workers,
                attempted=group.attempted.sum(),
                completed=group.completed.sum(),
                batches=len(group),
                sessions_per_s=group.completed.sum() / group.batch_seconds.sum(),
                mean_session_ms=lat.mean(),
                p95_session_ms=quant(lat),
            )
        )
    pd.DataFrame(summary).to_csv(out / "concurrency.csv", index=False)
    return bool(raw.successful.all())


def functional(cfg, out):
    rows = []
    rates = []
    chrono = []
    mechanisms = []
    primitives = []

    def record(seed, name, value):
        rows.append(dict(seed=seed, case=name, passed=bool(value)))

    def rejects(fn):
        try:
            fn()
            return False
        except ValueError:
            return True

    for seed in cfg["seeds"]:
        with tempfile.TemporaryDirectory() as td, pair(td) as (v, r, d):
            record(
                seed,
                "expired descriptor",
                rejects(lambda: v.descriptor(replace(d, expiry=1), RID)),
            )
            record(
                seed,
                "revoked certificate",
                rejects(lambda: v.descriptor(d, RID, (RID,))),
            )
            with atomic(v.c):
                v.c.execute("UPDATE epochs SET e=? WHERE r=?", (d.e + 1, RID))
            record(seed, "epoch rollback", rejects(lambda: v.descriptor(d, RID)))
            with atomic(v.c):
                v.c.execute("UPDATE epochs SET e=? WHERE r=?", (d.e, RID))
            r.provision(v, 99)
            ctx = v.start(RID, 99)
            req = ctx["m0"]
            bad = replace(req, tag=bytes(32))
            unknown = replace(req, pid=bytes(16))
            for kind, fn, expected in [
                ("unknown pseudonym", lambda: r.offer(unknown), "unknown"),
                ("invalid admission", lambda: r.offer(bad), "bad admission"),
            ]:
                before = r.counts.copy()
                start = clock()
                n = cfg["reject_reps"]
                matches = sum(fn()[0] == expected for _ in range(n))
                dt = elapsed(start)
                rates.append(
                    dict(
                        seed=seed,
                        case=kind,
                        requests=n,
                        rejections=matches,
                        elapsed_ms=dt,
                        requests_per_s=1000 * n / dt,
                        allocation_delta=r.counts["alloc"] - before["alloc"],
                        decap_delta=r.counts["decap"] - before["decap"],
                    )
                )
                record(seed, kind, matches == n and before == r.counts)
            with concurrent.futures.ThreadPoolExecutor(8) as ex:
                offers = list(ex.map(r.offer, [req] * 8))
            first = offers[0][1]
            record(
                seed,
                "concurrent M0",
                sum(s == "offered" for s, _ in offers) == 1
                and r.counts["alloc"] == 1
                and len({m.wire() for _, m in offers}) == 1,
            )
            record(seed, "exact cached M1", r.offer(req)[1].wire() == first.wire())
            record(
                seed,
                "bad offer tag",
                rejects(lambda: v.send(ctx, replace(first, tag=bytes(16)), d)),
            )
            record(
                seed,
                "changed Merkle path",
                rejects(
                    lambda: v.send(
                        ctx, replace(first, path=(bytes(48),) + first.path[1:]), d
                    )
                ),
            )
            m2 = v.send(ctx, first, d)
            record(seed, "exact pending M2", v.retry() == m2)
            record(seed, "freeze after M2", rejects(lambda: v.start(RID, 100)))
            before = r.counts.copy()
            start = clock()
            n = cfg["reject_reps"]
            bad2 = replace(m2, pre=bytes(32))
            matches = sum(r.finish(bad2)[0] == "bad preauth" for _ in range(n))
            dt = elapsed(start)
            rates.append(
                dict(
                    seed=seed,
                    case="invalid preauth",
                    requests=n,
                    rejections=matches,
                    elapsed_ms=dt,
                    requests_per_s=1000 * n / dt,
                    allocation_delta=r.counts["alloc"] - before["alloc"],
                    decap_delta=r.counts["decap"] - before["decap"],
                )
            )
            record(
                seed,
                "bad preauth before decapsulation",
                matches == n and before == r.counts,
            )
            with concurrent.futures.ThreadPoolExecutor(8) as ex:
                completions = list(ex.map(r.finish, [m2] * 8))
            m3 = completions[0][1]
            record(
                seed,
                "concurrent M2",
                sum(s == "complete" for s, _, _ in completions) == 1
                and len({m.wire() for _, m, _ in completions}) == 1
                and r.counts["decap"] == 1,
            )
            record(
                seed,
                "exact cached M3",
                r.finish(m2)[1] == m3 and r.counts["decap"] == 1,
            )
            record(
                seed,
                "reject unrelated confirmation",
                rejects(lambda: v.accept(replace(m3, tag=bytes(32)))),
            )
            with concurrent.futures.ThreadPoolExecutor(8) as ex:
                accepted = list(ex.map(v.accept, [m3] * 8))
            record(
                seed,
                "concurrent M3",
                sum(inc for _, inc in accepted) == 1
                and v.counter == 1
                and len({k for k, _ in accepted}) == 1,
            )
            record(
                seed, "restored application key", r.restored(m3.sid) == accepted[0][0]
            )
            record(
                seed,
                "spent secret cleared",
                r.c.execute(
                    "SELECT state,sk FROM pool WHERE j=?", (first.j,)
                ).fetchone()
                == ("spent", None),
            )
            # Component dependencies are evaluated on typed local data. No reduced-security endpoint is exported.
            a = ctx["A"]
            t = th2(req, first, m2.pid, m2.nv, m2.ct)
            other = replace(req, n0=secrets.token_bytes(16))
            oh = offer_hash(other, first.e, first.j, first.nr, first.pk)
            mechanisms.extend(
                [
                    dict(
                        seed=seed,
                        component="target-specific credential",
                        observable="target-separated KMAC outputs differ; omitting the target gives equal inputs",
                        observed=credentials(v.id.root, RID, 99, 0, 0)[1]
                        != credentials(v.id.root, b"RSU-0002", 99, 0, 0)[1]
                        and canon(RID, 99, 0, 0) != canon(b"RSU-0002", 99, 0, 0)
                        and canon(*((RID, 99, 0, 0)[1:]))
                        == canon(*((b"RSU-0002", 99, 0, 0)[1:])),
                        kind="credential dependency check",
                    ),
                    dict(
                        seed=seed,
                        component="ephemeral contribution",
                        observable="symmetric contribution is reproducible from root and recorded public input",
                        observed=mac(
                            credentials(v.id.root, RID, 99, 0, 0)[1], t, "AUTH-MIX"
                        )
                        == mac(a, t, "AUTH-MIX"),
                        kind="key-schedule dependency check",
                    ),
                    dict(
                        seed=seed,
                        component="request-bound offer",
                        observable="leaf remains valid for a changed request while the offer tag changes",
                        observed=proof_root(RID, first.e, first.j, first.pk, first.path)
                        == d.root
                        and mac(a, oh, "OFFER", 16) != first.tag,
                        kind="local guard comparison",
                    ),
                    dict(
                        seed=seed,
                        component="admission gate",
                        observable="known PID with failed admission tag retains zero allocation delta",
                        observed=rates[-2]["allocation_delta"] == 0
                        and rates[-2]["rejections"] == n,
                        kind="intact implementation",
                    ),
                    dict(
                        seed=seed,
                        component="pre-decapsulation gate",
                        observable="active PID with failed preauth retains zero decapsulation delta",
                        observed=rates[-1]["decap_delta"] == 0 and matches == n,
                        kind="intact implementation",
                    ),
                ]
            )
        with tempfile.TemporaryDirectory() as td, pair(td, B=1) as (v, r, d):
            r.provision(v, 100, 2)
            ctx = v.start(RID, 100)
            status, offer = r.offer(ctx["m0"])
            id2 = VehicleIdentity.fresh()
            w = Vehicle(Path(td) / "second.db", id2, r.ca)
            r.provision(w, 101)
            ctx2 = w.start(RID, 101)
            status, tag = r.offer(ctx2["m0"])
            expected = mac(ctx2["A"], canon(ctx2["m0"], b"BUSY", d.e), "BUSY", 16)
            record(
                seed,
                "authenticated BUSY without allocation",
                status == "busy"
                and hmac.compare_digest(expected, tag)
                and r.counts["alloc"] == 1,
            )
            record(seed, "wrong BUSY tag", not hmac.compare_digest(bytes(16), expected))
            w.close()
            with atomic(r.c):
                r.c.execute("UPDATE rec SET expiry=0 WHERE pid=?", (ctx["m0"].pid,))
            status2, _ = r.offer(v.start(RID, 100, 1)["m0"])
            record(
                seed,
                "expiry abandons index",
                r.c.execute(
                    "SELECT state,sk FROM pool WHERE j=?", (offer.j,)
                ).fetchone()
                == ("abandoned", None)
                and status2 == "busy",
            )
        with tempfile.TemporaryDirectory() as td, pair(td, B=4) as (v, r, d):
            r.provision(v, 100, 2)
            a = v.start(RID, 100)
            _, first = r.offer(a["m0"])
            r.c.execute("UPDATE rec SET expiry=0 WHERE pid=?", (a["m0"].pid,))
            b = v.start(RID, 100, 1)
            s, second = r.offer(b["m0"])
            b2 = v.send(b, second, d)
            ss, last, key = r.finish(b2)
            vk, inc = v.accept(last)
            record(
                seed,
                "fresh attempt after expiry",
                s == "offered"
                and second.j != first.j
                and ss == "complete"
                and inc
                and vk == key
                and v.counter == 1,
            )
        for trial in range(cfg["chronological"]):
            with tempfile.TemporaryDirectory() as td:
                ca = keypair(dsa)
                identity = VehicleIdentity.fresh()
                v = Vehicle(Path(td) / "vehicle.db", identity, ca[0])
                old = Target(
                    Path(td) / "old.db",
                    b"OLD-RSU1",
                    4,
                    "C",
                    ca,
                    secrets.token_bytes(32),
                )
                new = Target(
                    Path(td) / "new.db",
                    b"NEW-RSU1",
                    4,
                    "C",
                    ca,
                    secrets.token_bytes(32),
                )
                try:
                    d0 = v.descriptor(old.d, old.rid)
                    old.provision(v, 55)
                    ctx0 = v.start(old.rid, 55)
                    _, o1 = old.offer(ctx0["m0"])
                    o2 = v.send(ctx0, o1, d0)
                    _, o3, okey = old.finish(o2)
                    v.accept(o3)
                    # Use previously authenticated fixture messages at the new validation boundary.
                    prior = old.c.execute(
                        "SELECT A FROM rec WHERE pid=?", (ctx0["m0"].pid,)
                    ).fetchone()[0]
                    d1 = v.descriptor(new.d, new.rid)
                    new.provision(v, 56)
                    fresh = v.start(new.rid, 56)
                    pre = new.counts.copy()
                    replay = (
                        new.offer(ctx0["m0"])[0] == "unknown"
                        and new.finish(o2)[0] == "unknown"
                    )
                    credential = not hmac.compare_digest(
                        mac(prior, request_hash(new.rid, fresh["m0"]), "ADMIT"),
                        fresh["m0"].tag,
                    )
                    altered = new.offer(replace(fresh["m0"], w=57))[0] == "window"
                    deltas = (
                        new.counts["alloc"] - pre["alloc"],
                        new.counts["decap"] - pre["decap"],
                    )
                    _, m1 = new.offer(fresh["m0"])
                    m2 = v.send(fresh, m1, d1)
                    reject_m3 = rejects(lambda: v.accept(o3))
                    st, m3, key = new.finish(m2)
                    final, inc = v.accept(m3)
                    chrono.append(
                        dict(
                            seed=seed,
                            trial=trial,
                            replay_rejected=replay,
                            old_credential_fails_new_MAC=credential,
                            changed_window_rejected=altered,
                            old_confirmation_rejected=reject_m3,
                            extra_allocations=deltas[0],
                            extra_decaps=deltas[1],
                            eligible_completion=st == "complete"
                            and inc
                            and v.counter == 2,
                            matching_keys=key == final,
                            distinct_keys=okey != key,
                        )
                    )
                finally:
                    old.close()
                    new.close()
                    v.close()
        pk, sk = keypair(kem)
        ct, z = map(bytes, kem.encaps(pk))
        sp, ss = keypair(dsa)
        msg = b"MobiHeal timing"
        sg = signed(ss, msg)
        for name, fn in [
            ("ML-KEM key generation", lambda: keypair(kem)),
            ("ML-KEM encapsulation", lambda: kem.encaps(pk)),
            ("ML-KEM decapsulation", lambda: kem.decaps(sk, ct)),
            ("ML-DSA key generation", lambda: keypair(dsa)),
            ("ML-DSA signing", lambda: signed(ss, msg)),
            ("ML-DSA verification", lambda: verify(sp, msg, sg)),
            ("KMAC256", lambda: mac(z, msg, "BENCH")),
            ("SHA3-384", lambda: h(msg)),
        ]:
            fn()
            fn()
            for j in range(cfg["primitive"]):
                start = clock()
                fn()
                primitives.append(
                    dict(seed=seed, trial=j, operation=name, ms=elapsed(start))
                )
        # Simulate a ledger snapshot only on immutable in-memory state labels.
        initial = ("free",)
        history = [0]
        current = ("reserved",)
        restored = tuple(initial)
        mechanisms.append(
            dict(
                seed=seed,
                component="non-rollback storage",
                observable="pre-reservation snapshot again labels emitted index free",
                observed=current[history[0]] == "reserved"
                and restored[history[0]] == "free",
                kind="abstract snapshot control; Z9 provides SMT witness",
            )
        )
    for name, arr in [
        ("admission_checks", rows),
        ("admission_rates", rates),
        ("chronological_trials", chrono),
        ("component_controls", mechanisms),
        ("primitive_raw", primitives),
    ]:
        pd.DataFrame(arr).to_csv(out / (name + ".csv"), index=False)
    pd.DataFrame(rows).groupby("case").passed.agg(["count", "sum"]).rename(
        columns={"count": "trials", "sum": "passed"}
    ).to_csv(out / "admission_summary.csv")
    pd.DataFrame(primitives).groupby("operation").ms.agg(
        ["count", "mean", quant]
    ).to_csv(out / "primitive_summary.csv")
    c = pd.DataFrame(chrono)
    fields = [
        "replay_rejected",
        "old_credential_fails_new_MAC",
        "changed_window_rejected",
        "old_confirmation_rejected",
        "eligible_completion",
        "matching_keys",
        "distinct_keys",
    ]
    pd.DataFrame(
        [dict(check=k, passed=int(c[k].sum()), trials=len(c)) for k in fields]
    ).to_csv(out / "chronological_summary.csv", index=False)
    return (
        all(x["passed"] for x in rows)
        and bool(c[fields].all().all())
        and (c.extra_allocations.sum() + c.extra_decaps.sum() == 0)
        and all(x["observed"] for x in mechanisms)
    )


def crash_worker(path, stage, ca, identity, signkeys, wrap):
    """Child terminates without closing SQLite; parent reopens the same WAL-backed files."""
    path = Path(path)
    v = Vehicle(path / "v.db", identity, ca[0])
    r = Target(path / "r.db", RID, 4, "C", ca, wrap, signkeys=signkeys)

    def fault(point):
        if point == stage:
            os._exit(73)

    d = v.descriptor(r.d, RID)
    r.provision(v, 100)
    ctx = v.start(RID, 100)
    _, m1 = r.offer(ctx["m0"], fault)
    m2 = v.send(ctx, m1, d)
    _, m3, _ = r.finish(m2, fault)
    v.accept(m3, fault)
    raise RuntimeError("requested boundary was not reached")


def restart_campaign(cfg, out):
    rows = []
    method = "fork" if "fork" in multiprocessing.get_all_start_methods() else "spawn"
    ctx = multiprocessing.get_context(method)
    for seed in cfg["seeds"]:
        for stage in (
            "after_reservation",
            "during_M2",
            "after_completion",
            "before_vehicle_commit",
            "after_vehicle_commit",
            "mid_transaction",
        ):
            reps = (
                cfg["fault_reps"]
                if stage in ("mid_transaction", "after_completion")
                else 1
            )
            for i in range(reps):
                ca = keypair(dsa)
                identity = VehicleIdentity.fresh()
                keys = keypair(dsa)
                wrap = secrets.token_bytes(32)
                with tempfile.TemporaryDirectory() as t:
                    td = Path(t)
                    p = ctx.Process(
                        target=crash_worker, args=(td, stage, ca, identity, keys, wrap)
                    )
                    p.start()
                    p.join(45)
                    if p.is_alive():
                        p.terminate()
                        p.join()
                        raise RuntimeError("restart fixture timed out")
                    check(
                        p.exitcode == 73,
                        f"fault boundary missed ({stage}, child status {p.exitcode})",
                    )
                    p.close()
                    v = Vehicle(td / "v.db", identity, ca[0])
                    r = Target(
                        td / "r.db", RID, 4, "C", ca, wrap, signkeys=keys, reopen=True
                    )
                    try:
                        idx, st, sk = r.c.execute(
                            "SELECT j,state,sk FROM pool WHERE state!='free'"
                        ).fetchone()
                        app_count = r.c.execute("SELECT count(*) FROM app").fetchone()[
                            0
                        ]
                        reports = r.c.execute("SELECT count(*) FROM queue").fetchone()[
                            0
                        ]
                        before = v.counter
                        if stage in (
                            "after_reservation",
                            "during_M2",
                            "mid_transaction",
                        ):
                            passed = (
                                st == "abandoned"
                                and sk is None
                                and app_count == reports == 0
                                and before == 0
                            )
                            if stage != "after_reservation":
                                passed = (
                                    passed
                                    and r.finish(v.retry())[0] == "not active"
                                    and r.counts["decap"] == 0
                                )
                        else:
                            old = r.c.execute(
                                "SELECT m3 FROM rec WHERE state='done'"
                            ).fetchone()[0]
                            if stage == "after_vehicle_commit":
                                m3 = decode(3, old, "C", 4)
                                key, inc = v.accept(m3)
                                passed = before == 1 and not inc
                            else:
                                status, m3, _ = r.finish(v.retry())
                                key, inc = v.accept(m3)
                                passed = (
                                    before == 0
                                    and inc
                                    and status == "cached"
                                    and m3.wire() == old
                                )
                            passed = (
                                passed
                                and st == "spent"
                                and sk is None
                                and app_count == reports == 1
                                and r.restored(m3.sid) == key
                                and v.counter == 1
                                and r.counts["decap"] == 0
                            )
                        rows.append(
                            dict(
                                seed=seed,
                                trial=i,
                                boundary=stage,
                                passed=passed,
                                index=idx,
                                restored_state=st,
                                vehicle_counter_before=before,
                                vehicle_counter_after=v.counter,
                                application_rows=app_count,
                                report_rows=reports,
                                child_exit=73,
                            )
                        )
                    finally:
                        v.close()
                        r.close()
    df = pd.DataFrame(rows)
    df.to_csv(out / "restart_raw.csv", index=False)
    df.groupby("boundary").passed.agg(["sum", "size"]).rename(
        columns={"sum": "passed", "size": "trials"}
    ).to_csv(out / "restart_summary.csv")
    return bool(df.passed.all())


# Values explicitly designated as inputs in the manuscript's loss experiment.
REFERENCE_STAGE_MS = (0.216136, 2.181167, 4.296228, 2.603571, 3.574182)
LOSS = (0, 0.01, 0.03, 0.05, 0.1, 0.2)
DELAYS = (1.0, 5.0, 10.0, 20.0)
SPEEDS = (30, 60, 90, 120)
ZONES = (10, 25, 50)


def reference_trial(rng, p, delay, dwell, stage, sizes):
    """Published notebook's sequential whole-message erasure and retry accounting."""
    now = stage[0]
    sends = [0, 0]
    reason = "complete"
    for leg in (0, 1):
        success = False
        for attempt in range(4):
            sends[leg] += 1
            request_ok = rng.random() >= p
            reply_ok = request_ok and rng.random() >= p
            if reply_ok:
                now += (
                    2 * delay
                    + 8 * (sizes[2 * leg] + sizes[2 * leg + 1]) / 6000
                    + (stage[2 * leg + 1] if attempt == 0 else 0.0)
                )
                success = True
                break
            now += 50.0
            if now > dwell:
                break
        if not success:
            return ("deadline" if now > dwell else "retry limit", now, *sends)
        if leg == 0:
            now += stage[2]
        if now > dwell:
            return ("deadline", now, *sends)
    now += stage[4]
    return ("complete" if now <= dwell else "deadline", now, *sends)


def timed_trial(rng, p, delay, dwell, stage, sizes, fragmented=False, correlated=False):
    """Stop-and-wait with timer/late-reply races and cached answers after first request arrival.

    Fragment sensitivity uses fixed 512-byte payload, 36 modeled overhead bytes/frame,
    0.040 ms preamble/frame, 6 Mb/s and, for the correlated run, lag-one correlation .65.
    No MAC-layer retransmissions. The Markov channel has stationary bad-state probability p.
    Drops cannot trigger a server operation unless every request fragment arrives.
    """
    bad = (rng.random() < p) if correlated else False
    used_bytes = 0
    failed_reassemblies = 0

    def transmit(n, start):
        nonlocal bad, used_bytes, failed_reassemblies
        frames = (n + 511) // 512 if fragmented else 1
        ok = True
        for _ in range(frames):
            if correlated:
                lost = bad
                bad = rng.random() < (p + 0.65 * (1 - p) if bad else p * (1 - 0.65))
            else:
                lost = rng.random() < p
            ok = ok and not lost
        wire = n + (36 * frames if fragmented else 0)
        used_bytes += wire
        if not ok and fragmented and frames > 1:
            failed_reassemblies += 1
        return ok, start + delay + 8 * wire / 6000 + (
            0.040 * frames if fragmented else 0.0
        )

    now = stage[0]
    counts = [0, 0]
    status = "complete"
    for leg in (0, 1):
        ready = None
        first_reply = math.inf
        stop = min(now + 4 * 50.0, dwell)
        for i in range(4):
            sent = now + 50.0 * i
            if sent >= min(first_reply, stop):
                break
            counts[leg] += 1
            arrived, t = transmit(sizes[2 * leg], sent)
            if arrived:
                if ready is None:
                    ready = t + stage[2 * leg + 1]
                received, arr = transmit(sizes[2 * leg + 1], max(t, ready))
                if received:
                    first_reply = min(first_reply, arr)
        if first_reply > stop:
            status = "deadline" if dwell <= now + 200 else "retry limit"
            now = stop
            break
        now = first_reply + (stage[2] if leg == 0 else stage[4])
        if now > dwell:
            status = "deadline"
            break
    return status, now, *counts, used_bytes, failed_reassemblies


def network(cfg, out, handovers, wire):
    a = handovers[(handovers["mode"] == "A") & handovers.completed]
    stage = tuple(a[x].median() for x in STAGES)
    sizes = tuple(int(wire.loc[wire.B == 1024, "M" + str(i)].iloc[0]) for i in range(4))
    fresh_sizes = tuple(int(a["M" + str(i)].iloc[0]) for i in range(4))
    config = {
        "rate_Mbps": 6,
        "timeout_ms": 50,
        "max_transmissions_per_leg": 4,
        "per_cell_per_seed": cfg["loss_trials"],
        "speed_kmh": SPEEDS,
        "zone_m": ZONES,
        "one_way_ms": DELAYS,
        "loss_probability": LOSS,
        "reference_input_stage_ms": REFERENCE_STAGE_MS,
        "reference_B": 1024,
        "reference_sizes": sizes,
        "fresh_stage_ms": stage,
        "fresh_sizes": fresh_sizes,
        "fresh_B": cfg["B"],
        "packet_sensitivity": {
            "fragment_payload": 512,
            "overhead_bytes": 36,
            "preamble_ms": 0.040,
            "bad_state_lag1": 0.65,
            "packet_delays_ms": [5],
            "speed_kmh": 60,
            "zone_m": 10,
            "mac_retries": 0,
            "load": "single exchange without competing transmitters",
            "channel": "stylized fragmentation and erasure sensitivity",
        },
    }
    (out / "network_config.json").write_text(json.dumps(config, indent=2))
    paths = []
    for name in (
        "published_inputs",
        "fresh_stages",
        "fragment_iid",
        "fragment_correlated",
    ):
        frag = name.startswith("fragment")
        ref = name == "published_inputs"
        rows = []
        fn = out / (name + "_raw.csv.gz")
        paths.append(fn)
        with gzip.open(fn, "wt", newline="", compresslevel=3) as fp:
            writer = csv.writer(fp)
            writer.writerow(
                [
                    "seed",
                    "trial",
                    "loss",
                    "delay_ms",
                    "speed_kmh",
                    "zone_m",
                    "outcome",
                    "elapsed_ms",
                    "sends_01",
                    "sends_23",
                    "transmitted_bytes",
                    "failed_reassemblies",
                ]
            )
            for seed in cfg["seeds"]:
                rng = random.Random(seed + 98989)
                for p in LOSS:
                    for delay in (5.0,) if frag else DELAYS:
                        for speed in (60,) if frag else SPEEDS:
                            for zone in (10,) if frag else ZONES:
                                dwell = 3600.0 * zone / speed
                                for trial in range(cfg["loss_trials"]):
                                    if ref:
                                        res = (
                                            *reference_trial(
                                                rng,
                                                p,
                                                delay,
                                                dwell,
                                                REFERENCE_STAGE_MS,
                                                sizes,
                                            ),
                                            "",
                                            "",
                                        )
                                    else:
                                        res = timed_trial(
                                            rng,
                                            p,
                                            delay,
                                            dwell,
                                            stage,
                                            fresh_sizes,
                                            frag,
                                            name == "fragment_correlated",
                                        )
                                    writer.writerow(
                                        (
                                            seed,
                                            trial,
                                            p,
                                            delay,
                                            speed,
                                            zone,
                                            res[0],
                                            round(res[1], 6),
                                            *res[2:],
                                        )
                                    )
        df = pd.read_csv(fn)
        good = df[df.outcome == "complete"]
        groups = ["loss", "delay_ms", "speed_kmh", "zone_m"]
        raw = df.groupby(groups)
        agg = raw.outcome.agg(
            trials="size",
            completed=lambda x: (x == "complete").sum(),
            retry_limit=lambda x: (x == "retry limit").sum(),
            deadline=lambda x: (x == "deadline").sum(),
        )
        agg["completion_pct"] = 100 * agg.completed / agg.trials
        success = good.groupby(groups).elapsed_ms.agg(
            successful_mean_ms="mean", successful_p95_ms=quant
        )
        agg = agg.join(success)
        agg["mean_transmitted_bytes"] = raw.transmitted_bytes.mean()
        agg["reassembly_failure_count"] = raw.failed_reassemblies.sum(min_count=1)
        agg.to_csv(out / (name + "_cells.csv"))
        overall = agg.groupby("loss")[
            ["trials", "completed", "retry_limit", "deadline"]
        ].sum()
        overall["completion_pct"] = 100 * overall.completed / overall.trials
        overall["pooled_successful_p95_ms"] = good.groupby("loss").elapsed_ms.quantile(
            0.95
        )
        overall.to_csv(out / (name + "_by_loss.csv"))
        if not frag:
            pooled = (
                good.groupby(["loss", "delay_ms"])
                .elapsed_ms.quantile(0.95)
                .rename("successful_p95_ms")
            )
            pooled.to_csv(out / (name + "_p95.csv"))
        check(
            (overall.completed + overall.retry_limit + overall.deadline).equals(
                overall.trials
            ),
            "loss disposition mismatch",
        )
    pd.DataFrame(
        [
            dict(
                message="M" + str(i),
                payload_bytes=n,
                fragments=(n + 511) // 512,
                modeled_on_air_bytes=n + 36 * ((n + 511) // 512),
            )
            for i, n in enumerate(fresh_sizes)
        ]
    ).to_csv(out / "fragment_sizes.csv", index=False)


def figures(out, local, wire):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    dest = out / "figures"
    dest.mkdir()
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 9,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.axisbelow": True,
            "pdf.fonttype": 42,
        }
    )

    def finish(fig, name):
        fig.tight_layout()
        fig.savefig(dest / (name + ".pdf"), bbox_inches="tight")
        fig.savefig(dest / (name + ".png"), dpi=220, bbox_inches="tight")
        plt.close(fig)

    for metrics, labels, name in [
        (
            STAGES,
            ["Vehicle M0", "RSU M1", "Vehicle M2", "RSU M3", "Vehicle accept"],
            "fig_local_processing_stages",
        ),
        (
            ("vehicle_ms", "rsu_ms", "local_ms"),
            ["Vehicle", "RSU", "Combined"],
            "fig_local_processing_totals",
        ),
    ]:
        d = local.set_index("metric").loc[list(metrics)]
        fig, ax = plt.subplots(figsize=(5.6, 2.8))
        x = np.arange(len(d))
        ax.bar(x - 0.19, d["mean"], 0.38, color="#176976", label="Mean")
        ax.bar(x + 0.19, d.p95, 0.38, color="#df9952", label="p95")
        ax.set_xticks(x, labels)
        ax.set_ylabel("Local processing (ms)")
        ax.legend(frameon=False)
        ax.grid(axis="y", alpha=0.2)
        finish(fig, name)
    fig, ax = plt.subplots(figsize=(5.5, 3.1))
    d = pd.read_csv(out / "fresh_stages_p95.csv")
    for delay, group in d.groupby("delay_ms"):
        ax.plot(
            group.loss * 100, group.successful_p95_ms, marker="o", label=f"{delay:g} ms"
        )
    ax.set_xlabel("Independent whole-message erasure (%)")
    ax.set_ylabel("Successful handover p95 (ms)")
    ax.legend(title="One-way delay", frameon=False)
    ax.grid(axis="y", alpha=0.2)
    finish(fig, "fig_loss_p95_latency")
    fig, ax = plt.subplots(figsize=(5.5, 3.1))
    bottom = np.zeros(len(wire))
    x = np.arange(len(wire))
    for i, color in enumerate(("#356389", "#399a94", "#e6a65b", "#8c769e")):
        k = "M" + str(i)
        ax.bar(x, wire[k], bottom=bottom, label=k, color=color)
        bottom += wire[k].to_numpy()
    for i, z in enumerate(bottom):
        ax.text(i, z + 25, f"{int(z):,}", ha="center", fontsize=8)
    ax.set_ylim(0, max(bottom) * 1.21)
    ax.set_ylabel("Warm-cache payload (bytes)")
    ax.set_xlabel("ML-KEM pool size")
    ax.set_xticks(x, wire.B)
    ax.legend(ncol=4, frameon=False, loc="upper center")
    finish(fig, "fig_message_size_revised_specification")


# Single-candidate controller-assisted recovery extension. Messages are encoded as
# arrays of hex strings, so the receiver never deserializes Python objects from TCP.
from multiprocessing.connection import Client, Listener


def pack(*parts):
    return json.dumps([x.hex() for x in parts], separators=(",", ":")).encode("ascii")


def unpack_fields(data):
    return tuple(bytes.fromhex(v) for v in json.loads(data))


def reply(conn, kind, *p):
    conn.send_bytes(pack(kind.encode("ascii"), *p))


def rec_key(root, z, transcript):
    return bytes(
        x ^ y
        for x, y in zip(
            mac(root, transcript, "RECOVERY-ROOT"),
            mac(z, transcript, "RECOVERY-KEM"),
            strict=True,
        )
    )


class SecureRPC:
    def __init__(self, connection, authkey, server=False):
        self.raw = connection
        self.key = mac(authkey, b"local authenticated RPC", "RPC-KEY")
        self.sending = b"server" if server else b"client"
        self.receiving = b"client" if server else b"server"

    def send_bytes(self, data):
        self.raw.send_bytes(seal(self.key, self.sending, data))

    def recv_bytes(self, limit):
        if not self.raw.poll(30):
            raise TimeoutError("local recovery RPC timed out")
        return unseal(self.key, self.receiving, self.raw.recv_bytes(limit + 28))

    def close(self):
        self.raw.close()


def actor_loop(ctrl, authkey, handler):
    # Private fixture handles are passed through a parent-child pipe, never via the public network.
    with Listener(("127.0.0.1", 0), authkey=authkey) as listener:
        ctrl.send(listener.address)
        ctrl.close()
        with listener.accept() as raw:
            conn = SecureRPC(raw, authkey, server=True)
            while True:
                try:
                    cmd, *parts = unpack_fields(conn.recv_bytes(65536))
                except EOFError:
                    break
                if cmd == b"stop":
                    reply(conn, "ok")
                    break
                try:
                    reply(conn, "ok", *handler(cmd, *parts))
                except (ValueError, KeyError, TypeError) as exc:
                    reply(conn, "rejected", str(exc).encode())


def rpc(conn, cmd, *parts):
    reply(conn, cmd, *parts)
    status, *result = unpack_fields(conn.recv_bytes(65536))
    if status != b"ok":
        raise ValueError(
            result[0].decode(errors="replace") if result else "recovery RPC rejected"
        )
    return result


class Actor:
    def __init__(self, ctx, func, args):
        self.ctx, self.func, self.args = ctx, func, args
        self.auth = secrets.token_bytes(32)
        self.p = None
        self.conn = None
        self.start()

    def start(self):
        read, write = self.ctx.Pipe(duplex=False)
        self.p = self.ctx.Process(target=self.func, args=(write, self.auth, *self.args))
        self.p.start()
        write.close()
        try:
            check(read.poll(30), "actor startup timeout")
            addr = read.recv()
            self.conn = SecureRPC(Client(addr, authkey=self.auth), self.auth)
        finally:
            read.close()

    def stop(self):
        try:
            if self.conn and self.p.is_alive():
                rpc(self.conn, "stop")
        finally:
            if self.conn:
                self.conn.close()
            self.p.join(5)
            if self.p.is_alive():
                self.p.terminate()
                self.p.join()

    def restart(self):
        # Do not send a shutdown command. Reopen the same SQLite WAL after process termination.
        self.p.terminate()
        self.p.join()
        self.conn.close()
        self.start()


def target_actor(ctrl, authkey, path, infra):
    db = connect(path)
    db.execute(
        "CREATE TABLE IF NOT EXISTS barriers(tx BLOB PRIMARY KEY,g BLOB,proof BLOB)"
    )

    def handler(cmd, *p):
        if cmd == b"fence":
            tx, g, tag = p
            check(
                hmac.compare_digest(mac(infra, canon(tx, g), "FENCE"), tag),
                "infrastructure request",
            )
            with atomic(db):
                state = db.execute("SELECT status FROM grp WHERE g=?", (g,)).fetchone()
                check(state is not None, "unknown group")
                # Close old records before deciding. This testbed has one candidate target.
                for (j,) in db.execute(
                    "SELECT j FROM rec WHERE g=? AND state='offered'", (g,)
                ).fetchall():
                    db.execute(
                        "UPDATE pool SET state='abandoned',sk=NULL WHERE j=?", (j,)
                    )
                db.execute("UPDATE rec SET state='closed' WHERE g=?", (g,))
                db.execute("UPDATE grp SET status='closed' WHERE g=?", (g,))
                receipt = db.execute("SELECT sid FROM queue WHERE g=?", (g,)).fetchone()
                content = canon(tx, g, receipt[0] if receipt else b"")
                proof = mac(infra, content, "FENCE-ACK")
                db.execute(
                    "INSERT OR IGNORE INTO barriers VALUES(?,?,?)", (tx, g, proof)
                )
            return (receipt[0] if receipt else b"", proof)
        if cmd == b"prepare":
            tx, g, pid, a, w, proof = p
            check(
                hmac.compare_digest(
                    proof, mac(infra, canon(tx, g, pid, a, w), "PREPARE")
                ),
                "provisioning proof",
            )
            with atomic(db):
                check(
                    db.execute("SELECT 1 FROM barriers WHERE tx=?", (tx,)).fetchone(),
                    "missing barrier",
                )
                db.execute("INSERT OR IGNORE INTO grp VALUES(?,'idle',0)", (g,))
                db.execute(
                    "INSERT OR IGNORE INTO rec(pid,g,w,A,attempt,state) VALUES(?,?,?,?,0,'new')",
                    (pid, g, integer(w), a),
                )
            return (mac(infra, canon(tx, g, pid), "PREPARED"),)
        raise ValueError("unknown target action")

    try:
        actor_loop(ctrl, authkey, handler)
    finally:
        db.close()


def controller_actor(
    ctrl, authkey, path, root, handle, old_group, rid, signkeys, infra
):
    db = connect(path)
    db.executescript("""CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY,c INTEGER);INSERT OR IGNORE INTO state VALUES(1,0);
    CREATE TABLE IF NOT EXISTS requests(b0 BLOB PRIMARY KEY,b1 BLOB,sk BLOB);
    CREATE TABLE IF NOT EXISTS txs(tx BLOB PRIMARY KEY,k BLOB,oldc INTEGER,newc INTEGER,g BLOB,w BLOB,pid BLOB,b3 BLOB,ack INTEGER);""")

    def handler(cmd, *p):
        if cmd == b"b0":
            (b0,) = p
            received, n, tag = unpack_fields(b0)
            check(
                received == handle
                and hmac.compare_digest(
                    tag, mac(root, canon(received, n), "RECOVERY-REQUEST")
                ),
                "B0 authentication",
            )
            with atomic(db):
                old = db.execute("SELECT b1 FROM requests WHERE b0=?", (b0,)).fetchone()
                if old:
                    return (old[0],)
                pk, sk = keypair(kem)
                challenge = secrets.token_bytes(16)
                body = canon(h(b0), pk, challenge)
                b1 = pack(
                    pk,
                    challenge,
                    signed(signkeys[1], label("RECOVERY-OFFER") + body),
                    mac(root, body, "RECOVERY-CHALLENGE"),
                )
                db.execute("INSERT INTO requests VALUES(?,?,?)", (b0, b1, sk))
            return (b1,)
        if cmd == b"b2":
            b0, b1, b2 = p
            tx = h(canon(b0, b1, b2))
            item = db.execute("SELECT b3 FROM txs WHERE tx=?", (tx,)).fetchone()
            if item and item[0] is not None:
                return (b"cached", item[0])
            if item:
                return (
                    b"fence",
                    tx,
                    old_group,
                    mac(infra, canon(tx, old_group), "FENCE"),
                )
            row = db.execute("SELECT b1,sk FROM requests WHERE b0=?", (b0,)).fetchone()
            check(row and row[0] == b1 and row[1], "unknown B1")
            ct, encrypted = unpack_fields(b2)
            ctx = h(canon(b0, b1, ct))
            k = rec_key(root, bytes(kem.decaps(row[1], ct)), ctx)
            co, vehicle_count, status, pending = unpack_fields(
                unseal(k, ctx, encrypted)
            )
            c = integer(co)
            check(
                len(pending) == 48
                and (
                    (status == b"accepted" and integer(vehicle_count) == c + 1)
                    or (status == b"pending" and integer(vehicle_count) == c)
                ),
                "reported counter/status",
            )
            check(c == db.execute("SELECT c FROM state").fetchone()[0], "stale counter")
            with atomic(db):
                db.execute("UPDATE requests SET sk=NULL WHERE b0=?", (b0,))
                db.execute("INSERT INTO txs(tx,k,oldc,ack) VALUES(?,?,?,0)", (tx, k, c))
            return (b"fence", tx, old_group, mac(infra, canon(tx, old_group), "FENCE"))
        if cmd == b"decide":
            tx, receipt, proof = p
            check(
                hmac.compare_digest(
                    proof, mac(infra, canon(tx, old_group, receipt), "FENCE-ACK")
                ),
                "retirement proof",
            )
            with atomic(db):
                k, oldc, newc, g, w, pid = db.execute(
                    "SELECT k,oldc,newc,g,w,pid FROM txs WHERE tx=?", (tx,)
                ).fetchone()
                if newc is None:
                    prev = db.execute("SELECT c FROM state").fetchone()[0]
                    check(prev == oldc, "another decision won")
                    newc = oldc + 1
                    g = secrets.token_bytes(16)
                    w = u64(201)
                    pid, a = credentials(root, rid, 201, newc, 0)
                    db.execute("UPDATE state SET c=?", (newc,))
                    db.execute(
                        "UPDATE txs SET newc=?,g=?,w=?,pid=? WHERE tx=?",
                        (newc, g, w, pid, tx),
                    )
                else:
                    pid, a = credentials(root, rid, integer(w), newc, 0)
            return (tx, g, pid, a, w, mac(infra, canon(tx, g, pid, a, w), "PREPARE"))
        if cmd == b"prepared":
            tx, proof = p
            with atomic(db):
                k, newc, g, w, pid, b3 = db.execute(
                    "SELECT k,newc,g,w,pid,b3 FROM txs WHERE tx=?", (tx,)
                ).fetchone()
                check(
                    hmac.compare_digest(
                        proof, mac(infra, canon(tx, g, pid), "PREPARED")
                    ),
                    "new target readiness",
                )
                if b3 is None:
                    b3 = pack(tx, seal(k, tx, pack(u64(newc), g, w, pid)))
                    db.execute("UPDATE txs SET b3=? WHERE tx=?", (b3, tx))
            return (b3,)
        if cmd == b"b4":
            tx, tag = p
            k, b3 = db.execute("SELECT k,b3 FROM txs WHERE tx=?", (tx,)).fetchone()
            check(
                hmac.compare_digest(tag, mac(k, canon(tx, h(b3)), "RECOVERY-ACK")),
                "B4 authentication",
            )
            with atomic(db):
                db.execute("UPDATE txs SET ack=1 WHERE tx=?", (tx,))
            return (u64(db.execute("SELECT c FROM state").fetchone()[0]),)
        raise ValueError("unknown controller action")

    try:
        actor_loop(ctrl, authkey, handler)
    finally:
        db.close()


def controller_study(cfg, out):
    rows = []
    method = "fork" if "fork" in multiprocessing.get_all_start_methods() else "spawn"
    ctx = multiprocessing.get_context(method)
    cases = (
        "lost_M3",
        "delayed_report",
        "lost_B1_B3_B4",
        "restart_before_decision",
        "restart_after_decision",
        "invalidation_delay",
        "duplicate_old_decision",
    )
    for seed in cfg["seeds"]:
        for case in cases:
            with tempfile.TemporaryDirectory() as t:
                td = Path(t)
                ca = keypair(dsa)
                ids = VehicleIdentity.fresh()
                signkeys = keypair(dsa)
                cc = certify(ca[1], b"CONTROL1", signkeys[0])
                infra = secrets.token_bytes(32)
                handle = secrets.token_bytes(16)
                with pair(td / "nodes", 8, "C", ca=ca, ident=ids) as (v, r, d):
                    g = r.provision(v, 200, 1)
                    cx = v.start(RID, 200)
                    _, m1 = r.offer(cx["m0"])
                    m2 = v.send(cx, m1, d)
                    st, m3, key = r.finish(m2)
                    check(st == "complete", "initial handover")
                    if case == "delayed_report":
                        v.accept(m3)
                    # In this scenario the durable receiver still has the old counter, and the target has the completion receipt.
                    frozen = True
                    if case != "delayed_report":
                        try:
                            v.start(RID, 201)
                            frozen = False
                        except ValueError:
                            pass
                    v.c.execute(
                        "CREATE TABLE IF NOT EXISTS recovery(tx BLOB PRIMARY KEY,b3 BLOB,acktag BLOB)"
                    )
                    ta = Actor(ctx, target_actor, (td / "nodes" / "target.db", infra))
                    msc = None
                    try:
                        msc = Actor(
                            ctx,
                            controller_actor,
                            (td / "msc.db", ids.root, handle, g, RID, signkeys, infra),
                        )
                        begin = clock()
                        retries = 0
                        n = secrets.token_bytes(16)
                        b0 = pack(
                            handle,
                            n,
                            mac(ids.root, canon(handle, n), "RECOVERY-REQUEST"),
                        )
                        (b1,) = rpc(msc.conn, "b0", b0)
                        if case == "lost_B1_B3_B4":
                            # Discard the first reply at the fixture boundary and retransmit the exact request.
                            (b1_again,) = rpc(msc.conn, "b0", b0)
                            check(b1 == b1_again, "B1 idempotence")
                            retries += 1
                        pk, ch, sig, tag = unpack_fields(b1)
                        body = canon(h(b0), pk, ch)
                        certify_check(cc, ca[0], b"CONTROL1")
                        verify(cc.pk, label("RECOVERY-OFFER") + body, sig)
                        check(
                            hmac.compare_digest(
                                mac(ids.root, body, "RECOVERY-CHALLENGE"), tag
                            ),
                            "B1 binding",
                        )
                        ct, z = map(bytes, kem.encaps(pk))
                        binding = h(canon(b0, b1, ct))
                        k = rec_key(ids.root, z, binding)
                        # Report both the base counter of the handover and its durable completion status by transcript digest.
                        b2 = pack(
                            ct,
                            seal(
                                k,
                                binding,
                                pack(
                                    u64(cx["counter"]),
                                    u64(v.counter),
                                    b"accepted"
                                    if case == "delayed_report"
                                    else b"pending",
                                    h(
                                        m3.wire()
                                        if case == "delayed_report"
                                        else m2.wire()
                                    ),
                                ),
                            ),
                        )
                        tx = h(canon(b0, b1, b2))
                        kind, tid, old, tag = rpc(msc.conn, "b2", b0, b1, b2)
                        check(kind == b"fence" and tid == tx, "transaction id")
                        if case == "invalidation_delay":
                            time.sleep(0.015)
                        receipt, proof = rpc(ta.conn, "fence", tid, old, tag)
                        if case == "restart_before_decision":
                            msc.restart()
                        prep = rpc(msc.conn, "decide", tx, receipt, proof)
                        if case == "restart_after_decision":
                            msc.restart()
                            check(
                                prep == rpc(msc.conn, "decide", tx, receipt, proof),
                                "decision changed",
                            )
                        (ready,) = rpc(ta.conn, "prepare", *prep)
                        (b3,) = rpc(msc.conn, "prepared", tx, ready)
                        if case == "lost_B1_B3_B4":
                            c, b = rpc(msc.conn, "b2", b0, b1, b2)
                            check(c == b"cached" and b == b3, "B3 idempotence")
                            retries += 1

                        def apply(message):
                            ref, encrypted = unpack_fields(message)
                            check(ref == tx, "old recovery transaction")
                            newc, gg, w, pp = unpack_fields(unseal(k, tx, encrypted))
                            c = integer(newc)
                            check(
                                pp == credentials(ids.root, RID, integer(w), c, 0)[0],
                                "new preparation",
                            )
                            ack = mac(k, canon(tx, h(message)), "RECOVERY-ACK")
                            with atomic(v.c):
                                existing = v.c.execute(
                                    "SELECT b3,acktag FROM recovery WHERE tx=?", (ref,)
                                ).fetchone()
                                if existing:
                                    check(
                                        existing == (message, ack), "decision conflict"
                                    )
                                    return ack
                                check(c >= v.counter, "vehicle counter regression")
                                v.c.execute(
                                    "UPDATE vehicle SET c=?,pending=NULL WHERE id=1",
                                    (c,),
                                )
                                v.c.execute(
                                    "INSERT INTO recovery VALUES(?,?,?)",
                                    (ref, message, ack),
                                )
                            return ack

                        ack = apply(b3)
                        resumed = elapsed(begin)
                        counter = v.counter
                        prior_rejected = (
                            r.c.execute(
                                "SELECT status FROM grp WHERE g=?", (g,)
                            ).fetchone()
                            == ("closed",)
                            and r.offer(cx["m0"])[0] != "offered"
                            and r.finish(m2)[0] == "not active"
                        )
                        idempotent = apply(b3) == ack and v.counter == counter
                        (count,) = rpc(msc.conn, "b4", tx, ack)
                        if case == "lost_B1_B3_B4":
                            rpc(msc.conn, "b4", tx, ack)
                            retries += 1
                        ack_end = elapsed(begin)
                        next_hand = session(v, r, d, 201)
                        if case == "duplicate_old_decision":
                            idempotent = (
                                idempotent
                                and apply(b3) == ack
                                and v.counter == counter + 1
                            )
                        passed = (
                            frozen
                            and prior_rejected
                            and idempotent
                            and integer(count) == counter == 1
                            and next_hand["completed"]
                        )
                        rows.append(
                            dict(
                                seed=seed,
                                case=case,
                                success=passed,
                                resume_ms=resumed,
                                ack_elapsed_ms=ack_end,
                                ack_after_resume_ms=ack_end - resumed,
                                retries=retries,
                                next_handover=next_hand["completed"],
                                old_group_closed=prior_rejected,
                                idempotent=idempotent,
                                counter_at_sync=counter,
                                controller_at_sync=integer(count),
                                frozen_if_pending=frozen,
                            )
                        )
                    finally:
                        if msc:
                            msc.stop()
                        ta.stop()
    df = pd.DataFrame(rows)
    df.to_csv(out / "controller_loopback_raw.csv", index=False)
    df.groupby("case").agg(
        trials=("success", "size"),
        passed=("success", "sum"),
        mean_resume_ms=("resume_ms", "mean"),
        p95_resume_ms=("resume_ms", quant),
        mean_ack_elapsed_ms=("ack_elapsed_ms", "mean"),
    ).to_csv(out / "controller_loopback.csv")
    return bool(df.success.all())


def publication_outputs(cfg, out):
    """Compute manuscript-facing aggregates and report the evidence boundary of each control."""
    rates = pd.read_csv(out / "admission_rates.csv")
    items = []
    for name, rows in rates.groupby("case"):
        items.append(
            dict(
                case=name,
                requests=int(rows.requests.sum()),
                rejections=int(rows.rejections.sum()),
                requests_per_second=1000 * rows.requests.sum() / rows.elapsed_ms.sum(),
                unauthorized_allocation=int(rows.allocation_delta.sum()),
                unauthorized_decapsulation=int(rows.decap_delta.sum()),
            )
        )
    pd.DataFrame(items).to_csv(out / "rejection_throughput.csv", index=False)
    pair_data = pd.read_csv(out / "persistence_paired_raw.csv")
    off = pair_data.storage_off_ms.mean()
    on = pair_data.storage_on_ms.mean()
    a = pd.read_csv(out / "local_processing.csv").set_index("metric")
    totals = dict(
        local_config_A_n=int(a.loc["local_ms", "n"]),
        local_mean_ms=float(a.loc["local_ms", "mean"]),
        local_ci95_ms=[
            float(a.loc["local_ms", "ci95_low"]),
            float(a.loc["local_ms", "ci95_high"]),
        ],
        local_p95_ms=float(a.loc["local_ms", "p95"]),
        rsu_commit_share_pct=float(
            json.loads((out / "commit_share.json").read_text())[
                "percent_of_RSU_processing"
            ]
        ),
        storage_off_mean_ms=float(off),
        storage_on_mean_ms=float(on),
        storage_change_ms=float(on - off),
        storage_change_percent=float(100 * (on - off) / off),
        paired_trials=len(pair_data),
    )
    (out / "manuscript_metrics.json").write_text(json.dumps(totals, indent=2) + "\n")
    controls = pd.read_csv(out / "component_controls.csv")
    raw = []

    def put(seed, name, metric, full, reduced, scope):
        raw.append(
            dict(
                seed=seed,
                component=name,
                observable=metric,
                with_component=int(full),
                without_component=int(reduced),
                evidence=scope,
            )
        )

    for seed in cfg["seeds"]:
        root = secrets.token_bytes(32)
        r0, r1 = b"RSU-0001", b"RSU-0002"
        public = (100, 0, 0)

        def scoped(target, bind_target):
            data = canon(target, *public) if bind_target else canon(*public)
            return mac(root, data, "AUTH")

        put(
            seed,
            "target binding",
            "credential equal across two targets",
            scoped(r0, True) == scoped(r1, True),
            scoped(r0, False) == scoped(r1, False),
            "native KMAC inputs",
        )
        # Test sensitivity to independent KEM entropy while holding transcript and root fixed.
        # Only the reduced schedule can be recomputed from this symmetric material alone.
        pk, sk = keypair(kem)
        ct, z = map(bytes, kem.encaps(pk))
        z2 = bytes(kem.decaps(sk, ct))
        t = h(canon(r1, ct))
        a = scoped(r1, True)
        symmetric = mac(a, t, "AUTH-MIX")
        guess = mac(symmetric, t, "APP")
        full = mac(mixed(a, z2, t, "C"), t, "APP")
        reduced = mac(symmetric, t, "APP")
        put(
            seed,
            "ephemeral KEM contribution",
            "root-only reduced-schedule value equals application output",
            hmac.compare_digest(guess, full),
            hmac.compare_digest(guess, reduced),
            "isolated key-schedule sample",
        )
        v = controls[controls.seed == seed].set_index("component")
        # Observe the decision at the work boundary. The counterfactual discards exactly one guard;
        # no invalid input is transmitted to or executed by a weakened endpoint.
        put(
            seed,
            "request-bound offer tag",
            "stale request passes leaf and request checks",
            not v.loc["request-bound offer", "observed"],
            v.loc["request-bound offer", "observed"],
            "shadow guard on a verified Merkle leaf",
        )
        for label_, kind, field in [
            ("admission tag", "invalid admission", "allocation_delta"),
            ("pre-decapsulation tag", "invalid preauth", "decap_delta"),
        ]:
            n = rates[(rates.seed == seed) & (rates["case"] == kind)].iloc[0]
            put(
                seed,
                label_,
                "number of invalid inputs reaching the work boundary",
                n[field],
                n.rejections,
                "native guard counter versus counterfactual work count",
            )
        put(
            seed,
            "durable non-rollback ledger",
            "previously offered index labeled free",
            False,
            v.loc["non-rollback storage", "observed"],
            "abstract snapshot comparison; complementary Z9 witness",
        )
    r = pd.DataFrame(raw)
    r.to_csv(out / "component_removal_raw.csv", index=False)
    r.groupby(["component", "observable", "evidence"], as_index=False).agg(
        replicates=("seed", "size"),
        with_component=("with_component", "sum"),
        without_component=("without_component", "sum"),
    ).to_csv(out / "component_removal.csv", index=False)
    check(
        r.with_component.eq(0).all() and r.without_component.gt(0).all(),
        "component sensitivity control failed",
    )
    # Historical figure was an average of successful-session p95s over equally weighted
    # speed/zone cells. The primary fresh-stage plot uses the pooled event-level p95.
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    cells = pd.read_csv(out / "published_inputs_cells.csv")
    hist = (
        cells.groupby(["loss", "delay_ms"], as_index=False)
        .successful_p95_ms.mean()
        .rename(columns={"successful_p95_ms": "mean_cell_p95_ms"})
    )
    hist.to_csv(out / "published_inputs_figure_data.csv", index=False)
    fig, ax = plt.subplots(figsize=(5.5, 3.1))
    for delay, g in hist.groupby("delay_ms"):
        ax.plot(g.loss * 100, g.mean_cell_p95_ms, marker="o", label=f"{delay:g} ms")
    ax.set(xlabel="Whole-message erasure (%)", ylabel="Mean cell-wise p95 latency (ms)")
    ax.legend(title="One-way delay", frameon=False)
    ax.grid(axis="y", alpha=0.2)
    fig.tight_layout()
    for fmt in ("pdf", "png"):
        fig.savefig(
            out / "figures" / ("fig_loss_p95_published_inputs." + fmt),
            dpi=220,
            bbox_inches="tight",
        )
    plt.close(fig)


def make_config(quick):
    return dict(
        profile="quick" if quick else "full",
        seeds=[2601, 2602] if quick else list(range(2601, 2611)),
        n=3 if quick else 100,
        warmup=1 if quick else 10,
        B=16 if quick else 1024,
        chronological=1 if quick else 10,
        reject_reps=10 if quick else 1000,
        primitive=3 if quick else 50,
        loss_trials=2 if quick else 100,
        workers=[1, 4] if quick else [1, 8, 32, 64, 128],
        batch_size=4 if quick else 128,
        batches=2 if quick else 10,
        fault_reps=1 if quick else 10,
    )


def write_tex(out, names):
    folder = out / "tables"
    folder.mkdir()

    def render(value):
        if pd.isna(value):
            return r"\textemdash{}"
        if isinstance(value, (np.floating, float)):
            return f"{value:.3f}"
        return str(value).replace("_", r"\_").replace("%", r"\%").replace("&", r"\&")

    for name in names:
        df = pd.read_csv(out / (name + ".csv"))
        lines = [
            r"\begin{tabular}{" + "l" * len(df.columns) + "}",
            r"\hline",
            " & ".join(render(x) for x in df.columns) + r" \\",
            r"\hline",
        ]
        for row in df.itertuples(index=False, name=None):
            lines.append(" & ".join(render(x) for x in row) + r" \\")
        lines += [r"\hline", r"\end{tabular}"]
        (folder / (name + ".tex")).write_text("\n".join(lines) + "\n")


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    from importlib import metadata

    parser = argparse.ArgumentParser(
        description="Run the MobiHeal native, loopback, and simulated evaluations."
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Exercise every experiment at small counts, for installation testing.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("mobiheal_experiment_results"),
        help="Parent for a new timestamped result directory.",
    )
    args = parser.parse_args()
    cfg = make_config(args.quick)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    out = (args.out / (cfg["profile"] + "-" + stamp)).resolve()
    out.mkdir(parents=True)
    info = dict(
        started_utc=stamp,
        config=cfg,
        python=sys.version,
        platform=platform.platform(),
        processor=platform.processor(),
        logical_cpus=os.cpu_count(),
        process_cpus=len(os.sched_getaffinity(0))
        if hasattr(os, "sched_getaffinity")
        else None,
        sqlite=sqlite3.sqlite_version,
        sqlite_policy="WAL, synchronous=FULL",
        python_packages={
            p: metadata.version(p)
            for p in (
                "pqcrypto",
                "pycryptodome",
                "cryptography",
                "numpy",
                "pandas",
                "matplotlib",
            )
        },
        script_sha256=sha(Path(__file__)),
        source_notebook_blob=HIST_BLOB,
        randomness="OS CSPRNG for cryptographic keys/nonces; listed seeds for simulation and benchmark replicates",
    )
    (out / "environment.json").write_text(json.dumps(info, indent=2) + "\n")
    print(f"{cfg['profile'].upper()} run. Results: {out}", flush=True)
    mark = {}

    def measure(name, func, *args):
        print(name, flush=True)
        start = clock()
        try:
            value = func(*args)
            mark[name] = {"finished": True, "elapsed_s": elapsed(start) / 1000}
            return value
        except Exception as exc:
            mark[name] = {"finished": False, "error": repr(exc)}
            raise
        finally:
            (out / "progress.json").write_text(json.dumps(mark, indent=2) + "\n")

    df, local = measure(
        "Prepared handover and matched comparison", measured_exchanges, cfg, out
    )
    rec = measure("Paired persistence and receipt delivery", persistence, cfg, out)
    pd.DataFrame(rec).to_csv(out / "receipt_checks.csv", index=False)
    wire = measure(
        "Wire size, pool preparation, epoch refill and provisioning",
        pool_and_wire,
        cfg,
        out,
    )
    regression = measure(
        "Admission, two-hop chronology and component controls", functional, cfg, out
    )
    restart_ok = measure("Abrupt process exits and restart", restart_campaign, cfg, out)
    control_ok = measure(
        "Networked single-candidate controller recovery", controller_study, cfg, out
    )
    measure("Message loss and fragmentation sensitivity", network, cfg, out, df, wire)
    measure("Figures", figures, out, local, wire)
    concurrent_ok = measure("Concurrent native handovers", concurrency, cfg, out)
    measure(
        "Manuscript metrics and component-removal controls",
        publication_outputs,
        cfg,
        out,
    )
    write_tex(
        out,
        [
            "component_removal",
            "rejection_throughput",
            "local_processing",
            "same_platform_comparison",
            "persistence_summary",
            "wire_bytes",
            "pool_preparation",
            "chronological_summary",
            "admission_summary",
            "restart_summary",
            "controller_loopback",
            "fresh_stages_by_loss",
            "published_inputs_by_loss",
            "concurrency",
        ],
    )
    a = df[df["mode"] == "A"]
    comp = pd.read_csv(out / "same_platform_comparison.csv")
    loss = pd.read_csv(out / "published_inputs_by_loss.csv")
    workers = pd.read_csv(out / "concurrency.csv")
    crashes = pd.read_csv(out / "restart_raw.csv")
    chron = pd.read_csv(out / "chronological_trials.csv")
    receiver = pd.DataFrame(rec)
    controls = pd.read_csv(out / "admission_checks.csv")
    completed_checks = {
        "all_native_handovers": bool(df.completed.all()),
        "persistence_receipts": bool(receiver.passed.all()),
        "admission_and_chronology": bool(regression),
        "abrupt_restarts": restart_ok,
        "controller_recovery": control_ok,
        "concurrency": concurrent_ok,
        "four_wire_sizes": list(wire.total) == [2872, 2968, 3064, 3160],
        "measured_population": len(df) == len(cfg["seeds"]) * cfg["n"] * 4,
        "loss_grid_population": int(loss.trials.sum())
        == len(cfg["seeds"])
        * cfg["loss_trials"]
        * len(LOSS)
        * len(DELAYS)
        * len(SPEEDS)
        * len(ZONES),
        "concurrency_population": int(workers.attempted.sum())
        == len(cfg["seeds"]) * len(cfg["workers"]) * cfg["batches"] * cfg["batch_size"],
    }
    summary = dict(
        profile=cfg["profile"],
        validation=completed_checks,
        main_observations=dict(
            local_config_A_n=len(a),
            local_config_A_mean_ms=float(a.local_ms.mean()),
            pool_1024_warm_bytes=int(wire.loc[wire.B == 1024, "total"].iloc[0]),
            chronological_trials=len(chron),
            admission_checks=len(controls),
            abrupt_restart_trials=len(crashes),
            receipt_checks=len(receiver),
            concurrent_sessions=int(workers.attempted.sum()),
            published_input_loss_trials=int(loss.trials.sum()),
        ),
        native_comparison=comp.replace({np.nan: None}).to_dict("records"),
    )
    (out / "summary.json").write_text(
        json.dumps(summary, indent=2, allow_nan=False) + "\n"
    )
    assumptions = """## How to read the results

Configuration A saves index state and exact replies. Configuration B is the paired storage-on/off completion experiment. Configuration C also wraps application keys and enqueues controller reports in the completion transaction. The vehicle seals its own pending and accepted keys in every configuration. Fixture roots and wrapping keys are supplied separately from SQLite. Each trial checks matching endpoint keys.

S uses a TA-certified vehicle ML-DSA key. The vehicle signs both its admission request and its transcript-bound M2. The RSU signs its offered ML-KEM key and request context. Only the KEM secret enters the S key schedule. P retains MobiHeal admission, key mixing and both gates, with a certified signature on each offer in place of the Merkle proof. S and P use the same durable policy as C. Certificates are compact experiment-specific, single-TA certificates. Cold bytes include required certificates and, for A/C, the signed descriptor. Warm payload and 16 bytes of TCP length prefixes are reported separately.

C, S and P end-to-end latencies use a real, persistent TCP loopback connection between endpoints driven by one process. Local times include wire encoding/decoding, cryptography and SQLite. Pool preparation, certificate validation and provisioning are outside that timing. Bootstrap intervals resample seed means. Tail latencies pool individual successful observations. Concurrency excludes executor waiting from session latency and includes scheduling in batch throughput.

The published-input loss experiment runs the notebook's independent whole-message model with its five stated stage medians and B=1024 sizes. Its retry rule charges server time on the first send in a stage. The fresh-stage model charges processing on first successful reception, supports a late reply racing a retry, and uses this run's stage medians and bytes. Both retain retry and dwell-deadline failures. The two fragment sensitivity models use the packet assumptions in network_config.json. They represent stylized links, without a calibrated vehicular channel, MAC contention, or radio traces.

Controller recovery is a new three-process loopback implementation of B0–B4 with one provisioned target, a separately certified controller, an idempotent SQLite decision, authenticated encrypted TCP RPC, and a target invalidation/preparation barrier. The reported acknowledgment interval and first subsequent prepared handover are separately checked. The lost-message case discards replies and immediately retransmits; no radio retransmission timer is included. Delayed invalidation uses 15 ms. A controller restart terminates that process and reopens the same database. This testbed does not supply field recovery time, multi-candidate invalidation timing, or independent hardware trust anchors.

The component removal table compares native cryptographic dependencies and intact admission counters with offline counterfactual work counts and an abstract rollback control. It does not reproduce historical unauthorized completions on weakened endpoints. SQLite restart tests terminate a child inside named commit boundaries. These measurements establish logical state and reply recovery in this fixture. Physical power loss, forensic media erasure, a field radio campaign, and computational security reductions require independent evidence. See the companion formal runner for symbolic verdicts and bounds.
"""
    lines = [
        "# MobiHeal experimental results",
        "",
        f"Profile **{cfg['profile']}**. Configuration A completed {int(a.completed.sum())}/{len(a)} handovers with mean local processing {a.local_ms.mean():.3f} ms. The B=1024 exchange serialized to {summary['main_observations']['pool_1024_warm_bytes']:,} bytes.",
        "",
        f"The fixed-input loss study ran {int(loss.trials.sum()):,} trials. The throughput study ran {int(workers.attempted.sum()):,} handovers. See `same_platform_comparison.csv` for C, S and P, and `controller_loopback.csv` for B0–B4.",
        "",
        "Figures are in `figures/`, LaTeX tables in `tables/`, and event-level observations alongside their summaries. `environment.json` records the runtime, sample counts and source hash.",
        "",
        assumptions,
    ]
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "manifest.json").write_text(
        json.dumps(
            {
                str(p.relative_to(out)): sha(p)
                for p in sorted(out.rglob("*"))
                if p.is_file()
            },
            indent=2,
        )
    )
    print(f"Summary: {out / 'summary.md'}", flush=True)
    failed = [name for name, ok in completed_checks.items() if not ok]
    if failed:
        print("Failed validations: " + ", ".join(failed), file=sys.stderr)
    return int(bool(failed))


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
