#!/usr/bin/env python3
"""MobiHeal TIFS remaining native experiments (Python 3.10+, Linux recommended).

  python3 -m pip install pqcrypto pycryptodome cryptography matplotlib
  python3 paper_results.py --quick
  python3 paper_results.py
  python3 paper_results.py --archive mobiheal_experiment_results.zip
  python3 paper_results.py --trace radio.csv --trace-source "capture ID, radio, site and date"

Every invocation creates a fresh directory, prints its path, and saves raw CSV, plots,
TeX tables, the exact source, run settings, dependency versions and SHA-256 hashes.
Controller timing is local in-process message dispatch across independent durable
stores. Simulated loss/retries and externally captured radio have different units.
An open-loop worker executes a native handover against a shared local target.
The default uses ten seeds, 100 recorded handovers per seed per mode, and one
controller trial per seed per scenario. Exit 1 denotes a run error; exit 3 flags
a discrepancy with the optional historical archive. Read the CSV denominators.
Temporary databases and fixture keys are discarded. The full run takes longer
than the smoke test and generates vector PDF plots, graph.zip and tables.tex.

Trace CSV: trace_id,offset_ms,direction,delivered,delay_ms. Each row is a recorded
WHOLE MESSAGE opportunity, direction up/down, delivered 1/0, delay_ms for delivery.
offset_ms is monotone in each capture. Replay consumes actual opportunities in order.
Do not pass individual frame drops as whole-message data. Hardware power cuts,
physical erasure and anti-rollback require separate instrumented evidence.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import hashlib
import hmac
import importlib.metadata
import io
import json
import math
import multiprocessing
import os
import platform
import random
import secrets
import shutil
import sqlite3
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import zipfile
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path

try:
    from Crypto.Hash import KMAC256
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from pqcrypto.kem import ml_kem_768 as kem
    from pqcrypto.sign import ml_dsa_65 as dsa
except ImportError as err:
    if not any(x in sys.argv[1:] for x in ("-h", "--help")):
        raise SystemExit(
            f"{err}\nInstall: python3 -m pip install pqcrypto pycryptodome cryptography matplotlib"
        )

BASE_DRIVER = "beccb83f839cfc59bec2ff2ead57640c6f4c9ebc0fe0750a367e14badb66e38d"
SUITE = b"MobiHeal\x01\x01"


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
    parts = [SUITE]
    for x in items:
        if isinstance(x, bytes):
            tag, data = b"B", x
        elif isinstance(x, int):
            tag, data = b"I", u64(x)
        elif isinstance(x, tuple):
            tag, data = b"L", canon(*x)
        elif hasattr(x, "fields"):
            role = b"vehicle" if type(x).__name__ in ("M0", "M2") else b"target"
            tag, data = b"M", canon(type(x).__name__.encode("ascii"), role, *x.fields())
        else:
            raise TypeError(type(x))
        parts.extend((tag, len(data).to_bytes(4, "big"), data))
    return b"".join(parts)


def mac(key, data, name, n=32):
    return KMAC256.new(key=key, data=data, mac_len=n, custom=label(name)).digest()


def keypair(alg):
    generate = getattr(alg, "keygen", None) or alg.generate_keypair
    return tuple(map(bytes, generate()))


def encaps(pk):
    encrypt = getattr(kem, "encaps", None) or kem.encrypt
    return tuple(map(bytes, encrypt(pk)))


def decaps(sk, ct):
    decrypt = getattr(kem, "decaps", None) or kem.decrypt
    return bytes(decrypt(sk, ct))


def signed(sk, data):
    return bytes(dsa.sign(sk, data))


def verify(pk, data, signature):
    try:
        valid = dsa.verify(pk, data, signature)
        if valid is False:
            raise ValueError("ML-DSA verification rejected the signature")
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


def offer_hash(rid, e, w, m0, j, nr, pk, root):
    # Eq. (6). Signed-offer baselines have an empty descriptor root.
    return h(label("OFFER-CTX") + canon(rid, e, w, h(canon(m0)), j, nr, pk, root))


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


def app_aad(group, sid, rid, epoch):
    return canon(b"active-application", group, sid, rid, epoch, 1)


def durable_wrap(db, key, aad, data):
    # Commit the reservation BEFORE encryption. A crash may waste one number.
    # SQLite atomicity does not protect against restoring an older DB snapshot.
    kid = h(label("WRAP-ID") + key)[:4]
    with atomic(db):
        db.execute("INSERT OR IGNORE INTO wrapseq VALUES(?,0)", (kid,))
        db.execute(
            "UPDATE wrapseq SET seq=seq+1 WHERE kid=? AND seq<9223372036854775807",
            (kid,),
        )
        check(
            db.execute("SELECT changes()").fetchone()[0] == 1,
            "wrapping counter exhausted",
        )
        seq = db.execute("SELECT seq FROM wrapseq WHERE kid=?", (kid,)).fetchone()[0]
    nonce = kid + u64(seq)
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
            oh = offer_hash(m1.rid, m1.e, m1.w, m0, m1.j, m1.nr, m1.pk, d.root)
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
            ct, z = encaps(m1.pk)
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
        CREATE TABLE IF NOT EXISTS wrapseq(kid BLOB PRIMARY KEY, seq INTEGER NOT NULL);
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
            oh = offer_hash(self.rid, self.e, w, m, j, nr, pk, self.d.root)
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
            if state == "done" and h(canon(m)) == old:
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
            z = decaps(sk[0], m.ct)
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
                sealed = durable_wrap(
                    self.c, self.wrap, app_aad(g, m3.sid, self.rid, self.e), key
                )
                self.timing["wrap_ms"] = elapsed(start)
                token = secrets.token_bytes(16)
            begin = clock()
            with atomic(self.c):
                self.c.execute("UPDATE pool SET state='spent',sk=NULL WHERE j=?", (j,))
                self.c.execute(
                    "UPDATE rec SET state='done',m2h=?,m3=? WHERE pid=?",
                    (h(canon(m)), m3.wire(), m.pid),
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
        row = self.c.execute("SELECT g,sealed FROM app WHERE sid=?", (sid,)).fetchone()
        check(row is not None, "missing app key")
        return unseal(self.wrap, app_aad(row[0], sid, self.rid, self.e), row[1])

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


# Local recovery messages have an explicit version, suite, type, and role.
def packet(tag, *values):
    return SUITE + b"".join(
        struct.pack(">I", len(v)) + v for v in (tag.encode("ascii"), *values)
    )


def fields(blob, expected, count=None):
    check(blob.startswith(SUITE), "wrong wire version/suite")
    p, vals = len(SUITE), []
    while p < len(blob):
        check(p + 4 <= len(blob), "short length")
        n = int.from_bytes(blob[p : p + 4], "big")
        p += 4
        check(p + n <= len(blob), "short field")
        vals.append(blob[p : p + n])
        p += n
    check(vals and vals[0] == expected.encode("ascii"), "wire type/role mismatch")
    if count is not None:
        check(len(vals) == count + 1, "field count")
    return vals[1:]


def tagged(root, tag, *args):
    body = packet(tag, *args)
    return packet(tag, *args, mac(root, h(label(tag) + body), tag))


def trusted(root, tag, obj, n):
    *parts, signature = fields(obj, tag, n + 1)
    check(hmac.compare_digest(tagged(root, tag, *parts), obj), tag + " authentication")
    return parts


def slot(n):
    return n.to_bytes(12, "big")


def envelope(root, key, chi, n, aad, clear):
    tag = f"B{n}"
    ciphertext = AESGCM(key).encrypt(slot(n), clear, aad)
    return tagged(root, tag, chi, slot(n), ciphertext)


def open_envelope(root, key, chi, n, aad, obj):
    rx, nonce, ciphertext = trusted(root, f"B{n}", obj, 3)
    check(rx == chi and nonce == slot(n), "recovery nonce or identifier")
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def prepare_meta(db):
    db.execute(
        "CREATE TABLE IF NOT EXISTS meta(name TEXT PRIMARY KEY,value BLOB NOT NULL)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS wrapseq(kid BLOB PRIMARY KEY,seq INTEGER NOT NULL)"
    )


def get(db, name):
    found = db.execute("SELECT value FROM meta WHERE name=?", (name,)).fetchone()
    return found[0] if found else None


def save(db, **items):
    db.executemany("INSERT OR REPLACE INTO meta VALUES(?,?)", items.items())


def once(db, name, obj):
    old = get(db, name)
    if old is None:
        save(db, **{name: obj})
    else:
        check(old == obj, "conflicting duplicate " + name)
    return obj


def stamp(db, name):
    if get(db, name) is None:
        save(db, **{name: u64(clock())})


class RecoveringVehicle(Vehicle):
    def gate(self, rid=None):
        if get(self.c, "b0") is not None:
            check(get(self.c, "accepted5") is not None, "recovery pending")
            if rid is not None:
                check(
                    rid in fields(get(self.c, "allowed"), "targets"),
                    "target outside active set",
                )

    def start(self, rid, w, a=0):
        with self.lock:
            self.gate(rid)
            return super().start(rid, w, a)

    def send(self, ctx, m1, d):
        with self.lock:
            self.gate(ctx["rid"])
            return super().send(ctx, m1, d)

    def accept(self, m3, hook=None):
        with self.lock:
            self.gate()
            return super().accept(m3, hook)


OLD_WINDOW, NEW_WINDOW = 200, 201
CTRL = b"CONTROL1"


def setup(folder, targets):
    ca = keypair(dsa)
    ident = VehicleIdentity.fresh()
    mkeys = keypair(dsa)
    cfg = dict(
        identity=ident,
        ca=ca,
        handle=secrets.token_bytes(16),
        sign=mkeys,
        cert=certify(ca[1], CTRL, mkeys[0]),
        cwrap=secrets.token_bytes(32),
        targets={},
        B=4,
    )
    with ExitStack() as stack:
        v = Vehicle(folder / "vehicle.db", ident, ca[0])
        stack.callback(v.close)
        prepare_meta(v.c)
        for i in range(targets):
            rid = f"RSU-{i + 1:04d}".encode()
            wrap, keys, infra = (
                secrets.token_bytes(32),
                keypair(dsa),
                secrets.token_bytes(32),
            )
            r = Target(folder / (rid.decode() + ".db"), rid, 4, "C", ca, wrap, keys)
            stack.callback(r.close)
            d = v.descriptor(r.d, rid)
            group = r.provision(v, OLD_WINDOW, 1)
            cfg["targets"][rid] = (wrap, keys, infra, group)
            if i == 0:
                first = (r, d)
        r, d = first
        ctx = v.start(r.rid, OLD_WINDOW)
        status, m1 = r.offer(ctx["m0"])
        check(status == "offered", "old offer")
        m2 = v.send(ctx, m1, d)
        status, m3, key = r.finish(m2)
        check(
            status == "complete" and r.restored(m3.sid) == key, "old target completion"
        )
        # M3 exists at the target. Intentionally drop it before vehicle acceptance.
        cfg["old_rid"] = r.rid
        cfg["old_m0"], cfg["old_m2"], cfg["old_m3"] = ctx["m0"], m2, m3
        check(v.counter == 0 and v.row()[1] is not None, "unresolved fast path")
        check(
            unseal(ident.wrap, b"pending", v.row()[1])[48:96] == m3.sid,
            "pending session identifier",
        )
    return cfg


class Recovery:
    """One unresolved exchange per fixture; target records/keys live in separate DBs.
    An external orchestrator transports byte strings; authenticated envelopes and
    each endpoint's own persisted history determine the transition.
    """

    def __init__(self, folder, cfg):
        self.folder, self.cfg = folder, cfg
        self.root = cfg["identity"].root
        self.v = RecoveringVehicle(folder / "vehicle.db", cfg["identity"], cfg["ca"][0])
        self.m = connect(folder / "msc.db")
        prepare_meta(self.m)
        self.ts = {}
        for rid, (wrap, keys, infra, g) in cfg["targets"].items():
            r = Target(
                folder / (rid.decode() + ".db"),
                rid,
                cfg["B"],
                "C",
                cfg["ca"],
                wrap,
                keys,
                reopen=True,
            )
            prepare_meta(r.c)
            self.ts[rid] = r
        self.rids = tuple(sorted(self.ts))

    def close(self):
        self.v.close()
        self.m.close()
        for r in self.ts.values():
            r.close()

    def b0(self):
        db = self.v.c
        if get(db, "b0"):
            return get(db, "b0")
        pending = unseal(self.cfg["identity"].wrap, b"pending", self.v.row()[1])
        sid = pending[48:96]
        chi = secrets.token_bytes(16)
        msg = tagged(
            self.root, "B0", self.cfg["handle"], chi, secrets.token_bytes(16), sid
        )
        with atomic(db):
            save(db, b0=msg, chi=chi)
        return msg

    def b1(self, b0):
        m = self.m
        handle, chi, nc, sid = trusted(self.root, "B0", b0, 4)
        check(
            handle == self.cfg["handle"]
            and len(chi) == len(nc) == 16
            and len(sid) == 48,
            "B0 context",
        )
        with atomic(m):
            once(m, "b0", b0)
            if get(m, "b1"):
                return get(m, "b1")
            pk, sk = keypair(kem)
            nm = secrets.token_bytes(16)
            exp = u64(int(time.time()) + 3600)
            cert = self.cfg["cert"]
            certwire = packet(
                "cert", cert.subject, cert.pk, u64(cert.expiry), cert.signature
            )
            sig = signed(
                self.cfg["sign"][1], h(packet("MSC-B1", h(b0), nm, pk, exp, certwire))
            )
            msg = packet("B1", chi, nm, pk, certwire, exp, sig)
            save(
                m,
                b1=msg,
                chi=chi,
                kemsk=seal(self.cfg["cwrap"], h(msg), sk),
                expiry=exp,
            )
            return msg

    def b2(self, b1):
        db = self.v.c
        b0 = get(db, "b0")
        chi = get(db, "chi")
        rx, nm, pk, certwire, exp, sig = fields(b1, "B1", 6)
        check(rx == chi and integer(exp) > time.time(), "B1 context/expiry")
        who, cpk, ce, cs = fields(certwire, "cert", 4)
        certify_check(Cert(who, cpk, integer(ce), cs), self.cfg["ca"][0], CTRL)
        verify(cpk, h(packet("MSC-B1", h(b0), nm, pk, exp, certwire)), sig)
        with atomic(db):
            once(db, "b1", b1)
            if get(db, "b2"):
                return get(db, "b2")
            ct, z = encaps(pk)
            kr = mac(z, h(label("BK") + canon(b0, b1, ct)), "BK")
            sid = fields(b0, "B0")[3]
            pending = self.v.retry()
            clear = packet(
                "vehicle-status",
                self.cfg["old_rid"],
                u64(OLD_WINDOW),
                u64(self.v.counter),
                u64(0),
                sid,
                h(canon(pending)),
            )
            aad = canon(b0, b1, chi, ct)
            encrypted = AESGCM(kr).encrypt(slot(2), clear, aad)
            msg = tagged(self.root, "B2", chi, ct, slot(2), encrypted)
            save(db, b2=msg, kr=seal(self.cfg["identity"].wrap, h(msg), kr))
            return msg

    def freeze(self, b2):
        rx, ct, nu, enc = trusted(self.root, "B2", b2, 4)
        check(
            rx == get(self.m, "chi") and nu == slot(2) and len(ct) == CT_N, "B2 context"
        )
        with atomic(self.m):
            once(self.m, "b2", b2)

    def validate(self, cut):
        m = self.m
        if get(m, "validated"):
            return
        b0, b1, b2 = [get(m, k) for k in ("b0", "b1", "b2")]
        chi, ct, _, encrypted = trusted(self.root, "B2", b2, 4)
        sk = unseal(self.cfg["cwrap"], h(b1), get(m, "kemsk"))
        z = decaps(sk, ct)
        cut("after_decap_before_seal")
        kr = mac(z, h(label("BK") + canon(b0, b1, ct)), "BK")
        raw = AESGCM(kr).decrypt(slot(2), encrypted, canon(b0, b1, chi, ct))
        rid, w, old, attempt, sid, md = fields(raw, "vehicle-status", 6)
        check(
            rid in self.cfg["targets"]
            and rid == self.cfg["old_rid"]
            and integer(w) == OLD_WINDOW
            and integer(old) == 0
            and integer(attempt) == 0
            and sid == fields(b0, "B0")[3]
            and len(md) == 48,
            "B2 status mapping",
        )
        aad = canon(b"msc-recovery", chi, h(b2))
        sealed = durable_wrap(m, self.cfg["cwrap"], aad, kr)
        with atomic(m):
            save(m, validated=raw, kr=sealed)
            m.execute("DELETE FROM meta WHERE name='kemsk'")

    def key(self, vehicle=False):
        db = self.v.c if vehicle else self.m
        aad = (
            h(get(db, "b2"))
            if vehicle
            else canon(b"msc-recovery", get(db, "chi"), h(get(db, "b2")))
        )
        wrap = self.cfg["identity"].wrap if vehicle else self.cfg["cwrap"]
        return unseal(wrap, aad, get(db, "kr"))

    def target_key(self, rid):
        return self.cfg["targets"][rid][2]

    def fence(self, rid):
        m, r = self.m, self.ts[rid]
        db = r.c
        infra = self.target_key(rid)
        check(get(m, "validated"), "fence before B2 validation")
        chi = get(m, "chi")
        g = self.cfg["targets"][rid][3]
        cmd = tagged(infra, "MSC-FENCE", chi, rid, g)
        rx, rr, gg = trusted(infra, "MSC-FENCE", cmd, 3)
        check(rr == r.rid and gg == g, "fence target mapping")
        with atomic(db):
            once(db, "fence-command", cmd)
            db.execute("UPDATE grp SET status='closed' WHERE g=?", (gg,))
            db.execute("UPDATE rec SET state='closed' WHERE g=?", (gg,))
            ack = tagged(infra, "RSU-FENCED", rx, rr, gg)
        check(
            trusted(infra, "RSU-FENCED", ack, 3) == [chi, rid, g],
            "wrong fence acknowledgement",
        )
        with atomic(m):
            once(m, "fence-" + rid.decode(), ack)

    def package(self):
        m = self.m
        check(
            all(get(m, "fence-" + r.decode()) for r in self.rids),
            "old target still unfenced",
        )
        with atomic(m):
            if get(m, "package"):
                return get(m, "package")
            old = integer(fields(get(m, "validated"), "vehicle-status")[2])
            counter = max(old, integer(get(m, "counter") or u64(0))) + 1
            entries = [packet("ref", rid, secrets.token_bytes(16)) for rid in self.rids]
            bundle = packet(
                "package", u64(counter), u64(NEW_WINDOW), get(m, "expiry"), *entries
            )
            save(m, package=bundle)
            return bundle

    @staticmethod
    def unpack_package(bundle):
        co, w, expiry, *refs = fields(bundle, "package")
        members = dict(fields(ref, "ref", 2) for ref in refs)
        check(
            len(members) == len(refs) and len(set(members.values())) == len(refs),
            "duplicate package reference",
        )
        return integer(co), integer(w), integer(expiry), members

    def prepare(self, rid, bundle):
        m, r = self.m, self.ts[rid]
        db = r.c
        infra = self.target_key(rid)
        chi = get(m, "chi")
        nc, w, exp, members = self.unpack_package(bundle)
        group = members[rid]
        digest = h(bundle)
        pid, a = credentials(self.root, rid, w, nc, 0)
        # The target receives only its own record and opaque package commitment.
        aad = packet("MSC-PREPARE", chi, rid, group, digest)
        cmd = seal(infra, aad, packet("record", u64(w), pid, a))
        window, p, key = fields(unseal(infra, aad, cmd), "record", 3)
        check(
            integer(window) == NEW_WINDOW and exp > time.time(), "prepare expiry/window"
        )
        with atomic(db):
            check(get(db, "fence-command") is not None, "prepare before local fence")
            if not get(db, "prepare"):
                db.execute("INSERT INTO grp VALUES(?,'prepared',0)", (group,))
                db.execute(
                    "INSERT INTO rec(pid,g,w,A,attempt,state) VALUES(?,?,?,?,0,'new')",
                    (p, group, integer(window), key),
                )
            once(db, "prepare", aad)
        ack = tagged(infra, "RSU-PREPARED", chi, rid, group, digest)
        check(
            trusted(infra, "RSU-PREPARED", ack, 4)
            == [get(m, "chi"), rid, members[rid], h(get(m, "package"))],
            "prepare acknowledgment",
        )
        with atomic(m):
            once(m, "ready-" + rid.decode(), ack)

    def b3(self):
        m = self.m
        b2 = get(m, "b2")
        bundle = get(m, "package")
        check(
            all(get(m, "ready-" + rid.decode()) for rid in self.rids),
            "waiting for target preparation",
        )
        with atomic(m):
            if get(m, "b3"):
                return get(m, "b3")
            nc, _, _, _ = self.unpack_package(bundle)
            check(nc > integer(get(m, "counter") or u64(0)), "counter fence")
            msg = envelope(self.root, self.key(), get(m, "chi"), 3, h(b2), bundle)
            save(m, b3=msg, counter=u64(nc))
            return msg

    def b4(self, b3):
        db = self.v.c
        chi = get(db, "chi")
        with atomic(db):
            if get(db, "b3"):
                check(get(db, "b3") == b3, "conflicting B3")
                return get(db, "b4")
            bundle = open_envelope(
                self.root, self.key(True), chi, 3, h(get(db, "b2")), b3
            )
            nc, w, exp, members = self.unpack_package(bundle)
            check(
                nc > self.v.counter
                and exp > time.time()
                and tuple(sorted(members)) == self.rids,
                "B3 counter or package",
            )
            msg = tagged(self.root, "B4", chi, h(b3))
            save(db, b3=b3, b4=msg, package=bundle, pending_counter=u64(nc))
            return msg

    def receive4(self, b4):
        vals = trusted(self.root, "B4", b4, 2)
        check(vals == [get(self.m, "chi"), h(get(self.m, "b3"))], "B4 binding")
        with atomic(self.m):
            once(self.m, "b4", b4)
        stamp(self.m, "time4")

    def activate_target(self, rid):
        m, r = self.m, self.ts[rid]
        db = r.c
        infra = self.target_key(rid)
        b4 = get(m, "b4")
        check(b4 is not None, "B4 pending")
        chi = get(m, "chi")
        bundle = get(m, "package")
        g = self.unpack_package(bundle)[3][rid]
        cmd = tagged(infra, "MSC-ACTIVATE", chi, rid, g, h(bundle), h(b4))
        rx, rr, gg, pd, b4h = trusted(infra, "MSC-ACTIVATE", cmd, 5)
        check(
            rr == r.rid and get(db, "prepare") == packet("MSC-PREPARE", rx, rr, gg, pd),
            "activation not prepared",
        )
        with atomic(db):
            if get(db, "act-command") is None:
                cur = db.execute(
                    "UPDATE grp SET status='idle' WHERE g=? AND status='prepared'",
                    (gg,),
                )
                check(cur.rowcount == 1, "activation state")
            once(db, "act-command", cmd)
            ack = tagged(infra, "RSU-ACTIVE", rx, rr, gg, pd, b4h)
            once(db, "act-ack", ack)
        return ack

    def ack_target(self, rid, ack):
        m = self.m
        bundle = get(m, "package")
        g = self.unpack_package(bundle)[3][rid]
        check(
            trusted(self.target_key(rid), "RSU-ACTIVE", ack, 5)
            == [get(m, "chi"), rid, g, h(bundle), h(get(m, "b4"))],
            "target acknowledgment context",
        )
        with atomic(m):
            once(m, "active-" + rid.decode(), ack)

    def b5(self):
        m = self.m
        with atomic(m):
            check(
                get(m, "b4") is not None
                and all(get(m, "active-" + rid.decode()) for rid in self.rids),
                "awaiting target acknowledgments",
            )
            if get(m, "b5"):
                return get(m, "b5")
            bundle = get(m, "package")
            nc, w, expiry, members = self.unpack_package(bundle)
            clear = packet(
                "activation",
                u64(nc),
                packet("targets", *sorted(members)),
                h(bundle),
                u64(expiry),
            )
            msg = envelope(
                self.root, self.key(), get(m, "chi"), 5, h(get(m, "b4")), clear
            )
            save(m, b5=msg)
            m.execute("DELETE FROM meta WHERE name='kr'")
            return msg

    def accept5(self, msg):
        db = self.v.c
        with self.v.lock, atomic(db):
            if get(db, "accepted5"):
                check(get(db, "accepted5") == msg, "conflicting B5 retry")
                return False
            clear = open_envelope(
                self.root, self.key(True), get(db, "chi"), 5, h(get(db, "b4")), msg
            )
            co, allowed, pd, expires = fields(clear, "activation", 4)
            nc, w, exp, members = self.unpack_package(get(db, "package"))
            check(
                integer(co) == nc > self.v.counter
                and co == get(db, "pending_counter")
                and pd == h(get(db, "package"))
                and integer(expires) == exp > time.time()
                and fields(allowed, "targets") == sorted(members),
                "B5 receipt context",
            )
            db.execute(
                "UPDATE vehicle SET c=?,pending=NULL,m3=NULL,key=NULL WHERE id=1", (nc,)
            )
            save(db, accepted5=msg, allowed=allowed)
            db.execute("DELETE FROM meta WHERE name IN ('kr','pending_counter')")
        stamp(db, "time5")
        return True

    def old_report(self):
        rid = self.cfg["old_rid"]
        r = self.ts[rid]
        g = self.cfg["targets"][rid][3]
        sid, token = r.c.execute(
            "SELECT sid,token FROM queue WHERE g=?", (g,)
        ).fetchone()
        record = r.c.execute(
            "SELECT m2h FROM rec WHERE g=? AND m3=?", (g, self.cfg["old_m3"].wire())
        ).fetchone()
        check(record and record[0], "missing durable completion commitment")
        msg = tagged(self.target_key(rid), "RSU-REPORT", rid, g, sid, token, record[0])
        rr, gg, received, _, md = trusted(self.target_key(rid), "RSU-REPORT", msg, 5)
        check(
            md == fields(get(self.m, "validated"), "vehicle-status", 6)[5],
            "report and pending M2 digest disagree",
        )
        check(
            (rr, gg, received) == (rid, g, fields(get(self.m, "b0"), "B0")[3]),
            "old report mapping",
        )
        with atomic(self.m):
            once(self.m, "old-report", msg)
            stamp(self.m, "first_report")


CUTS = (
    "after_frozen_B2",
    "after_decap_before_seal",
    "after_sealed_B2",
    "after_first_old_fence",
    "after_B3_commit",
    "after_vehicle_pending_B4",
    "after_B4_commit",
    "after_first_target_activate",
    "after_B5_commit",
    "after_vehicle_B5",
)
CASES = (
    "lost_M3",
    "lost_B5",
    "lost_B1_B3_B4",
    "reordered_target_acks",
    "delayed_old_report",
    "concurrent_attempts",
    *CUTS,
)


def expect_wait(op, reason):
    try:
        op()
    except ValueError as exc:
        check(str(exc) == reason, "unexpected rejection: " + str(exc))
        return
    raise ValueError("operation unexpectedly proceeded: " + reason)


def run_recovery(folder, cfg, case, order, armed, delay_ms):
    rec = Recovery(folder, cfg)
    try:
        m = rec.m
        v = rec.v
        vc = v.c
        stamp(vc, "start")

        def cut(name):
            if armed and case == name:
                # Uncatchable by the application; parent reopens durable state.
                os._exit(73)

        b0 = rec.b0()
        b1 = rec.b1(b0)
        if case == "lost_B1_B3_B4":
            check(rec.b1(b0) == b1, "resending B0 changed B1")
        b2 = rec.b2(b1)
        rec.freeze(b2)
        cut("after_frozen_B2")
        rec.validate(cut)
        cut("after_sealed_B2")
        if case != "delayed_old_report":
            rec.old_report()
        for i, rid in enumerate(order):
            rec.fence(rid)
            if i == 0:
                cut("after_first_old_fence")
        bundle = rec.package()
        for rid in order:
            rec.prepare(rid, bundle)
        b3 = rec.b3()
        cut("after_B3_commit")
        if case == "lost_B1_B3_B4":
            rec.freeze(b2)
            rec.validate(cut)
            check(rec.b3() == b3, "resending B2 changed B3")
        b4 = rec.b4(b3)
        cut("after_vehicle_pending_B4")
        if get(m, "b4") is None:
            expect_wait(lambda: rec.activate_target(order[0]), "B4 pending")
        if case == "lost_B1_B3_B4":
            check(rec.b4(b3) == b4, "resending B3 changed B4")
        rec.receive4(b4)
        cut("after_B4_commit")
        if get(vc, "accepted5") is None:
            check(
                v.counter == 0 and get(vc, "pending_counter") == u64(1),
                "vehicle advanced on B4",
            )
            for rid in order:
                expect_wait(lambda: v.start(rid, NEW_WINDOW), "recovery pending")
        rejections = 0
        if case == "concurrent_attempts":

            def competing(rid):
                other = RecoveringVehicle(
                    folder / "vehicle.db", cfg["identity"], cfg["ca"][0]
                )
                try:
                    gate.wait(timeout=15)
                    expect_wait(
                        lambda: other.start(rid, NEW_WINDOW), "recovery pending"
                    )
                    return 1
                finally:
                    other.close()

            gate = threading.Barrier(8)
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                rejections = sum(
                    pool.map(competing, [order[i % len(order)] for i in range(8)])
                )
        acks = {}
        for i, rid in enumerate(order):
            acks[rid] = rec.activate_target(rid)
            if i == 0:
                cut("after_first_target_activate")
        arrival = (
            list(reversed(order)) if case == "reordered_target_acks" else list(order)
        )
        for rid in arrival:
            if get(m, "active-" + rid.decode()) is None:
                expect_wait(rec.b5, "awaiting target acknowledgments")
            if case == "reordered_target_acks" and rid == arrival[-1]:
                time.sleep(delay_ms / 1000)
            rec.ack_target(rid, acks[rid])
            rec.ack_target(rid, acks[rid])
        msg = rec.b5()
        cut("after_B5_commit")
        if case == "lost_B5":
            check(
                get(vc, "accepted5") is None and v.counter == 0,
                "lost B5 activated vehicle",
            )
            time.sleep(delay_ms / 1000)
            rec.receive4(b4)
            check(rec.b5() == msg, "B5 replay changed ciphertext")
        rec.accept5(msg)
        cut("after_vehicle_B5")
        check(not rec.accept5(msg) and v.counter == 1, "duplicate B5 advanced twice")
        if case == "delayed_old_report":
            time.sleep(delay_ms / 1000)
        rec.old_report()
        rec.old_report()
        check(
            v.counter == integer(get(m, "counter")) == 1, "late report changed counter"
        )
        r = rec.ts[cfg["old_rid"]]
        check(
            r.offer(cfg["old_m0"])[0] != "offered"
            and r.finish(cfg["old_m2"])[0] == "not active",
            "old credential is live",
        )
        for rid in order:
            old_group = cfg["targets"][rid][3]
            check(
                rec.ts[rid]
                .c.execute("SELECT status FROM grp WHERE g=?", (old_group,))
                .fetchone()
                == ("closed",),
                "missing fence",
            )
        new_target = rec.ts[order[-1]]
        d = v.descriptor(new_target.d, new_target.rid)
        result = session(v, new_target, d, NEW_WINDOW)
        check(result["completed"] and v.counter == 2, "next prepared handover failed")
        sid = v.row()[2][:48]
        check(
            new_target.restored(sid) == unseal(v.id.wrap, sid, v.row()[3]),
            "stored next key disagreement",
        )
        before = v.counter
        check(not rec.accept5(msg) and v.counter == before, "late B5 regressed counter")
        starts = integer(get(vc, "start"))
        t4, t5 = (integer(get(db, k)) for db, k in ((m, "time4"), (vc, "time5")))
        report_time = integer(get(m, "first_report"))
        check(
            (report_time > t5) == (case == "delayed_old_report"),
            "unexpected report ordering",
        )
        return dict(
            b4_ms=(t4 - starts) / 1e6,
            b5_ms=(t5 - starts) / 1e6,
            b4_to_b5_ms=(t5 - t4) / 1e6,
            followup_target=new_target.rid.decode(),
            targets=len(order),
            old_groups_fenced=len(order),
            target_acks=len(acks),
            ack_arrival_order=",".join(rid.decode() for rid in arrival),
            first_report_ms=(report_time - starts) / 1e6,
            first_report_after_B5=int(report_time > t5),
            concurrent_attempts_rejected=rejections,
            old_report_idempotent=1,
            followup_key_agreement=1,
            vehicle_counter_after_B5=1,
            vehicle_counter_after_followup=v.counter,
            wire_B0=len(b0),
            wire_B1=len(b1),
            wire_B2=len(b2),
            wire_B3=len(b3),
            wire_B4=len(b4),
            wire_B5=len(msg),
        )
    finally:
        rec.close()


def recovery_child(sender, folder, cfg, case, order, armed, delay):
    try:
        sender.send(("ok", run_recovery(folder, cfg, case, order, armed, delay)))
    except Exception:
        sender.send(("error", traceback.format_exc()))
    finally:
        sender.close()


def one_trial(ctx, folder, cfg, case, rng, delay):
    order = list(cfg["targets"])
    rng.shuffle(order)

    def invoke(armed):
        rx, tx = ctx.Pipe(duplex=False)
        proc = ctx.Process(
            target=recovery_child, args=(tx, folder, cfg, case, order, armed, delay)
        )
        proc.start()
        tx.close()
        try:
            if not rx.poll(120):
                raise TimeoutError("local recovery worker exceeded 120 seconds")
            try:
                ans = rx.recv()
            except EOFError:
                ans = None
            proc.join(10)
            if proc.is_alive():
                raise TimeoutError("local recovery worker failed to exit")
            if ans and ans[0] == "error":
                raise RuntimeError(ans[1])
            return proc.exitcode, ans[1] if ans else None
        finally:
            if proc.is_alive():
                proc.terminate()
                proc.join()
            rx.close()

    code, result = invoke(case in CUTS)
    if case in CUTS:
        check(code == 73 and result is None, "crash checkpoint did not fire")
        code, result = invoke(False)
    check(code == 0 and result is not None, "missing recovery result")
    return dict(result, forced_process_exits=int(case in CUTS))


def percent(values, p):
    x = sorted(values)
    if not x:
        return None
    j = (len(x) - 1) * p
    return x[int(j)] + (x[math.ceil(j)] - x[int(j)]) * (j - int(j))


def mean_ci(by_seed):
    if len(by_seed) < 2:
        return None, None
    rng = random.Random(8703)
    boots = [
        statistics.fmean(rng.choices(by_seed, k=len(by_seed))) for _ in range(2000)
    ]
    return percent(boots, 0.025), percent(boots, 0.975)


def summarize(rows, keys, timing):
    groups = {}
    for row in rows:
        groups.setdefault(tuple(row[k] for k in keys), []).append(row)
    result = []
    for key, group in sorted(groups.items()):
        ok = [r for r in group if r["ok"]]
        vals = [r[timing] for r in ok]
        seeds = sorted(set(r["seed"] for r in ok))
        means = [
            statistics.fmean(r[timing] for r in ok if r["seed"] == s) for s in seeds
        ]
        lo, hi = mean_ci(means)
        result.append(
            dict(
                zip(keys, key),
                trials=len(group),
                passed=len(ok),
                metric=timing,
                mean_ms=statistics.fmean(vals) if vals else None,
                p50_ms=percent(vals, 0.5),
                p95_ms=percent(vals, 0.95),
                p99_ms=percent(vals, 0.99),
                seeds_with_success=len(seeds),
                seed_ci_low_ms=lo,
                seed_ci_high_ms=hi,
            )
        )
    return result


def write_csv(path, rows):
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(rows)


def dump(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n")


def filehash(path):
    value = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            value.update(chunk)
    return value.hexdigest()


def fast_run(folder, seed, mode, count, pool_size, warmups):
    # One target, pre-validated descriptor, one cold setup, all provisioned
    # outside timed intervals. Warm-ups are excluded from measurements.
    records = []
    with pair(folder, B=pool_size, mode=mode) as (v, r, d):
        for trial in range(-warmups, count):
            window = 10_000 + trial
            r.provision(v, window, 1)
            try:
                row = dict(session(v, r, d, window), ok=True, error="")
            except Exception as exc:
                row = dict(ok=False, error=repr(exc))
            if trial >= 0:
                records.append(
                    dict(seed=seed, mode=mode, B=pool_size, trial=trial, **row)
                )
            elif not row["ok"]:
                raise RuntimeError("warm-up failed: " + row["error"])
    return records


def open_loop(folder, seed, rate, count, workers, B):
    # Scheduled arrival times depend only on offered rate. Every attempted job
    # (including scheduler lag, worker queuing, failure and drain) is retained.
    ca = keypair(dsa)
    vehicles = []
    rows = []
    with ExitStack() as stack:
        target = Target(folder / "shared.db", RID, B, "C", ca, secrets.token_bytes(32))
        stack.callback(target.close)
        for j in range(count):
            v = Vehicle(folder / f"v{j}.db", VehicleIdentity.fresh(), ca[0])
            stack.callback(v.close)
            vehicles.append(v)
            v.descriptor(target.d, RID)
            target.provision(v, 6000 + j, 1)

        def job(i, due, submit, start):
            begin = clock()
            try:
                out = session(vehicles[i], target, target.d, 6000 + i)
                ok = bool(out["completed"])
                error = ""
            except Exception as exc:
                ok = False
                error = repr(exc)
            end = clock()
            return dict(
                seed=seed,
                rate_hz=rate,
                workers=workers,
                trial=i,
                ok=ok,
                error=error,
                due_ms=(due - start) / 1e6,
                offered_ms=(submit - start) / 1e6,
                worker_start_ms=(begin - start) / 1e6,
                end_ms=(end - start) / 1e6,
                issuer_lag_ms=(submit - due) / 1e6,
                waiting_ms=(begin - submit) / 1e6,
                service_ms=(end - begin) / 1e6,
                arrival_to_end_ms=(end - due) / 1e6,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            jobs = []
            start = clock()
            for i in range(count):
                due = start + round(i * 1e9 / rate)
                wait = (due - clock()) / 1e9
                if wait > 0:
                    time.sleep(wait)
                now = clock()
                jobs.append(executor.submit(job, i, due, now, start))
            rows = [f.result() for f in jobs]
    return rows


def replay_trace(path, source, stage, retries, dwell, rto):
    if not source.strip():
        raise ValueError(
            "Supply --trace-source to identify the external capture and its calibration."
        )
    traces = {}
    with path.open(newline="", encoding="utf-8-sig") as f:
        for line, r in enumerate(csv.DictReader(f), 2):
            key = r["trace_id"]
            d = r["direction"].strip()
            t = float(r["offset_ms"])
            val = r["delivered"].strip()
            delay = float(r["delay_ms"] or 0)
            seq = traces.setdefault(key, [])
            check(
                key
                and d in ("up", "down")
                and val in ("0", "1")
                and math.isfinite(t)
                and t >= 0
                and math.isfinite(delay)
                and delay >= 0
                and (val == "0" or r["delay_ms"].strip())
                and (not seq or t >= seq[-1][0]),
                f"invalid capture row {line}",
            )
            seq.append((t, d, val == "1", delay))
    check(bool(traces), "empty capture")
    rows = []
    for tid, series in traces.items():
        # One four-message session per capture. Preserve ordering, gaps and direction.
        pos = 0
        origin = series[0][0]
        now = origin
        attempts = 0
        cause = "completed"
        for i, d in enumerate(("up", "down", "up", "down")):
            now += stage[i]
            for _ in range(retries + 1):
                if now - origin > dwell:
                    cause = "dwell"
                    break
                while pos < len(series) and (
                    series[pos][0] < now or series[pos][1] != d
                ):
                    pos += 1
                if pos == len(series):
                    cause = "trace exhausted"
                    break
                t, _, delivered, delay = series[pos]
                pos += 1
                if t - origin > dwell:
                    cause = "dwell"
                    break
                attempts += 1
                now = t + (delay if delivered else rto)
                if now - origin > dwell:
                    cause = "dwell"
                    break
                if delivered:
                    break
            else:
                cause = "retry limit"
            if cause != "completed":
                break
        if cause == "completed":
            now += stage[4]
            if now - origin > dwell:
                cause = "dwell"
        rows.append(
            dict(
                trace_id=tid,
                source=source,
                outcome=cause,
                attempts=attempts,
                latency_ms=now - origin if cause == "completed" else None,
            )
        )
    return rows


def wrap_crash(path, key):
    db = connect(path)
    prepare_meta(db)
    durable_wrap(db, key, b"probe-record", b"unpublished")
    os._exit(74)


def storage_probe(ctx, folder):
    """Reserve and abandon a nonce in an abruptly exited process, then reopen."""
    path = folder / "wrap.db"
    key = secrets.token_bytes(32)
    aad = app_aad(b"group", b"session", RID, 1)
    db = connect(path)
    prepare_meta(db)
    try:
        first = durable_wrap(db, key, aad, b"first")
    finally:
        db.close()
    proc = ctx.Process(target=wrap_crash, args=(path, key))
    proc.start()
    proc.join(30)
    if proc.is_alive():
        proc.terminate()
        proc.join()
        raise TimeoutError("storage probe child")
    check(proc.exitcode == 74, "storage probe termination")
    db = connect(path)
    try:
        burned = db.execute("SELECT seq FROM wrapseq").fetchone()[0]
        final = durable_wrap(db, key, aad, b"third")
        check(
            first[:4] == final[:4]
            and (integer(first[4:12]), burned, integer(final[4:12])) == (1, 2, 3),
            "storage nonce reused",
        )
        check(unseal(key, aad, final) == b"third", "storage key restore")
        from cryptography.exceptions import InvalidTag

        try:
            unseal(key, app_aad(b"other", b"session", RID, 1), final)
        except InvalidTag:
            pass
        else:
            raise ValueError("record substitution accepted")
        return dict(
            first_nonce_counter=1,
            abandoned_reservation=burned,
            reopened_nonce_counter=3,
            record_binding_verified=True,
            scope="Native SQLite process exit and logical reopen with the same external key; no physical rollback or erasure.",
        )
    finally:
        db.close()


def offer_vector():
    """Independent fixture encoder; field inclusion and order are tested individually."""

    def encode(parts):
        result = bytearray(SUITE)
        for tag, raw in parts:
            result.extend(tag)
            result.extend(len(raw).to_bytes(4, "big"))
            result.extend(raw)
        return bytes(result)

    def byte(x):
        return (b"B", x)

    def num(x):
        return (b"I", x.to_bytes(8, "big"))

    m0 = M0(bytes(range(16)), 17, bytes(range(16, 32)), bytes(range(32)))
    rid = b"RSU-0011"
    pk = b"\x21" * PK_N
    nr = b"\x45" * 16
    root = b"\x63" * 48
    body = encode(
        [
            byte(b"M0"),
            byte(b"vehicle"),
            byte(m0.pid),
            num(17),
            byte(m0.n0),
            byte(m0.tag),
        ]
    )
    mhash = hashlib.sha3_384(encode([(b"M", body)])).digest()
    raw = encode(
        [
            byte(rid),
            num(7),
            num(17),
            byte(mhash),
            num(3),
            byte(nr),
            byte(pk),
            byte(root),
        ]
    )
    expect = hashlib.sha3_384(b"MOBIHEAL-OFFER-CTX" + raw).digest()
    args = (rid, 7, 17, m0, 3, nr, pk, root)
    check(offer_hash(*args) == expect, "Equation (6) independent encoder mismatch")
    substitutions = (
        b"RSU-0012",
        8,
        18,
        replace(m0, n0=bytes(16)),
        4,
        bytes(16),
        bytes(PK_N),
        bytes(48),
    )
    names = (
        "target",
        "epoch",
        "window",
        "request",
        "index",
        "RSU nonce",
        "public key",
        "descriptor root",
    )
    for i, value in enumerate(substitutions):
        variant = list(args)
        variant[i] = value
        check(offer_hash(*variant) != expect, "offer field failed to bind: " + names[i])
    return dict(
        canonical_M0_hash=mhash.hex(),
        offer_hash=expect.hex(),
        changed_fields=names,
        serialization="MobiHeal version 1, suite 1, big-endian typed length fields; transmitted fast-path byte counts use compact wire encoding.",
    )


def archive_audit(archive):
    """Verify every listed file in-place, then recompute manuscript headline values."""
    quoted = {"A": 5.344, "C": 5.439, "P": 11.083, "S": 22.635}
    with zipfile.ZipFile(archive) as z:
        names = z.namelist()
        check(len(names) == len(set(names)), "duplicate ZIP member")
        manifests = [n for n in names if Path(n).name == "manifest.json"]
        check(len(manifests) == 1, "expected one experiment manifest in ZIP")
        pref = manifests[0][: -len("manifest.json")]
        manifest = json.loads(z.read(manifests[0]))
        check(isinstance(manifest, dict) and manifest, "invalid manifest")
        missing = []
        wrong = []
        for name, expected in manifest.items():
            check(
                not Path(name).is_absolute() and ".." not in Path(name).parts,
                "invalid manifest member",
            )
            if pref + name not in names:
                missing.append(name)
                continue
            digest = hashlib.sha256()
            with z.open(pref + name) as f:
                for block in iter(lambda: f.read(1 << 20), b""):
                    digest.update(block)
            if digest.hexdigest() != expected:
                wrong.append(name)
        needed = {"environment.json", "handover_raw.csv", "restart_raw.csv"}
        check(needed <= set(manifest), "inputs missing from the manifest")
        check(
            not missing and not wrong,
            f"archive integrity error: absent={missing}, mismatched={wrong}",
        )

        def readcsv(name):
            with z.open(pref + name) as f:
                return list(csv.DictReader(io.TextIOWrapper(f, encoding="utf-8-sig")))

        hands = readcsv("handover_raw.csv")
        rests = readcsv("restart_raw.csv")
        env = json.loads(z.read(pref + "environment.json"))
        rows = []
        for mode, number in quoted.items():
            completed = [
                r
                for r in hands
                if r["mode"] == mode and r["completed"].lower() in ("1", "true")
            ]
            check(bool(completed), "missing successful native mode " + mode)
            mean = statistics.fmean(float(r["local_ms"]) for r in completed)
            rows.append(
                dict(
                    claim="mean local ms, " + mode,
                    quoted=number,
                    derived=mean,
                    matches=f"{mean:.3f}" == f"{number:.3f}",
                    n=len(completed),
                )
            )
        c = [r for r in hands if r["mode"] == "C"]
        rows.append(
            dict(
                claim="C warm encoded bytes every trial",
                quoted=3064,
                derived=sorted({int(r["warm_bytes"]) for r in c}),
                matches=bool(c) and all(int(r["warm_bytes"]) == 3064 for r in c),
                n=len(c),
            )
        )
        passed = sum(r["passed"].lower() in ("1", "true") for r in rests)
        rows.append(
            dict(
                claim="process restart passes / trials",
                quoted="240/240",
                derived=f"{passed}/{len(rests)}",
                matches=passed == len(rests) == 240,
                n=len(rests),
            )
        )
        return dict(
            file=archive.name,
            archive_sha256=filehash(archive),
            hashed_members=len(manifest),
            source_environment=env,
            comparisons=rows,
            matches_all=all(r["matches"] for r in rows),
            scope="Archived source values; new experiment runs have separate denominators and timings.",
        )


def project_inventory(root):
    import re

    main = (root / "main.tex").resolve()
    content = main.read_text()
    content = "\n".join(
        re.split(r"(?<!\\)%", line, 1)[0] for line in content.splitlines()
    )
    items = []
    for kind, body in re.findall(
        r"\\begin\{(figure\*?|table\*?)\}(.*?)\\end\{\1\}", content, re.S
    ):
        labels = re.findall(r"\\label\{([^}]+)\}", body)
        images = re.findall(r"\\includegraphics(?:\[[^\]]*\])?\{([^}]+)\}", body)
        files = {}
        for image in images:
            p = (root / image).resolve()
            if not p.suffix and not p.exists():
                p = p.with_suffix(".pdf")
            check(p.is_relative_to(root.resolve()), "asset outside supplied project")
            files[image] = filehash(p) if p.is_file() else "missing"
        items.append(dict(kind=kind, label=labels, assets=files))
    return dict(
        main_sha256=filehash(main),
        items=items,
        scope="Single main.tex float inventory and asset bytes. Numerical agreement requires a raw-data mapping for each float.",
    )


def hardware_evidence(path):
    """Validate references to independently collected instrument evidence; no device actuation."""
    result = []
    seen = set()
    with path.open(newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            key = (r["kind"], r["trial_id"], r["device"])
            check(
                all(key)
                and key not in seen
                and key[0] in ("power_cut", "anti_rollback", "erasure"),
                "bad external experiment identity",
            )
            seen.add(key)
            log = (path.parent / r["artifact"]).resolve()
            check(
                log.is_relative_to(path.parent.resolve())
                and log.is_file()
                and filehash(log) == r["sha256"],
                "hardware evidence digest mismatch",
            )
            check(
                r["expected"].strip() and r["observed"].strip(),
                "missing hardware observation",
            )
            result.append(
                dict(
                    kind=key[0],
                    trial_id=key[1],
                    device=key[2],
                    artifact=r["artifact"],
                    sha256=r["sha256"],
                    expected=r["expected"],
                    observed=r["observed"],
                    reported_match=r["observed"] == r["expected"],
                )
            )
    check(result, "empty hardware evidence index")
    return result


def render(out, ctl, fast, load, load_raw):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update(
        {
            "font.size": 8,
            "pdf.fonttype": 42,
            "axes.spines.top": False,
            "axes.spines.right": False,
        }
    )

    def fmt(v):
        return "n/a" if v is None else f"{v:.3f}"

    def escape(s):
        return str(s).replace("_", r"\_")

    tables = []

    def table(caption, columns, rows):
        lines = [
            r"\begin{table}[t]",
            r"\centering\footnotesize",
            r"\caption{" + caption + "}",
            r"\begin{tabular}{l" + "r" * (len(columns) - 1) + "}",
            r"\hline",
            " & ".join(columns) + r" \\",
            r"\hline",
        ]
        lines.extend(" & ".join(escape(v) for v in row) + r" \\" for row in rows)
        tables.extend(lines + [r"\hline", r"\end{tabular}", r"\end{table}", ""])

    table(
        "Local controller recovery to durable vehicle acceptance of the final receipt. Times in ms.",
        ["Scenario", "Passed/trials", "Mean", "p95"],
        [
            (
                r["case"],
                f"{r['passed']}/{r['trials']}",
                fmt(r["mean_ms"]),
                fmt(r["p95_ms"]),
            )
            for r in ctl
        ],
    )
    table(
        "Native warm-cache endpoint processing in this run. Times in ms.",
        ["Mode", "Passed/trials", "Mean", "p95"],
        [
            (
                r["mode"],
                f"{r['passed']}/{r['trials']}",
                fmt(r["mean_ms"]),
                fmt(r["p95_ms"]),
            )
            for r in fast
        ],
    )
    table(
        "Open-loop shared-target measurements from scheduled arrival to durable acceptance. Times in ms.",
        ["Offered/s", "Passed/trials", "Mean", "p95"],
        [
            (
                r["rate_hz"],
                f"{r['passed']}/{r['trials']}",
                fmt(r["mean_ms"]),
                fmt(r["p95_ms"]),
            )
            for r in load
        ],
    )
    (out / "tables.tex").write_text("\n".join(tables) + "\n")
    specs = (
        ("controller", ctl, "case", "B5 acceptance from recovery start (ms)"),
        ("fastpath", fast, "mode", "Local processing (ms)"),
        ("open_loop", load, "rate_hz", "Scheduled arrival to completion (ms)"),
    )
    graphdir = out / "graphs"
    graphdir.mkdir()
    for name, rows, key, xlabel in specs:
        rows = [r for r in rows if r["passed"]]
        if not rows:
            continue
        fig, ax = plt.subplots(
            figsize=(5.8, max(2.2, len(rows) * 0.31 + 1.0)), layout="constrained"
        )
        ax.scatter(
            [r["mean_ms"] for r in rows],
            range(len(rows)),
            s=20,
            color="#174e6b",
            label="Mean",
        )
        ax.scatter(
            [r["p95_ms"] for r in rows],
            range(len(rows)),
            s=25,
            marker="|",
            color="#ac4a23",
            label="95th percentile",
        )
        ax.set_yticks(range(len(rows)), [str(r[key]).replace("_", " ") for r in rows])
        ax.invert_yaxis()
        ax.set_xlim(left=0)
        ax.set_xlabel(xlabel)
        ax.grid(axis="x", alpha=0.25)
        ax.legend(fontsize=7, loc="best")
        if name == "open_loop":
            ax.set_ylabel("Offered handovers/s")
        fig.savefig(graphdir / (name + ".pdf"))
        plt.close(fig)
    with zipfile.ZipFile(
        out / "graph.zip", "w", compression=zipfile.ZIP_DEFLATED
    ) as archive:
        for p in sorted(graphdir.glob("*.pdf")):
            archive.write(p, "graphs/remaining_" + p.name)
    batches = []
    for seed, rate in sorted({(r["seed"], r["rate_hz"]) for r in load_raw}):
        cell = [r for r in load_raw if (r["seed"], r["rate_hz"]) == (seed, rate)]
        horizon = len(cell) * 1000 / rate
        end = max(r["end_ms"] for r in cell)
        ok = [r for r in cell if r["ok"]]
        batches.append(
            dict(
                seed=seed,
                rate_hz=rate,
                offered=len(cell),
                completed=len(ok),
                completed_by_offer_window=sum(r["end_ms"] <= horizon for r in ok),
                offer_window_ms=horizon,
                last_completion_ms=end,
                served_per_s_over_offer_and_drain=len(ok) * 1000 / max(horizon, end),
                queue_p95_ms=percent([r["waiting_ms"] for r in cell], 0.95),
                issuer_lag_p95_ms=percent([r["issuer_lag_ms"] for r in cell], 0.95),
            )
        )
    write_csv(out / "open_loop_rates.csv", batches)


def workstation():
    cpu = platform.processor() or platform.machine()
    cpu_path = Path("/proc/cpuinfo")
    if cpu_path.is_file():
        cpu = next(
            (
                row.partition(":")[2].strip()
                for row in cpu_path.read_text().splitlines()
                if row.startswith("model name")
            ),
            cpu,
        )
    memory = None
    mem_path = Path("/proc/meminfo")
    if mem_path.is_file():
        memory = next(
            (
                int(row.split()[1]) * 1024
                for row in mem_path.read_text().splitlines()
                if row.startswith("MemTotal:")
            ),
            None,
        )
    try:
        os_name = platform.freedesktop_os_release().get(
            "PRETTY_NAME", platform.system()
        )
    except (OSError, AttributeError):
        os_name = platform.platform()
    devices = []
    status = "nvidia-smi unavailable"
    exe = shutil.which("nvidia-smi")
    if exe:
        try:
            run = subprocess.run(
                [
                    exe,
                    "--query-gpu=name,driver_version,memory.total",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            status = (
                "detected"
                if run.returncode == 0
                else f"driver query failed ({run.returncode})"
            )
            if run.returncode == 0:
                for row in csv.reader(run.stdout.splitlines(), skipinitialspace=True):
                    if len(row) == 3:
                        name, driver, total = (x.strip() for x in row)
                        devices.append(
                            {
                                "model": name,
                                "driver": driver,
                                "memory_mib": int(total) if total.isdigit() else total,
                            }
                        )
                if not devices:
                    status = "no readable device record"
        except (OSError, subprocess.TimeoutExpired):
            status = "driver query unavailable"
    return dict(
        cpu=cpu,
        os=os_name,
        kernel=platform.release(),
        logical_cpus=os.cpu_count(),
        os_visible_memory_bytes=memory,
        nvidia_query=status,
        gpus=devices,
        experiment_backend="CPU",
        gpu_acceleration_used=False,
    )


def host_info():
    import sysconfig

    versions = {
        p: importlib.metadata.version(p)
        for p in ("pqcrypto", "pycryptodome", "cryptography", "matplotlib")
    }
    return dict(
        python=sys.version,
        platform=platform.platform(),
        workstation=workstation(),
        sqlite=sqlite3.sqlite_version,
        dependencies=versions,
        python_platform=sysconfig.get_platform(),
        base_driver_sha256=BASE_DRIVER,
    )


def main():
    ap = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter, description=__doc__
    )
    ap.add_argument("--out", type=Path, default=Path("paper_results_runs"))
    ap.add_argument(
        "--quick",
        action="store_true",
        help="Smoke test: two seeds and smaller fast-path pools",
    )
    ap.add_argument(
        "--seeds",
        type=int,
        help="Number of independent schedule seeds starting at 2601",
    )
    ap.add_argument(
        "--trials",
        type=int,
        help="Controller repetitions per seed per scenario (default 1)",
    )
    ap.add_argument("--targets", type=int, choices=range(2, 9), default=2)
    ap.add_argument(
        "--rates",
        nargs="+",
        type=float,
        help="Fixed arrivals/second for the open-loop test",
    )
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--load-count", type=int, help="Arrivals per rate and seed")
    ap.add_argument("--fast-count", type=int, help="Fast-path trials per mode and seed")
    ap.add_argument(
        "--pool", type=int, help="Fast-path and shared-load pool size (default 1024)"
    )
    ap.add_argument(
        "--delay-ms",
        type=float,
        default=20,
        help="Controlled late acknowledgment or report delay",
    )
    ap.add_argument(
        "--archive",
        type=Path,
        help="Archived native-results ZIP with manifest to compare with quoted values",
    )
    ap.add_argument(
        "--project",
        type=Path,
        help="Overleaf folder with main.tex, for a figure/table inventory",
    )
    ap.add_argument(
        "--trace", type=Path, help="External whole-message radio opportunity CSV"
    )
    ap.add_argument(
        "--trace-source",
        default="",
        help="Capture identity, radio technology and calibration details",
    )
    ap.add_argument("--dwell-ms", type=float, default=1000)
    ap.add_argument("--rto-ms", type=float, default=30)
    ap.add_argument(
        "--retries",
        type=int,
        default=4,
        help="Retransmissions after the first attempt per message",
    )
    ap.add_argument(
        "--hardware-index",
        type=Path,
        help="CSV of kind,trial_id,device,artifact,sha256,expected,observed and local external evidence files",
    )
    a = ap.parse_args()
    seeds = a.seeds if a.seeds is not None else (2 if a.quick else 10)
    repeats = a.trials if a.trials is not None else 1
    count = a.fast_count if a.fast_count is not None else (3 if a.quick else 100)
    load_n = a.load_count if a.load_count is not None else (12 if a.quick else 64)
    B = a.pool if a.pool is not None else (16 if a.quick else 1024)
    rates = a.rates or ([25, 400] if a.quick else [25, 100, 400])
    warmups = 1 if a.quick else 10
    if (
        min(seeds, repeats, count, load_n, a.workers) < 1
        or B < max(count + warmups, load_n)
        or B & (B - 1)
    ):
        ap.error(
            "Positive counts required; choose a power-of-two pool covering fast trials plus warm-ups, and all arrivals."
        )
    if any(not math.isfinite(r) or r <= 0 for r in rates) or len(set(rates)) != len(
        rates
    ):
        ap.error("Rates must be finite, unique and positive.")
    if (
        a.retries < 0
        or any(not math.isfinite(x) or x <= 0 for x in (a.rto_ms, a.dwell_ms))
        or not math.isfinite(a.delay_ms)
        or a.delay_ms < 0
        or (a.trace and not a.trace_source.strip())
    ):
        ap.error(
            "Check timing parameters and supply --trace-source with any external capture."
        )
    a.out.mkdir(parents=True, exist_ok=True)
    out = Path(
        tempfile.mkdtemp(
            prefix=time.strftime("%Y%m%dT%H%M%SZ-", time.gmtime()), dir=a.out
        )
    ).resolve()
    print("Results:", out, flush=True)
    shutil.copyfile(__file__, out / Path(__file__).name)
    opts = {k: (str(v) if isinstance(v, Path) else v) for k, v in vars(a).items()}
    opts.update(
        seed_list=list(range(2601, 2601 + seeds)),
        repetitions=repeats,
        pool=B,
        warmups=warmups,
        fast_n=count,
        arrivals=load_n,
        rates=rates,
        command=sys.argv,
    )
    dump(out / "config.json", opts)
    exitcode = 0
    try:
        environment = host_info()
        dump(out / "environment.json", environment)
        machine = environment["workstation"]
        pieces = [machine["cpu"]]
        if machine["os_visible_memory_bytes"]:
            pieces.append(
                f"{machine['os_visible_memory_bytes'] / 2**30:.1f} GiB of OS-visible RAM"
            )
        pieces.extend(g["model"] for g in machine["gpus"])
        description = ", ".join(pieces)
        line = f"The experiments used the CPU of a workstation running {machine['os']} (kernel {machine['kernel']}) with {description}."
        substitutions = {
            "\\": r"\textbackslash{}",
            "&": r"\&",
            "%": r"\%",
            "$": r"\$",
            "#": r"\#",
            "_": r"\_",
            "{": r"\{",
            "}": r"\}",
            "~": r"\textasciitilde{}",
            "^": r"\textasciicircum{}",
        }
        (out / "system.tex").write_text(
            "".join(substitutions.get(c, c) for c in line) + "\n"
        )
        dump(out / "equation6_vector.json", offer_vector())
        ctl = []
        native = []
        offered = []
        ctx = multiprocessing.get_context(
            "spawn" if os.name == "nt" or sys.platform == "darwin" else "fork"
        )
        with tempfile.TemporaryDirectory(dir=out) as td:
            dump(out / "storage_wrap_probe.json", storage_probe(ctx, Path(td)))
        # Store only results. Experiment databases and keys belong to disposable fixtures.
        for seed in opts["seed_list"]:
            rng = random.Random(seed)
            cases = list(CASES)
            rng.shuffle(cases)
            for case in cases:
                for i in range(repeats):
                    row = dict(seed=seed, trial=i, case=case, ok=False, error="")
                    try:
                        with tempfile.TemporaryDirectory(dir=out) as td:
                            folder = Path(td)
                            row.update(
                                one_trial(
                                    ctx,
                                    folder,
                                    setup(folder, a.targets),
                                    case,
                                    rng,
                                    a.delay_ms,
                                ),
                                ok=True,
                            )
                    except Exception:
                        row["error"] = traceback.format_exc()
                    ctl.append(row)
            write_csv(out / "controller_raw.csv", ctl)
            modes = ["A", "C", "P", "S"]
            rng.shuffle(modes)
            for mode in modes:
                with tempfile.TemporaryDirectory(dir=out) as td:
                    native.extend(fast_run(Path(td), seed, mode, count, B, warmups))
            write_csv(out / "fastpath_raw.csv", native)
            perm = list(rates)
            rng.shuffle(perm)
            for rate in perm:
                with tempfile.TemporaryDirectory(dir=out) as td:
                    offered.extend(
                        open_loop(Path(td), seed, rate, load_n, a.workers, B)
                    )
            write_csv(out / "open_loop_raw.csv", offered)
            print(
                f"Seed {seed}: {len(ctl)} controller trials, {len(native)} fast-path trials, {len(offered)} scheduled arrivals cumulative",
                flush=True,
            )
        cs = summarize(ctl, ["case"], "b5_ms")
        fs = summarize(native, ["mode"], "local_ms")
        ls = summarize(offered, ["rate_hz"], "arrival_to_end_ms")
        write_csv(out / "controller_summary.csv", cs)
        write_csv(out / "controller_b4_summary.csv", summarize(ctl, ["case"], "b4_ms"))
        write_csv(out / "fastpath_summary.csv", fs)
        write_csv(out / "open_loop_summary.csv", ls)
        render(out, cs, fs, ls, offered)
        scope = dict(
            controller="Single host, in-process dispatch. Separate durable stores per role. All selected targets must acknowledge. Each fixture has one unresolved session, one controller exchange and one subsequent handover.",
            restarts="Abrupt exit of the local fixture process and restart from SQLite FULL/WAL. All process-local keys are re-supplied by the fixture. Hardware erasure, physical power cuts and rollback resistance require external instrument evidence.",
            fastpath="New version with full Equation (6) fields and target application-record wrapping counter. Local processing; timings belong to the recorded host.",
            load="Open-loop constant-rate arrivals, finite offered window plus drain, preprovisioned vehicles, shared target. Queue and generator lateness recorded separately.",
            radio="No external trace supplied",
            hardware="No external instrument evidence supplied",
            archive="No historical archive supplied",
            project="No Overleaf project supplied",
        )
        if a.trace:
            c = [r for r in native if r["mode"] == "C" and r["ok"]]
            check(c, "no measured C stages available for trace replay")
            means = [statistics.fmean(r[k] for r in c) for k in STAGES]
            trace = replay_trace(
                a.trace, a.trace_source, means, a.retries, a.dwell_ms, a.rto_ms
            )
            write_csv(out / "trace_replay.csv", trace)
            scope["radio"] = dict(
                input_sha256=filehash(a.trace),
                source=a.trace_source,
                stage_means_ms=means,
                interpretation="Offline replay at recorded whole-message opportunities; one handover per trace; native stage means and configured retry timers.",
            )
        if a.hardware_index:
            items = hardware_evidence(a.hardware_index)
            write_csv(out / "hardware_observations.csv", items)
            scope["hardware"] = dict(
                index_sha256=filehash(a.hardware_index),
                records=len(items),
                status="Externally supplied observations with verified attachment hashes.",
            )
        if a.project:
            inventory = project_inventory(a.project)
            dump(out / "project_inventory.json", inventory)
            scope["project"] = inventory["scope"]
        if a.archive:
            result = archive_audit(a.archive)
            dump(out / "archive_audit.json", result)
            scope["archive"] = dict(
                matches_all=result["matches_all"], comparisons=result["comparisons"]
            )
            if not result["matches_all"]:
                exitcode = 3
        counts = {
            name: dict(passed=sum(r["ok"] for r in rows), total=len(rows))
            for name, rows in (
                ("controller", ctl),
                ("fastpath", native),
                ("open_loop", offered),
            )
        }
        if any(x["passed"] != x["total"] for x in counts.values()):
            exitcode = 1
        dump(
            out / "summary.json",
            dict(counts=counts, evidence=scope, exit_code=exitcode),
        )
        print(json.dumps(counts), flush=True)
        if exitcode == 3:
            print(
                "Historical archive differs from the manuscript. See archive_audit.json."
            )
    except Exception:
        (out / "error.log").write_text(traceback.format_exc())
        traceback.print_exc()
        exitcode = 1
    finally:
        dump(
            out / "manifest.json",
            {
                str(p.relative_to(out)): filehash(p)
                for p in sorted(out.rglob("*"))
                if p.is_file()
            },
        )
    return exitcode


if __name__ == "__main__":
    sys.exit(main())
