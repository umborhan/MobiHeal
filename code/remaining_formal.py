#!/usr/bin/env python3
"""MobiHeal TIFS extension: finite controller verification and symbolic privacy.

    python3 remaining_formal.py --proverif /path/to/proverif
    python3 remaining_formal.py --targets 3 --seconds 1800 --memory-mib 3072

Python 3.10+, z3-solver (pip) and ProVerif 2.05 (separate binary, on PATH or specified above).
No project files are needed. A unique output directory contains the source, models,
complete solver logs, reachability witnesses, bounds, CSV, and a SHA-256 manifest.
Exit 0 = all requested checks conclusive and as expected; 2 = open/resource/
unavailable; 1 = failed check/tool error. The exhaustive controller check has
finite, declared bounds. The passive and active privacy experiments have different
schedules. None of these is a computational proof or a physical erasure audit.
"""

import argparse
import csv
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import deque
from dataclasses import dataclass, replace
from fractions import Fraction
from pathlib import Path

SOURCE_DRIVER_SHA256 = (
    "de341e3f558b9f7ef64e9dfac86605119346fc420d92648f6c5b36dd5c2dea9b"
)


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


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def sha(path):
    with path.open("rb") as f:
        digest = hashlib.sha256()
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class State:
    # One outstanding old handover, two competing recovery identifiers, one generation.
    owner: int = 0
    stage: int = 0  # 0 lost M3, 1 B1, 2 frozen B2, 3 sealed B2, 4 B3, 5 B4, 6 B5 issued
    fenced: int = 0
    prepared: int = 0
    enabled: int = 0
    acked: int = 0
    b4_received: bool = False
    installed: bool = False
    active: bool = False
    msc_counter: int = 0
    vehicle_counter: int = 0
    used: int = 0  # bitmap of the single chosen follow-up target
    report: bool = False
    offline: int = 0  # 1 MSC, 2 vehicle; target i is 3+i


def edges(s, n):
    all_targets = (1 << n) - 1
    if s.offline:
        # One actor restart at a time. State above the volatile boundary is durable.
        yield "reopen actor", replace(s, offline=0)
    if not s.offline:
        for role in range(1, 3 + n):
            yield f"stop actor {role}", replace(s, offline=role)
    msc, vehicle = s.offline != 1, s.offline != 2
    if msc and not s.report:
        yield "deliver old completion report", replace(s, report=True)
    if s.stage == 0 and msc and vehicle:
        for owner in (1, 2):
            yield f"admit recovery {owner}", replace(s, owner=owner, stage=1)
    if s.stage == 1 and msc and vehicle:
        yield "authenticate and freeze B2", replace(s, stage=2)
    if s.stage == 2 and msc:
        yield "commit sealed B2 status", replace(s, stage=3)
    for t in range(n):
        bit = 1 << t
        if s.offline == t + 3:
            continue
        if msc and s.stage == 3 and not s.fenced & bit:
            yield f"fence {t}", replace(s, fenced=s.fenced | bit)
        if msc and s.stage == 3 and s.fenced == all_targets and not s.prepared & bit:
            yield f"prepare {t}", replace(s, prepared=s.prepared | bit)
        if s.b4_received and msc and s.prepared & bit and not s.enabled & bit:
            yield f"enable {t}", replace(s, enabled=s.enabled | bit)
        if msc and s.enabled & bit and not s.acked & bit:
            yield f"deliver target acknowledgment {t}", replace(s, acked=s.acked | bit)
        if vehicle and s.active and s.enabled & bit and not s.used:
            yield (
                f"complete next handover at {t}",
                replace(s, used=bit, vehicle_counter=2),
            )
    if msc and s.stage == 3 and s.prepared == all_targets:
        yield "commit B3", replace(s, stage=4, msc_counter=1)
    if vehicle and s.stage == 4:
        yield "persist pending counter and B4", replace(s, stage=5, installed=True)
    if msc and s.stage == 5 and not s.b4_received:
        yield "deliver B4", replace(s, b4_received=True)
    if msc and s.stage == 5 and s.acked == all_targets:
        yield "issue B5", replace(s, stage=6)
    if vehicle and s.stage == 6 and not s.active:
        yield "accept B5", replace(s, active=True, vehicle_counter=1)
    # Lost messages, exact cached replies and a late competing request all
    # stutter. Suppressing these self-loops preserves the reachable state set.


def violations(s, t, mask):
    return {
        "exclusive recovery owner": s.owner != 0 and s.owner != t.owner,
        "counter monotonicity": t.vehicle_counter < s.vehicle_counter
        or t.msc_counter < s.msc_counter,
        "all old records fenced before preparing": bool(
            t.prepared and t.fenced != mask
        ),
        "enable only a prepared target after B4": bool(
            t.enabled & ~t.prepared or (t.enabled and not t.b4_received)
        ),
        "acknowledge enabled targets only": bool(t.acked & ~t.enabled),
        "all target acknowledgments before B5": t.stage == 6 and t.acked != mask,
        "vehicle activation requires B5 and pending install": t.active
        and (t.stage != 6 or not t.installed),
        "frozen vehicle counter": bool(t.vehicle_counter and not t.active),
        "follow-up uses one confirmed target": bool(
            t.used and (not t.active or t.used & ~t.acked or t.used.bit_count() != 1)
        ),
    }


def controller(out, n):
    initial, mask = State(), (1 << n) - 1
    back = {initial: (None, "")}
    queue = deque([initial])
    witnesses, errors, checked = {}, {}, 0

    def path(state):
        actions = []
        while back[state][0] is not None:
            state, name = back[state]
            actions.append(name)
        return actions[::-1]

    goals = {
        "partial acknowledgments before B5": lambda s: (
            0 < s.acked < mask and s.stage < 6
        ),
        "B4 installed while vehicle frozen": lambda s: s.installed and not s.active,
        "report arrives after activation": lambda s: s.active and s.report,
        "restart after frozen B2": lambda s: s.stage == 2 and s.offline == 1,
        "restart after sealed B2": lambda s: s.stage == 3 and s.offline == 1,
        "restart after B5 issuance before delivery": lambda s: (
            s.stage == 6 and not s.active and s.offline == 2
        ),
    }
    for i in (1, 2):
        for j in range(n):
            goals[f"owner {i}, completed follow-up at target {j}"] = (
                lambda s, i=i, j=j: s.owner == i and s.used == 1 << j
            )
    for state in iter(lambda: queue.popleft() if queue else None, None):
        for name, good in goals.items():
            if name not in witnesses and good(state):
                trail = path(state)
                if name == "report arrives after activation" and trail.index(
                    "deliver old completion report"
                ) < trail.index("accept B5"):
                    continue
                witnesses[name] = trail
        for action, next_state in edges(state, n):
            checked += 1
            if action == "deliver old completion report" and state.active:
                witnesses.setdefault(
                    "report arrives after activation", path(state) + [action]
                )
            for name, broken in violations(state, next_state, mask).items():
                if broken and name not in errors:
                    errors[name] = path(state) + [action]
            if next_state not in back:
                back[next_state] = (state, action)
                queue.append(next_state)
    missing = sorted(set(goals) - set(witnesses))
    result = dict(
        targets=n,
        competing_identifiers=2,
        recovery_generations=1,
        states=len(back),
        transitions=checked,
        invariants=list(violations(initial, initial, mask)),
        counterexamples=errors,
        missing_witnesses=missing,
        witnesses=witnesses,
        assumptions="Authenticated messages, exact replay caches, atomic non-rollback storage, one outstanding old handover, all-target activation. Finite safety and existential reachability only.",
    )
    write_json(out / "controller_state_space.json", result)
    return "holds (finite model)" if not errors and not missing else "failed"


def budgets(out, budget_file):
    # Counts are investigator inputs. Primitive advantages remain symbolic.
    names = "N_att N_key N_P N_N N_X q_beta q_busy q_abort q_0 q_2 q_V q_R q_B".split()
    data = {
        "inputs": names,
        "guessed_context_factor": "N_att * N_key",
        "primitive_term": "N_att*N_key*(eps_root+eps_KEM+3*eps_KMAC)+eps_sig+eps_CR",
        "review_obligations": [
            "Account for all adaptive guesses, concurrent contexts, reductions' running time and per-key oracle budgets.",
            "Justify simulation of all selected-key ciphertexts including exact challenge replay, without a forbidden IND-CCA oracle call.",
            "Specify the quantum-secure PRF security notion for classical online messages, root-derived keys and all derived domains.",
            "Check transcript and role binding and model late disclosure only after erasing every recoverable challenge secret.",
            "For polynomial many matched challenges, justify coupled schedules, collision terms and the multi-user hybrid loss.",
        ],
    }
    if budget_file:
        b = json.loads(budget_file.read_text())
        if (
            set(b) != set(names)
            or any(type(v) is not int or v < 0 for v in b.values())
            or min(b["N_att"], b["N_key"]) < 1
        ):
            raise ValueError(
                "Supply all listed nonnegative integer counts; N_att and N_key must be positive."
            )
        collision = sum(
            Fraction(b[k] * (b[k] - 1), 2**129) for k in ("N_P", "N_N", "N_X")
        ) + Fraction(b["N_att"] * (b["N_att"] - 1), 2**257)
        tags = Fraction(
            sum(b[k] for k in ("q_beta", "q_busy", "q_abort")), 2**128
        ) + Fraction(sum(b[k] for k in ("q_0", "q_2", "q_V", "q_R", "q_B")), 2**256)
        data.update(
            counts=b,
            factor=b["N_att"] * b["N_key"],
            collision_exact=str(collision),
            tags_exact=str(tags),
        )
    write_json(out / "reduction_audit.json", data)


PV_DECLARATIONS = r"""free c: channel.

type skey.
type pkey.
fun pk(skey): pkey.
fun kemenc(bitstring, pkey): bitstring.
reduc forall m:bitstring, sk:skey; kemdec(kemenc(m,pk(sk)),sk) = m.

type signsk.
type signpk.
fun spk(signsk): signpk.
fun sign(bitstring,signsk): bitstring.
reduc forall m:bitstring, sk:signsk; checksign(sign(m,sk),spk(sk)) = m.

fun KMAC(bitstring,bitstring):bitstring.
fun auth(bitstring,bitstring,bitstring,bitstring,bitstring):bitstring.
fun pseud(bitstring,bitstring,bitstring,bitstring,bitstring):bitstring.
fun mix(bitstring,bitstring):bitstring.
fun leaf(bitstring,bitstring,bitstring,pkey):bitstring.

fun c_adm(bitstring,bitstring,bitstring,bitstring):bitstring.
fun hash0(bitstring):bitstring.
fun c_offer(bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,pkey,bitstring):bitstring.
const leftidx,rightidx:bitstring.
fun node(bitstring,bitstring):bitstring.
fun pathroot(bitstring,bitstring,bitstring):bitstring
reduc forall x:bitstring,y:bitstring; pathroot(leftidx,x,y)=node(x,y)
otherwise forall x:bitstring,y:bitstring; pathroot(rightidx,x,y)=node(y,x).
fun c_th2(bitstring,bitstring,bitstring,bitstring,bitstring):bitstring.
fun c_th(bitstring,bitstring,bitstring):bitstring.
fun c_amix(bitstring):bitstring.
fun c_zmix(bitstring):bitstring.
fun c_pre(bitstring):bitstring.
fun c_cv(bitstring):bitstring.
fun c_fv(bitstring,bitstring):bitstring.
fun c_cr(bitstring):bitstring.
fun c_fr(bitstring,bitstring):bitstring.
fun c_app(bitstring):bitstring.
fun c_sid(bitstring,bitstring,bitstring,bitstring,bitstring,bitstring):bitstring.

fun m0(bitstring,bitstring,bitstring,bitstring):bitstring [data].
fun m1(bitstring,bitstring,bitstring,bitstring,bitstring,pkey,bitstring,bitstring,bitstring):bitstring [data].
fun m2(bitstring,bitstring,bitstring,bitstring,bitstring):bitstring [data].
fun m3(bitstring,bitstring):bitstring [data].

fun senc(bitstring,bitstring):bitstring.
reduc forall m:bitstring,k:bitstring; sdec(senc(m,k),k) = m.

free previous_target:bitstring.
free honest_target:bitstring.
free window_id:bitstring.
free epoch_id:bitstring.
free pool_index:bitstring.
free attempt_id:bitstring.

free challenge_payload:bitstring [private].
event VehicleSentM2(bitstring,bitstring).
event RSUCompleted(bitstring,bitstring).
event VehicleAccepted(bitstring,bitstring).
event Retired.
"""

ACTIVE_ROLES = r"""let Vehicle(A:bitstring, P:bitstring, R:bitstring, W:bitstring, trusted_sign_pk:signpk,done:channel) =
  new n0:bitstring;
  let alpha0 = KMAC(A,c_adm(R,W,P,n0)) in
  let M0 = m0(P,W,n0,alpha0) in
  out(c,M0);
  in(c,received1:bitstring);
  let m1(=R, e:bitstring, =W, j:bitstring, nr:bitstring,
         offered_pk:pkey, sibling:bitstring,
         offered_sig:bitstring, offered_tag:bitstring) = received1 in
  let root = pathroot(j,leaf(R,e,j,offered_pk),sibling) in
    let signed_leaf = checksign(offered_sig,trusted_sign_pk) in
    if signed_leaf = root then
      if offered_tag = KMAC(A,c_offer(R,e,W,hash0(M0),j,nr,offered_pk,root)) then
        new nv:bitstring;
        new z:bitstring;
        let ct = kemenc(z,offered_pk) in
        let h2 = c_th2(M0,received1,P,nv,ct) in
        let Y_A = KMAC(A,c_amix(h2)) in
        let Y_Z = KMAC(z,c_zmix(h2)) in
        let Kstar = mix(Y_A,Y_Z) in
        let alpha2 = KMAC(A,c_pre(h2)) in
        let tauV = KMAC(KMAC(Kstar,c_cv(h2)),c_fv(h2,alpha2)) in
        let M2 = m2(P,nv,ct,alpha2,tauV) in
        let h = c_th(M0,received1,M2) in
        let sid = c_sid(R,e,W,j,P,h) in
        let Kapp = KMAC(Kstar,c_app(h)) in
        let expected_tauR = KMAC(KMAC(Kstar,c_cr(h)),c_fr(h,sid)) in
        event VehicleSentM2(sid,Kapp);
        out(c,M2);
        in(c,received3:bitstring);
        let m3(=sid,actual_tauR:bitstring) = received3 in
        if actual_tauR = expected_tauR then
          event VehicleAccepted(sid,Kapp);
          out(done,sid).

let Target(A:bitstring,P:bitstring,R:bitstring,W:bitstring,
           e:bitstring,j:bitstring,kem_sk:skey,sign_sk:signsk,sibling:bitstring) =
  in(c,received0:bitstring);
  let m0(=P,=W,n0:bitstring,actual_alpha0:bitstring) = received0 in
  if actual_alpha0 = KMAC(A,c_adm(R,W,P,n0)) then
    new nr:bitstring;
    let public_key = pk(kem_sk) in
    let certified_leaf = leaf(R,e,j,public_key) in
    let root = pathroot(j,certified_leaf,sibling) in
    let signed_leaf = sign(root,sign_sk) in
    let beta = KMAC(A,c_offer(R,e,W,hash0(received0),j,nr,public_key,root)) in
    let M1 = m1(R,e,W,j,nr,public_key,sibling,signed_leaf,beta) in
    out(c,M1);
    in(c,received2:bitstring);
    let m2(=P,nv:bitstring,ct:bitstring,actual_alpha2:bitstring,
           actual_tauV:bitstring) = received2 in
    let h2 = c_th2(received0,M1,P,nv,ct) in
    if actual_alpha2 = KMAC(A,c_pre(h2)) then
      let z = kemdec(ct,kem_sk) in
      let Y_A = KMAC(A,c_amix(h2)) in
      let Y_Z = KMAC(z,c_zmix(h2)) in
      let Kstar = mix(Y_A,Y_Z) in
      let expected_tauV = KMAC(KMAC(Kstar,c_cv(h2)),c_fv(h2,actual_alpha2)) in
      if actual_tauV = expected_tauV then
        let h = c_th(received0,M1,received2) in
        let sid = c_sid(R,e,W,j,P,h) in
        let Kapp = KMAC(Kstar,c_app(h)) in
        let tauR = KMAC(KMAC(Kstar,c_cr(h)),c_fr(h,sid)) in
        event RSUCompleted(sid,Kapp);
        out(c,senc(challenge_payload,Kapp));
        out(c,m3(sid,tauR));
        0.
"""

# A passive observer sees the same four honest messages, including public keys,
# Merkle paths and confirmations. It cannot schedule new inputs to the roles.
PASSIVE_ROLE = r"""
letfun frame(root:bitstring, count:bitstring, j:bitstring, sk:skey,
           signer:signsk, sib:bitstring, rho:bitstring, n0:bitstring, nr:bitstring, nv:bitstring, z:bitstring) =
  let R = honest_target in let W = window_id in let e = epoch_id in
  let A = auth(root,R,W,count,attempt_id) in let P = pseud(root,R,W,count,attempt_id) in
  let M0 = m0(P,W,n0,KMAC(A,c_adm(R,W,P,n0))) in
  let p = pk(sk) in
  let beta = KMAC(A,c_offer(R,e,W,hash0(M0),j,nr,p,rho)) in
  let M1=m1(R,e,W,j,nr,p,sib,sign(rho,signer),beta) in
  let ct=kemenc(z,p) in let t=c_th2(M0,M1,P,nv,ct) in
  let k=mix(KMAC(A,c_amix(t)),KMAC(z,c_zmix(t))) in
  let a=KMAC(A,c_pre(t)) in let v=KMAC(KMAC(k,c_cv(t)),c_fv(t,a)) in
  let M2=m2(P,nv,ct,a,v) in let th=c_th(M0,M1,M2) in
  let sid=c_sid(R,e,W,j,P,th) in let M3=m3(sid,KMAC(KMAC(k,c_cr(th)),c_fr(th,sid))) in
  (M0,M1,M2,M3).
"""


def model(query, passive=False):
    header = "(* MobiHeal TIFS. Ideal constructors, ordered two-leaf signed pool, fixed public contexts. *)\n"
    retirement = query == "retired"
    queries = (
        "query attacker(challenge_payload).\nquery event(Retired).\n"
        if retirement
        else ""
    )
    setup = """
process
  new root0:bitstring; new root1:bitstring; new ctr0:bitstring; new ctr1:bitstring;
  new sk0:skey; new sk1:skey; new signer:signsk; new done0:channel; new done1:channel;
  let l0=leaf(honest_target,epoch_id,leftidx,pk(sk0)) in
  let l1=leaf(honest_target,epoch_id,rightidx,pk(sk1)) in
  out(c,spk(signer));out(c,pk(sk0));out(c,pk(sk1));
"""
    for root in ("root0", "root1"):
        for count in ("ctr0", "ctr1"):
            for field in ("auth", "pseud"):
                setup += f"  out(c,{field}({root},previous_target,window_id,{count},attempt_id));\n"
    first = "choice[root0,root1]" if query == "identity" else "root0"
    second = "choice[root0,root1]" if not retirement else "root0"
    setup += f"  let r0={first} in let r1={second} in\n"

    if passive:
        # A fixed passive observation is a frame of two complete transcripts.
        # Public data constructors permit projecting every individual message.
        setup += "  let rho=node(l0,l1) in\n"
        for i, j in enumerate(("leftidx", "rightidx")):
            setup += f"new n{i}:bitstring; new nr{i}:bitstring; new nv{i}:bitstring; new z{i}:bitstring;\n"
            setup += f"  let tr{i}=frame(r{i},ctr{i},{j},sk{i},signer,l{1 - i},rho,n{i},nr{i},nv{i},z{i}) in\n"
        return header + PV_DECLARATIONS + PASSIVE_ROLE + setup + "  out(c,(tr0,tr1))\n"

    def exchange(i):
        j = ["leftidx", "rightidx"][i]
        args = f"r{i},honest_target,window_id,ctr{i},attempt_id"
        front = f"let A=auth({args}) in let P=pseud({args}) in "
        return front + (
            f"(Vehicle(A,P,honest_target,window_id,spk(signer),done{i}) | "
            f"Target(A,P,honest_target,window_id,epoch_id,{j},sk{i},signer,l{1 - i}))"
        )

    tail = "event Retired;out(c,root0);out(c,signer)" if retirement else exchange(1)
    roles = (
        ACTIVE_ROLES
        if retirement
        else ACTIVE_ROLES.replace("        out(c,senc(challenge_payload,Kapp));\\n", "")
    )
    return (
        header
        + PV_DECLARATIONS
        + queries
        + roles
        + setup
        + "("
        + exchange(0)
        + " | (in(done0,accepted:bitstring); "
        + tail
        + "))\n"
    )


def solve(exe, source, log, seconds, mb):
    if not exe:
        log.write_text("ProVerif executable unavailable.\n")
        return "unavailable", [], 0.0
    command = [exe, str(source)]
    if mb and os.name == "posix":
        launcher = (
            "import os,resource,sys\nn=int(sys.argv[1])*1048576\n"
            "_,h=resource.getrlimit(resource.RLIMIT_AS)\n"
            "resource.setrlimit(resource.RLIMIT_AS,(min(n,h) if h!=-1 else n,h))\n"
            "os.execv(sys.argv[2],sys.argv[2:])"
        )
        command = [sys.executable, "-I", "-c", launcher, str(mb)] + command
    begin = time.monotonic()
    with log.open("w") as f:
        try:
            code = subprocess.run(
                command, stdout=f, stderr=subprocess.STDOUT, timeout=seconds
            ).returncode
            status = "completed" if code == 0 else f"tool error ({code})"
        except subprocess.TimeoutExpired:
            status = "timeout"
    evidence = []
    with log.open(errors="replace") as f:
        for line in f:
            if line.startswith("RESULT "):
                evidence.append(line.strip())
            if "out of memory" in line.lower() or "out_of_memory" in line.lower():
                status = "memory limit"
    return status, evidence, round(time.monotonic() - begin, 3)


def interpret(name, status, lines):
    if status in ("unavailable", "timeout", "memory limit"):
        return "no verdict"
    if status != "completed":
        return "tool error"
    if any(
        "cannot be proved" in line or "could not be proved" in line for line in lines
    ):
        return "no verdict"
    if name == "retired":
        secret = [s for s in lines if "not attacker(" in s]
        reached = [s for s in lines if "not event(Retired" in s]
        if len(secret) == len(reached) == 1 and len(lines) == 2:
            if re.search(r"\bis true[.]", secret[0]) and re.search(
                r"\bis false[.]", reached[0]
            ):
                return "holds (symbolic, event reachable)"
            if re.search(r"\bis false[.]", secret[0]) or re.search(
                r"\bis true[.]", reached[0]
            ):
                return "failed"
    elif len(lines) == 1 and "equivalence" in lines[0].lower():
        if re.search(r"\bis true[.]", lines[0]):
            return "holds (symbolic)"
        if re.search(r"\bis false[.]", lines[0]):
            return "failed"
    return "no verdict"


def receipt_queries(out, exe, n, seconds):
    """Independent symbolic guard for one current and one previously issued receipt.
    Opaque authenticated fields use mathematical integers and distinct identifiers.
    Target acknowledgments are n-bit masks. This checks finalization only.
    """
    status = None
    if not exe:
        try:
            import z3
        except ImportError:
            status = "unavailable"
    bm = f"(_ BitVec {n})"
    full = f"(_ bv{(1 << n) - 1} {n})"
    prefix = f"""(set-logic ALL)
(declare-const previous Int) (declare-const wanted Int)
(declare-const oldId Int) (declare-const currentId Int)
(declare-const oldDigest Int) (declare-const currentDigest Int)
(declare-const oldAcks {bm}) (declare-const currentAcks {bm})
(declare-const oldB4 Bool) (declare-const currentB4 Bool)
(declare-const chooseOld Bool) (declare-const issued Bool)
(declare-const verified Bool) (declare-const installed Bool)
(declare-const alreadyActive Bool) (declare-const unexpired Bool)
(assert (and (>= previous 0) (> wanted previous) (distinct oldId currentId)))
(define-fun rxId () Int (ite chooseOld oldId currentId))
(define-fun rxCount () Int (ite chooseOld previous wanted))
(define-fun rxDigest () Int (ite chooseOld oldDigest currentDigest))
(define-fun rxAcks () {bm} (ite chooseOld oldAcks currentAcks))
(define-fun rxB4 () Bool (ite chooseOld oldB4 currentB4))
; A valid authenticated receipt can only have been issued by the abstract MSC.
(assert (=> verified issued))
(assert (=> issued (and rxB4 (= rxAcks {full}))))
(define-fun advance () Bool
 (and installed (not alreadyActive) verified unexpired (= rxId currentId)
      (= rxCount wanted) (> rxCount previous) (= rxDigest currentDigest)))
"""
    cases = {
        "stale_receipt_can_advance": ("(and chooseOld advance)", "unsat"),
        "duplicate_can_advance_twice": ("(and alreadyActive advance)", "unsat"),
        "counter_can_regress": ("(and advance (<= rxCount previous))", "unsat"),
        "missing_current_target_ack_can_advance": (
            f"(and advance (distinct currentAcks {full}))",
            "unsat",
        ),
        "B4_missing_can_advance": ("(and advance (not currentB4))", "unsat"),
        "fully_confirmed_current_receipt_reachable": ("advance", "sat"),
        "authentic_late_old_receipt_reachable": (
            f"(and chooseOld verified (not advance) (distinct currentAcks {full}))",
            "sat",
        ),
    }
    rows = []
    for name, (assertion, expected) in cases.items():
        src = out / "models" / (name + ".smt2")
        log = out / "logs" / (name + ".log")
        src.write_text(prefix + "\n(assert " + assertion + ")\n(check-sat)\n")
        begin = time.monotonic()
        if status == "unavailable":
            actual = "unavailable"
            log.write_text("Z3 unavailable.\n")
        elif exe:
            try:
                ans = subprocess.run(
                    [exe, "-smt2", str(src)],
                    timeout=seconds,
                    capture_output=True,
                    text=True,
                )
                log.write_text(ans.stdout + ans.stderr)
                actual = ans.stdout.strip() if ans.returncode == 0 else "tool error"
            except subprocess.TimeoutExpired:
                actual = "timeout"
                log.write_text("Wall-clock limit reached.\n")
        else:
            solver = z3.Solver()
            solver.set(timeout=1000 * seconds)
            solver.from_file(str(src))
            actual = str(solver.check())
            log.write_text(actual + "\n")
        truth = (
            "holds (symbolic guard)"
            if actual == expected
            else (
                "no verdict"
                if actual in ("unknown", "timeout", "unavailable")
                else "tool error"
                if actual == "tool error"
                else "failed"
            )
        )
        rows.append(
            dict(
                check=name,
                scope=f"final receipt guard, {n} target acknowledgments; expected {expected}",
                run_status=actual,
                verdict=truth,
                seconds=round(time.monotonic() - begin, 4),
                log=str(log.relative_to(out)),
            )
        )
    return rows


ARCHIVED_PV8 = {
    "identity": r"""(* Research extension: two consecutive matched public-context sessions
   from the SAME HIDDEN ROOT in each world: left world uses root0 for both;
   right world uses root1 for both. Both old-RSU root-specific credential
   histories are disclosed without identity mappings. Symbolic q=2 only.
   Completion sequencing is RSU M3 emission, not vehicle acceptance. *)
free c: channel.

type skey.
type pkey.
fun pk(skey): pkey.
fun kemenc(bitstring, pkey): bitstring.
reduc forall m:bitstring, sk:skey; kemdec(kemenc(m,pk(sk)),sk) = m.

type signsk.
type signpk.
fun spk(signsk): signpk.
fun sign(bitstring,signsk): bitstring.
reduc forall m:bitstring, sk:signsk; checksign(sign(m,sk),spk(sk)) = m.

fun KMAC(bitstring,bitstring):bitstring.
fun auth(bitstring,bitstring,bitstring,bitstring):bitstring.
fun pseud(bitstring,bitstring,bitstring,bitstring):bitstring.
fun mix(bitstring,bitstring):bitstring.
fun leaf(bitstring,bitstring,bitstring,pkey):bitstring.

fun c_adm(bitstring,bitstring,bitstring,bitstring):bitstring.
fun c_offer(bitstring,bitstring,bitstring,bitstring,pkey):bitstring.
fun c_th2(bitstring,bitstring,bitstring,bitstring,bitstring):bitstring.
fun c_th(bitstring,bitstring,bitstring):bitstring.
fun c_amix(bitstring):bitstring.
fun c_zmix(bitstring):bitstring.
fun c_pre(bitstring):bitstring.
fun c_cv(bitstring):bitstring.
fun c_fv(bitstring,bitstring):bitstring.
fun c_cr(bitstring):bitstring.
fun c_fr(bitstring,bitstring):bitstring.
fun c_app(bitstring):bitstring.
fun c_sid(bitstring,bitstring,bitstring,bitstring,bitstring,bitstring):bitstring.

fun m0(bitstring,bitstring,bitstring,bitstring):bitstring [data].
fun m1(bitstring,bitstring,bitstring,bitstring,bitstring,pkey,bitstring,bitstring,bitstring):bitstring [data].
fun m2(bitstring,bitstring,bitstring,bitstring,bitstring):bitstring [data].
fun m3(bitstring,bitstring):bitstring [data].

fun senc(bitstring,bitstring):bitstring.
reduc forall m:bitstring,k:bitstring; sdec(senc(m,k),k) = m.

free previous_target:bitstring.
free honest_target:bitstring.
free window_id:bitstring.
free epoch_id:bitstring.
free pool_index:bitstring.
free attempt_id:bitstring.

(* A private challenge payload is released only under the derived app key.
   query attacker(payload) tests application-key confidentiality indirectly. *)
free challenge_payload:bitstring [private].

(* These are noninjective correspondences; repeat/parallel session uniqueness
   is not asserted by the single-target model. *)
event VehicleSentM2(bitstring,bitstring).
event RSUCompleted(bitstring,bitstring).
event VehicleAccepted(bitstring,bitstring).
event OldRSULeaked.
event VehicleRootLeaked.

(* No reachability queries: ProVerif analyzes the choice biprocess. *)

let Vehicle(A:bitstring, P:bitstring, R:bitstring, W:bitstring, trusted_sign_pk:signpk) =
  new n0:bitstring;
  let alpha0 = KMAC(A,c_adm(R,W,P,n0)) in
  let M0 = m0(P,W,n0,alpha0) in
  out(c,M0);
  in(c,received1:bitstring);
  let m1(=R, e:bitstring, =W, j:bitstring, nr:bitstring,
         offered_pk:pkey, offered_leaf:bitstring,
         offered_sig:bitstring, offered_tag:bitstring) = received1 in
  if offered_leaf = leaf(R,e,j,offered_pk) then
    let signed_leaf = checksign(offered_sig,trusted_sign_pk) in
    if signed_leaf = offered_leaf then
      if offered_tag = KMAC(A,c_offer(M0,e,j,nr,offered_pk)) then
        new nv:bitstring;
        new z:bitstring;
        let ct = kemenc(z,offered_pk) in
        let h2 = c_th2(M0,received1,P,nv,ct) in
        let Y_A = KMAC(A,c_amix(h2)) in
        let Y_Z = KMAC(z,c_zmix(h2)) in
        let Kstar = mix(Y_A,Y_Z) in
        let alpha2 = KMAC(A,c_pre(h2)) in
        let tauV = KMAC(KMAC(Kstar,c_cv(h2)),c_fv(h2,alpha2)) in
        let M2 = m2(P,nv,ct,alpha2,tauV) in
        let h = c_th(M0,received1,M2) in
        let sid = c_sid(R,e,W,j,P,h) in
        let Kapp = KMAC(Kstar,c_app(h)) in
        let expected_tauR = KMAC(KMAC(Kstar,c_cr(h)),c_fr(h,sid)) in
        event VehicleSentM2(sid,Kapp);
        out(c,M2);
        in(c,received3:bitstring);
        let m3(=sid,actual_tauR:bitstring) = received3 in
        if actual_tauR = expected_tauR then
          event VehicleAccepted(sid,Kapp);
          0.

let Target(A:bitstring,P:bitstring,R:bitstring,W:bitstring,
           e:bitstring,j:bitstring,kem_sk:skey,sign_sk:signsk,done:channel) =
  in(c,received0:bitstring);
  let m0(=P,=W,n0:bitstring,actual_alpha0:bitstring) = received0 in
  if actual_alpha0 = KMAC(A,c_adm(R,W,P,n0)) then
    new nr:bitstring;
    let public_key = pk(kem_sk) in
    let certified_leaf = leaf(R,e,j,public_key) in
    let signed_leaf = sign(certified_leaf,sign_sk) in
    let beta = KMAC(A,c_offer(received0,e,j,nr,public_key)) in
    let M1 = m1(R,e,W,j,nr,public_key,certified_leaf,signed_leaf,beta) in
    out(c,M1);
    in(c,received2:bitstring);
    let m2(=P,nv:bitstring,ct:bitstring,actual_alpha2:bitstring,
           actual_tauV:bitstring) = received2 in
    let h2 = c_th2(received0,M1,P,nv,ct) in
    if actual_alpha2 = KMAC(A,c_pre(h2)) then
      let z = kemdec(ct,kem_sk) in
      let Y_A = KMAC(A,c_amix(h2)) in
      let Y_Z = KMAC(z,c_zmix(h2)) in
      let Kstar = mix(Y_A,Y_Z) in
      let expected_tauV = KMAC(KMAC(Kstar,c_cv(h2)),c_fv(h2,actual_alpha2)) in
      if actual_tauV = expected_tauV then
        let h = c_th(received0,M1,received2) in
        let sid = c_sid(R,e,W,j,P,h) in
        let Kapp = KMAC(Kstar,c_app(h)) in
        let tauR = KMAC(KMAC(Kstar,c_cr(h)),c_fr(h,sid)) in
        event RSUCompleted(sid,Kapp);
        out(c,senc(challenge_payload,Kapp));
        out(c,m3(sid,tauR));
        out(done,sid);
        0.

process
  new root0:bitstring;
  new root1:bitstring;
  new counter0:bitstring;
  new counter1:bitstring;
  new kem_sk0:skey;
  new kem_sk1:skey;
  new sign_sk:signsk;
  new j0:bitstring;
  new j1:bitstring;
  new done0:channel;
  new done1:channel;
  let old00 = auth(root0,previous_target,counter0,attempt_id) in
  let old01 = auth(root0,previous_target,counter1,attempt_id) in
  let old10 = auth(root1,previous_target,counter0,attempt_id) in
  let old11 = auth(root1,previous_target,counter1,attempt_id) in
  out(c,old00);out(c,old01);out(c,old10);out(c,old11);
  let selected_root = choice[root0,root1] in
  let A0 = auth(selected_root,honest_target,counter0,attempt_id) in
  let P0 = pseud(selected_root,honest_target,counter0,attempt_id) in
  let A1 = auth(selected_root,honest_target,counter1,attempt_id) in
  let P1 = pseud(selected_root,honest_target,counter1,attempt_id) in
  out(c,spk(sign_sk));out(c,pk(kem_sk0));out(c,pk(kem_sk1));
  (Vehicle(A0,P0,honest_target,window_id,spk(sign_sk))
   | Target(A0,P0,honest_target,window_id,epoch_id,j0,kem_sk0,sign_sk,done0)
   | (in(done0,completed0:bitstring);
       (Vehicle(A1,P1,honest_target,window_id,spk(sign_sk))
       |Target(A1,P1,honest_target,window_id,epoch_id,j1,kem_sk1,sign_sk,done1))))
""",
    "linkability": r"""(* Research extension: matched-context TWO-SESSION LINKABILITY game.
   Left world: session0 root0, session1 root0 (same vehicle).
   Right world: session0 root0, session1 root1 (different vehicles).
   Two distinct counters and single-use KEM keys. Target/epoch/window and
   on-air schedule fixed; both candidates' historical old-RSU credentials
   are exposed without target identity mappings. No physical tracking.
   Symbolic finite-q observational equivalence is NOT computational PCS. *)
free c: channel.

type skey.
type pkey.
fun pk(skey): pkey.
fun kemenc(bitstring, pkey): bitstring.
reduc forall m:bitstring, sk:skey; kemdec(kemenc(m,pk(sk)),sk) = m.

type signsk.
type signpk.
fun spk(signsk): signpk.
fun sign(bitstring,signsk): bitstring.
reduc forall m:bitstring, sk:signsk; checksign(sign(m,sk),spk(sk)) = m.

fun KMAC(bitstring,bitstring):bitstring.
fun auth(bitstring,bitstring,bitstring,bitstring):bitstring.
fun pseud(bitstring,bitstring,bitstring,bitstring):bitstring.
fun mix(bitstring,bitstring):bitstring.
fun leaf(bitstring,bitstring,bitstring,pkey):bitstring.

fun c_adm(bitstring,bitstring,bitstring,bitstring):bitstring.
fun c_offer(bitstring,bitstring,bitstring,bitstring,pkey):bitstring.
fun c_th2(bitstring,bitstring,bitstring,bitstring,bitstring):bitstring.
fun c_th(bitstring,bitstring,bitstring):bitstring.
fun c_amix(bitstring):bitstring.
fun c_zmix(bitstring):bitstring.
fun c_pre(bitstring):bitstring.
fun c_cv(bitstring):bitstring.
fun c_fv(bitstring,bitstring):bitstring.
fun c_cr(bitstring):bitstring.
fun c_fr(bitstring,bitstring):bitstring.
fun c_app(bitstring):bitstring.
fun c_sid(bitstring,bitstring,bitstring,bitstring,bitstring,bitstring):bitstring.

fun m0(bitstring,bitstring,bitstring,bitstring):bitstring [data].
fun m1(bitstring,bitstring,bitstring,bitstring,bitstring,pkey,bitstring,bitstring,bitstring):bitstring [data].
fun m2(bitstring,bitstring,bitstring,bitstring,bitstring):bitstring [data].
fun m3(bitstring,bitstring):bitstring [data].

fun senc(bitstring,bitstring):bitstring.
reduc forall m:bitstring,k:bitstring; sdec(senc(m,k),k) = m.

free previous_target:bitstring.
free honest_target:bitstring.
free window_id:bitstring.
free epoch_id:bitstring.
free pool_index:bitstring.
free attempt_id:bitstring.

(* A private challenge payload is released only under the derived app key.
   query attacker(payload) tests application-key confidentiality indirectly. *)
free challenge_payload:bitstring [private].

(* These are noninjective correspondences; repeat/parallel session uniqueness
   is not asserted by the single-target model. *)
event VehicleSentM2(bitstring,bitstring).
event RSUCompleted(bitstring,bitstring).
event VehicleAccepted(bitstring,bitstring).
event OldRSULeaked.
event VehicleRootLeaked.

(* No reachability queries: ProVerif analyzes the choice biprocess. *)

let Vehicle(A:bitstring, P:bitstring, R:bitstring, W:bitstring, trusted_sign_pk:signpk) =
  new n0:bitstring;
  let alpha0 = KMAC(A,c_adm(R,W,P,n0)) in
  let M0 = m0(P,W,n0,alpha0) in
  out(c,M0);
  in(c,received1:bitstring);
  let m1(=R, e:bitstring, =W, j:bitstring, nr:bitstring,
         offered_pk:pkey, offered_leaf:bitstring,
         offered_sig:bitstring, offered_tag:bitstring) = received1 in
  if offered_leaf = leaf(R,e,j,offered_pk) then
    let signed_leaf = checksign(offered_sig,trusted_sign_pk) in
    if signed_leaf = offered_leaf then
      if offered_tag = KMAC(A,c_offer(M0,e,j,nr,offered_pk)) then
        new nv:bitstring;
        new z:bitstring;
        let ct = kemenc(z,offered_pk) in
        let h2 = c_th2(M0,received1,P,nv,ct) in
        let Y_A = KMAC(A,c_amix(h2)) in
        let Y_Z = KMAC(z,c_zmix(h2)) in
        let Kstar = mix(Y_A,Y_Z) in
        let alpha2 = KMAC(A,c_pre(h2)) in
        let tauV = KMAC(KMAC(Kstar,c_cv(h2)),c_fv(h2,alpha2)) in
        let M2 = m2(P,nv,ct,alpha2,tauV) in
        let h = c_th(M0,received1,M2) in
        let sid = c_sid(R,e,W,j,P,h) in
        let Kapp = KMAC(Kstar,c_app(h)) in
        let expected_tauR = KMAC(KMAC(Kstar,c_cr(h)),c_fr(h,sid)) in
        event VehicleSentM2(sid,Kapp);
        out(c,M2);
        in(c,received3:bitstring);
        let m3(=sid,actual_tauR:bitstring) = received3 in
        if actual_tauR = expected_tauR then
          event VehicleAccepted(sid,Kapp);
          0.

let Target(A:bitstring,P:bitstring,R:bitstring,W:bitstring,
           e:bitstring,j:bitstring,kem_sk:skey,sign_sk:signsk,done:channel) =
  in(c,received0:bitstring);
  let m0(=P,=W,n0:bitstring,actual_alpha0:bitstring) = received0 in
  if actual_alpha0 = KMAC(A,c_adm(R,W,P,n0)) then
    new nr:bitstring;
    let public_key = pk(kem_sk) in
    let certified_leaf = leaf(R,e,j,public_key) in
    let signed_leaf = sign(certified_leaf,sign_sk) in
    let beta = KMAC(A,c_offer(received0,e,j,nr,public_key)) in
    let M1 = m1(R,e,W,j,nr,public_key,certified_leaf,signed_leaf,beta) in
    out(c,M1);
    in(c,received2:bitstring);
    let m2(=P,nv:bitstring,ct:bitstring,actual_alpha2:bitstring,
           actual_tauV:bitstring) = received2 in
    let h2 = c_th2(received0,M1,P,nv,ct) in
    if actual_alpha2 = KMAC(A,c_pre(h2)) then
      let z = kemdec(ct,kem_sk) in
      let Y_A = KMAC(A,c_amix(h2)) in
      let Y_Z = KMAC(z,c_zmix(h2)) in
      let Kstar = mix(Y_A,Y_Z) in
      let expected_tauV = KMAC(KMAC(Kstar,c_cv(h2)),c_fv(h2,actual_alpha2)) in
      if actual_tauV = expected_tauV then
        let h = c_th(received0,M1,received2) in
        let sid = c_sid(R,e,W,j,P,h) in
        let Kapp = KMAC(Kstar,c_app(h)) in
        let tauR = KMAC(KMAC(Kstar,c_cr(h)),c_fr(h,sid)) in
        event RSUCompleted(sid,Kapp);
        out(c,senc(challenge_payload,Kapp));
        out(c,m3(sid,tauR));
        out(done,sid);
        0.

process
  new root0:bitstring;
  new root1:bitstring;
  new counter0:bitstring;
  new counter1:bitstring;
  new kem_sk0:skey;
  new kem_sk1:skey;
  new sign_sk:signsk;
  new j0:bitstring;
  new j1:bitstring;
  new done0:channel;
  new done1:channel;
  let old00 = auth(root0,previous_target,counter0,attempt_id) in
  let old01 = auth(root0,previous_target,counter1,attempt_id) in
  let old10 = auth(root1,previous_target,counter0,attempt_id) in
  let old11 = auth(root1,previous_target,counter1,attempt_id) in
  out(c,old00);out(c,old01);out(c,old10);out(c,old11);
  let A0 = auth(root0,honest_target,counter0,attempt_id) in
  let P0 = pseud(root0,honest_target,counter0,attempt_id) in
  let root_for_second = choice[root0,root1] in
  let A1 = auth(root_for_second,honest_target,counter1,attempt_id) in
  let P1 = pseud(root_for_second,honest_target,counter1,attempt_id) in
  out(c,spk(sign_sk));out(c,pk(kem_sk0));out(c,pk(kem_sk1));
  (Vehicle(A0,P0,honest_target,window_id,spk(sign_sk))
   | Target(A0,P0,honest_target,window_id,epoch_id,j0,kem_sk0,sign_sk,done0)
   | (in(done0,completed0:bitstring);
       (Vehicle(A1,P1,honest_target,window_id,spk(sign_sk))
       |Target(A1,P1,honest_target,window_id,epoch_id,j1,kem_sk1,sign_sk,done1))))
""",
}


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--out", type=Path, default=Path("remaining_formal_runs"))
    ap.add_argument(
        "--proverif",
        help="ProVerif binary (default: PATH or the original driver's .mobiheal-tools cache)",
    )
    ap.add_argument(
        "--z3", help="Z3 binary; default is z3 on PATH or the z3-solver Python package"
    )
    ap.add_argument(
        "--archived-pv8",
        action="store_true",
        help="Also run the two original unmodified PV8 files for comparison",
    )
    ap.add_argument("--targets", type=int, choices=[2, 3, 4], default=2)
    ap.add_argument(
        "--seconds", type=int, default=300, help="Wall-clock limit per ProVerif model"
    )
    ap.add_argument(
        "--memory-mib", type=int, default=1024, help="Per-solver address space on POSIX"
    )
    ap.add_argument(
        "--budgets", type=Path, help="JSON counts named in reduction_audit.json"
    )
    args = ap.parse_args()
    if args.seconds < 1 or args.memory_mib < 64:
        ap.error("Choose a positive time limit and at least 64 MiB per solver.")
    args.out.mkdir(parents=True, exist_ok=True)
    out = Path(
        tempfile.mkdtemp(
            prefix=time.strftime("%Y%m%dT%H%M%SZ-", time.gmtime()), dir=args.out
        )
    ).resolve()
    for folder in ("models", "logs"):
        (out / folder).mkdir()
    shutil.copyfile(__file__, out / Path(__file__).name)
    exe = shutil.which(args.proverif or "proverif")
    cached = Path(".mobiheal-tools/proverif-2.05")
    if (
        not args.proverif
        and not exe
        and cached.is_file()
        and os.access(cached, os.X_OK)
    ):
        exe = str(cached.resolve())
    z3exe = shutil.which(args.z3 or "z3")
    if exe:
        exe = os.path.abspath(exe)
    version = (
        subprocess.run(
            [exe, "-help"], capture_output=True, text=True
        ).stdout.splitlines()
        if exe
        else []
    )
    import importlib.metadata

    try:
        z3_version = importlib.metadata.version("z3-solver")
    except importlib.metadata.PackageNotFoundError:
        z3_version = None
    write_json(
        out / "environment.json",
        dict(
            workstation=workstation(),
            z3_package=z3_version,
            z3_executable_sha256=sha(Path(z3exe)) if z3exe else None,
            z3_binary_version=subprocess.run(
                [z3exe, "-version"], capture_output=True, text=True
            ).stdout.strip()
            if z3exe
            else None,
            python=sys.version,
            host=platform.platform(),
            sqlite="abstract",
            proverif=version[:1],
            solver_sha256=sha(Path(exe)) if exe else None,
            command=sys.argv,
            original_driver_sha256=SOURCE_DRIVER_SHA256,
            limit_seconds=args.seconds,
            limit_mib=args.memory_mib if os.name == "posix" else None,
        ),
    )
    rows = [
        dict(
            check="controller",
            scope="finite state graph",
            run_status="completed",
            verdict=controller(out, args.targets),
            seconds="",
            log="controller_state_space.json",
        )
    ]
    rows.extend(receipt_queries(out, z3exe, args.targets, args.seconds))
    budgets(out, args.budgets)
    jobs = [
        ("passive", "identity"),
        ("passive", "linkability"),
        ("active", "retired"),
        ("active", "identity"),
        ("active", "linkability"),
    ]
    if args.archived_pv8:
        jobs.extend([("archived", "identity"), ("archived", "linkability")])
    for suite, kind in jobs:
        passive = suite == "passive"
        name = suite + "_" + kind
        src = out / "models" / (name + ".pv")
        src.write_text(
            ARCHIVED_PV8[kind] if suite == "archived" else model(kind, passive)
        )
        log = out / "logs" / (name + ".log")
        status, lines, elapsed = solve(exe, src, log, args.seconds, args.memory_mib)
        verdict = interpret(kind, status, lines)
        rows.append(
            dict(
                check=name,
                scope="single late root/signing-key disclosure"
                if kind == "retired"
                else (
                    "original PV8, target-emission sequencing"
                    if suite == "archived"
                    else "two honest observed sessions"
                    if passive
                    else "two active-network sessions"
                ),
                run_status=status,
                verdict=verdict,
                seconds=elapsed,
                log=str(log.relative_to(out)),
            )
        )
        print(f"{name}: {status}, {verdict}", flush=True)
    with (out / "formal_results.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    write_json(
        out / "summary.json",
        {
            "checks": rows,
            "model_limits": [
                "Two fresh challenge groups with matched schedules and public context. Second session starts after vehicle acceptance.",
                "Old-target credential and pseudonym fields for both roots are public. Target records and roots remain protected in privacy experiments.",
                "Merkle pool has two leaves. Constructors idealize KEM, signature, PRF, hash and mixer; no computational reduction is verified.",
                "Retirement discloses the root and signing key only after a reachable acceptance, with no recoverable erased copies modeled.",
            ],
        },
    )
    write_json(
        out / "manifest.json",
        {
            str(p.relative_to(out)): sha(p)
            for p in sorted(out.rglob("*"))
            if p.is_file()
        },
    )
    print("Results:", out, flush=True)
    if any(r["verdict"] in ("failed", "tool error") for r in rows):
        return 1
    return 2 if any(r["verdict"] == "no verdict" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
