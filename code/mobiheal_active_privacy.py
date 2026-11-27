#!/usr/bin/env python3
"""Verify MobiHeal's two outstanding active-network privacy queries on a CPU.

    python3 mobiheal_active_privacy.py
    python3 mobiheal_active_privacy.py --archive remaining_formal_runs.zip
    python3 mobiheal_active_privacy.py --proverif /path/to/proverif

Requires Python 3.10+ and ProVerif 2.05; all Python imports are from the standard
library. The exact input models from the authors' remaining_formal_runs.zip are
embedded. --archive additionally binds the run to matching files in a local ZIP.
Each run saves the original/annotated models, diffs, raw solver output, three
reachability witnesses, environment, CSV, hashes and a portable evidence ZIP.

The active identity-swap experiment compares root assignments (0,0) and (1,1);
the active linkability experiment compares (0,0) and (0,1). Each process has two
sequential challenges, matched public contexts, and the archived disclosures.
The annotations affect ProVerif's internal representation of fresh names.
See the ProVerif 2.05 manual under "Position and arguments of new".

Exit codes: 0 = both equivalences and all three reachability checks confirmed;
2 = one or more open checks; 1 = a setup error, solver error or unexpected result.
"""

from __future__ import annotations

import argparse
import csv
import difflib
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
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

MODEL_SHA256 = {
    "active_identity": "4512bb3ce9d4833a1c0f50d060d7ee63f6056b0c7a821783d13ab1c5b19c3bb8",
    "active_linkability": "77f405e499636aa6654a7e9904a86a8896e914e2fec3e2f9d8498553ecb2fb37",
}
MANUAL = "https://bblanche.gitlabpages.inria.fr/proverif/manual.pdf"
IDENTITY_SELECTOR = "  let r0=choice[root0,root1] in let r1=choice[root0,root1] in\n"
LINK_SELECTOR = "  let r0=root0 in let r1=choice[root0,root1] in\n"
FRESH_NAMES = ("n0", "nv", "z", "nr")
EVENT = "SecondVehicleAccepted"
EQUIVALENCE_RESULT = "RESULT Observational equivalence is true."
REACHABLE_RESULT = f"RESULT not event({EVENT}) is false."

# Byte-for-byte copy of the archived active identity-swap model, including the
# original line endings. The linkability model differs by its selection line.
IDENTITY_MODEL = r"""(* MobiHeal TIFS. Ideal constructors, ordered two-leaf signed pool, fixed public contexts. *)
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
let Vehicle(A:bitstring, P:bitstring, R:bitstring, W:bitstring, trusted_sign_pk:signpk,done:channel) =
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

process
  new root0:bitstring; new root1:bitstring; new ctr0:bitstring; new ctr1:bitstring;
  new sk0:skey; new sk1:skey; new signer:signsk; new done0:channel; new done1:channel;
  let l0=leaf(honest_target,epoch_id,leftidx,pk(sk0)) in
  let l1=leaf(honest_target,epoch_id,rightidx,pk(sk1)) in
  out(c,spk(signer));out(c,pk(sk0));out(c,pk(sk1));
  out(c,auth(root0,previous_target,window_id,ctr0,attempt_id));
  out(c,pseud(root0,previous_target,window_id,ctr0,attempt_id));
  out(c,auth(root0,previous_target,window_id,ctr1,attempt_id));
  out(c,pseud(root0,previous_target,window_id,ctr1,attempt_id));
  out(c,auth(root1,previous_target,window_id,ctr0,attempt_id));
  out(c,pseud(root1,previous_target,window_id,ctr0,attempt_id));
  out(c,auth(root1,previous_target,window_id,ctr1,attempt_id));
  out(c,pseud(root1,previous_target,window_id,ctr1,attempt_id));
  let r0=choice[root0,root1] in let r1=choice[root0,root1] in
(let A=auth(r0,honest_target,window_id,ctr0,attempt_id) in let P=pseud(r0,honest_target,window_id,ctr0,attempt_id) in (Vehicle(A,P,honest_target,window_id,spk(signer),done0) | Target(A,P,honest_target,window_id,epoch_id,leftidx,sk0,signer,l1)) | (in(done0,accepted:bitstring); let A=auth(r1,honest_target,window_id,ctr1,attempt_id) in let P=pseud(r1,honest_target,window_id,ctr1,attempt_id) in (Vehicle(A,P,honest_target,window_id,spk(signer),done1) | Target(A,P,honest_target,window_id,epoch_id,rightidx,sk1,signer,l0))))
"""


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_hash(path: Path) -> str:
    with path.open("rb") as stream:
        checksum = hashlib.sha256()
        for block in iter(lambda: stream.read(1 << 20), b""):
            checksum.update(block)
    return checksum.hexdigest()


def save_text(path: Path, value: str) -> None:
    # Deterministic LF encoding also reproduces the archived hashes on Windows.
    path.write_bytes(value.encode("utf-8"))


def save_json(path: Path, value: object) -> None:
    save_text(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def replace_once(source: str, old: str, new: str) -> str:
    if source.count(old) != 1:
        raise ValueError(f"Unexpected model structure around {old!r}")
    return source.replace(old, new, 1)


def get_models(archive: Path | None) -> tuple[dict[str, str], dict]:
    source = {
        "active_identity": IDENTITY_MODEL,
        "active_linkability": replace_once(
            IDENTITY_MODEL, IDENTITY_SELECTOR, LINK_SELECTOR
        ),
    }
    for name, value in source.items():
        if digest(value.encode("utf-8")) != MODEL_SHA256[name]:
            raise ValueError(
                "Embedded model failed the published SHA-256 check: " + name
            )
    if archive is None:
        return source, {"source": "embedded, SHA-256 matched"}

    # Select one complete matching pair even if the user zipped several runs.
    with zipfile.ZipFile(archive) as z:
        matches: dict[str, dict[str, str]] = {}
        for entry in z.infolist():
            folder, sep, filename = entry.filename.rpartition("/")
            name = filename.removesuffix(".pv")
            if (
                not sep
                or folder.split("/")[-1] != "models"
                or filename != name + ".pv"
                or name not in source
            ):
                continue
            if entry.file_size != len(source[name].encode("utf-8")):
                continue
            raw = z.read(entry)
            if digest(raw) == MODEL_SHA256[name]:
                matches.setdefault(folder, {})[name] = raw.decode("utf-8")
        pairs = sorted(
            folder for folder, pair in matches.items() if pair.keys() == source.keys()
        )
        if not pairs:
            raise ValueError(
                "This ZIP does not contain the two matching archived active models in one run."
            )
        folder = pairs[-1]
        return matches[folder], {
            "source": archive.name,
            "archive_sha256": file_hash(archive),
            "model_folder": folder,
        }


def annotate(source: str) -> str:
    """Modify only the optional name-argument lists on four private fresh values."""
    result = source
    for name in FRESH_NAMES:
        result = replace_once(
            result, f"new {name}:bitstring;", f"new {name}[]:bitstring;"
        )
    restored = result
    for name in FRESH_NAMES:
        restored = replace_once(
            restored, f"new {name}[]:bitstring;", f"new {name}:bitstring;"
        )
    if restored != source:
        raise ValueError(
            "The generated model differs beyond the four fresh-name annotations."
        )
    return result


def project_world(source: str, side: int) -> str:
    """Take fst/snd of the archived choice biprocess for a separate reachability run."""
    choice = "choice[root0,root1]"
    if side not in (0, 1) or source.count(choice) not in (1, 2):
        raise ValueError("Unexpected identity selector")
    return source.replace(choice, ("root0", "root1")[side])


def witness_model(projected: str) -> str:
    # done1 is private. Only the final vehicle acceptance sends on it; the second
    # pair of roles starts after done0, which is emitted after the first acceptance.
    source = replace_once(
        projected,
        "event Retired.",
        f"event Retired.\nevent {EVENT}.\nquery event({EVENT}).",
    )
    root_binding = re.search(
        r"^  let r0=root[01] in let r1=root[01] in\n", source, re.MULTILINE
    )
    if root_binding is None or "choice[" in source:
        raise ValueError("Could not isolate the selected world")
    prologue, roles = (
        source[: root_binding.end()],
        source[root_binding.end() :].rstrip(),
    )
    return (
        prologue + "(" + roles + f" | (in(done1,lastSid:bitstring); event {EVENT}))\n"
    )


def make_inputs(root: Path, source: dict[str, str]) -> tuple[dict[str, Path], dict]:
    inputs, inventory, annotated = {}, {}, {}
    for name, original in source.items():
        revised = annotate(original)
        annotated[name] = revised
        before = root / "models" / "original" / (name + ".pv")
        after = root / "models" / "annotated" / (name + ".pv")
        save_text(before, original)
        save_text(after, revised)
        edits = difflib.unified_diff(
            original.splitlines(keepends=True),
            revised.splitlines(keepends=True),
            fromfile=f"original/{name}.pv",
            tofile=f"annotated/{name}.pv",
        )
        save_text(root / "changes" / (name + ".diff"), "".join(edits))
        inventory[name] = {
            "original_sha256": file_hash(before),
            "annotated_sha256": file_hash(after),
        }
        inputs[name] = after
    left = project_world(annotated["active_identity"], 0)
    if left != project_world(annotated["active_linkability"], 0):
        raise ValueError("The two left-hand worlds differ.")
    worlds = {
        "world_00": left,
        "world_11": project_world(annotated["active_identity"], 1),
        "world_01": project_world(annotated["active_linkability"], 1),
    }
    for name, projected in worlds.items():
        path = root / "models" / "reachability" / (name + ".pv")
        save_text(path, witness_model(projected))
        inputs[name] = path
    return inputs, inventory


def find_solver(requested: str | None) -> tuple[Path, str]:
    if requested:
        candidates = [requested]
    else:
        cache = Path(".mobiheal-tools") / "proverif-2.05"
        candidates = [
            "proverif",
            str(Path.cwd() / cache),
            str(Path(__file__).resolve().parent / cache),
        ]
        if os.environ.get("OPAM_SWITCH_PREFIX"):
            candidates.append(
                str(Path(os.environ["OPAM_SWITCH_PREFIX"]) / "bin" / "proverif")
            )
    diagnostics = []
    for candidate in candidates:
        located = shutil.which(os.path.expanduser(candidate))
        if located is None:
            continue
        binary = Path(located).resolve()
        try:
            info = subprocess.run(
                [str(binary), "-help"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            diagnostics.append(str(err))
            continue
        first = next((s for s in info.stdout.splitlines() if s.strip()), "")
        if re.match(r"^ProVerif\s+2\.05(?:\.(?!\d)|\s|$)", first, re.IGNORECASE):
            return binary, first
        diagnostics.append(first)
    why = " ".join(diagnostics)
    raise ValueError(
        "ProVerif 2.05 is required. Put it on PATH or pass --proverif /path/to/proverif. "
        + why
    )


# The cap applies only to the checker subprocess. The launcher becomes ProVerif
# by exec, so the timeout also terminates that checker. Windows uses the timeout.
MEMORY_LAUNCHER = """\
import os, resource, sys
request = int(sys.argv[1]) * 1024**2
soft, hard = resource.getrlimit(resource.RLIMIT_AS)
limits = [request] + [v for v in (soft, hard) if v != resource.RLIM_INFINITY]
resource.setrlimit(resource.RLIMIT_AS, (min(limits), hard))
os.execv(sys.argv[2], sys.argv[2:])
"""


def classify(status: str, lines: list[str], privacy: bool) -> tuple[str, str]:
    if status in ("time limit", "memory limit"):
        return "OPEN", status
    if status != "completed":
        return "ERROR", status
    expected = EQUIVALENCE_RESULT if privacy else REACHABLE_RESULT
    if lines == [expected]:
        return (
            ("PROVED", "observational equivalence")
            if privacy
            else ("REACHABLE", "second vehicle accepted")
        )
    if any(
        "cannot be proved" in line.lower() or "could not be proved" in line.lower()
        for line in lines
    ):
        return "OPEN", "inconclusive checker output"
    if not lines:
        return "OPEN", "no RESULT line"
    return "UNEXPECTED", "inspect the raw RESULT lines"


def check_model(
    binary: Path, root: Path, name: str, model: Path, seconds: int, memory_mib: int
) -> dict:
    relative_model = model.relative_to(root).as_posix()
    log = root / "logs" / (name + ".log")
    command = [str(binary), relative_model]
    if os.name == "posix":
        command = [
            sys.executable,
            "-I",
            "-c",
            MEMORY_LAUNCHER,
            str(memory_mib),
            *command,
        ]
    start = time.monotonic()
    exit_code = None
    with log.open("wb") as stream:
        try:
            run = subprocess.run(
                command,
                stdout=stream,
                stderr=subprocess.STDOUT,
                cwd=root,
                timeout=seconds,
            )
            exit_code = run.returncode
            status = "completed" if exit_code == 0 else f"checker exit {exit_code}"
        except subprocess.TimeoutExpired:
            status = "time limit"
        except OSError as err:
            stream.write((str(err) + "\n").encode("utf-8", errors="replace"))
            status = "launch error"
    elapsed = round(time.monotonic() - start, 3)
    results = []
    with log.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if line.startswith("RESULT "):
                results.append(line.strip())
            if re.search(
                r"out[ _]of[ _]memory|cannot allocate memory", line, re.IGNORECASE
            ):
                status = "memory limit"
    privacy = name in MODEL_SHA256
    verdict, detail = classify(status, results, privacy)
    print(f"{name}: {verdict} ({elapsed:.3f} s)", flush=True)
    return {
        "check": name,
        "kind": "active privacy" if privacy else "reachability",
        "verdict": verdict,
        "detail": detail,
        "status": status,
        "return_code": exit_code,
        "elapsed_s": elapsed,
        "model": relative_model,
        "log": log.relative_to(root).as_posix(),
        "solver_result": "\n".join(results),
    }


def package_evidence(root: Path) -> Path:
    files = sorted(p for p in root.rglob("*") if p.is_file())
    manifest = root / "manifest.json"
    save_json(manifest, {p.relative_to(root).as_posix(): file_hash(p) for p in files})
    archive = root / "mobiheal_privacy_evidence.zip"
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as bundle:
        for path in files + [manifest]:
            bundle.write(path, path.relative_to(root).as_posix())
    return archive


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--archive",
        type=Path,
        help="Check the two model hashes against your own remaining_formal_runs.zip",
    )
    parser.add_argument(
        "--proverif",
        help="Path to ProVerif 2.05; defaults to PATH or the original driver's cache",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("active_privacy_runs"),
        help="Parent for per-run output directories",
    )
    parser.add_argument(
        "--seconds",
        type=int,
        default=300,
        help="Wall-clock budget per checker invocation",
    )
    parser.add_argument(
        "--memory-mib",
        type=int,
        default=1024,
        help="Address-space limit per checker on Linux/POSIX",
    )
    args = parser.parse_args()
    if args.seconds < 1 or args.memory_mib < 1:
        parser.error("Both resource limits must be positive.")
    try:
        source, provenance = get_models(args.archive)
        binary, version = find_solver(args.proverif)
    except (OSError, ValueError, zipfile.BadZipFile) as err:
        print(str(err), file=sys.stderr)
        return 1

    args.out.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    root = Path(
        tempfile.mkdtemp(dir=args.out, prefix=now.strftime("%Y%m%dT%H%M%SZ-"))
    ).resolve()
    print(f"Run directory: {root}", flush=True)
    for subdir in (
        "models/original",
        "models/annotated",
        "models/reachability",
        "changes",
        "logs",
    ):
        (root / subdir).mkdir(parents=True)
    shutil.copyfile(__file__, root / "mobiheal_active_privacy.py")
    inputs, inventory = make_inputs(root, source)
    save_json(
        root / "environment.json",
        {
            "started_utc": now.isoformat(),
            "platform": platform.platform(),
            "python": sys.version,
            "proverif_version": version,
            "proverif_sha256": file_hash(binary),
            "driver_sha256": file_hash(root / "mobiheal_active_privacy.py"),
            "command": sys.argv,
            "per_model_seconds": args.seconds,
            "posix_per_model_memory_mib": args.memory_mib
            if os.name == "posix"
            else None,
            "source": provenance,
            "models": inventory,
            "manual": MANUAL,
        },
    )
    rows = [
        check_model(binary, root, name, model, args.seconds, args.memory_mib)
        for name, model in inputs.items()
    ]
    with (root / "results.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    counts = Counter(row["verdict"] for row in rows)
    complete = counts["PROVED"] == 2 and counts["REACHABLE"] == 3
    code = 0 if complete else (1 if counts["ERROR"] or counts["UNEXPECTED"] else 2)
    save_json(
        root / "summary.json",
        {
            "complete": complete,
            "exit_code": code,
            "counts": dict(counts),
            "checks": rows,
            "comparisons": {
                "active_identity": ["world_00", "world_11"],
                "active_linkability": ["world_00", "world_01"],
            },
            "scope": "Two sequential symbolic challenges with matched public contexts, active public-channel inputs, and the archived old-target disclosures. The private done0 signal gates the second handover on first vehicle acceptance.",
            "interpretation": "Each privacy verdict comes from the full archived biprocess with four new-name annotations. The three separate single-world queries check reachability only. General many-session computational privacy and physical tracking are outside these checks.",
        },
    )
    archive = package_evidence(root)
    print(f"Evidence: {archive}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
