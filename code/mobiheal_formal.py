#!/usr/bin/env python3
# /// script
# requires-python = ">=3.12"
# dependencies = ["z3-solver>=4.12"]
# ///
"""MobiHeal formal verification. Run `python mobiheal_formal.py`.

Executes eight embedded ProVerif models and the published Z3 transition system.
Each run writes CSV, model sources/SMT queries, solver logs, hashes and a summary.
On POSIX the first run can build pinned ProVerif 2.05 in .mobiheal-tools using
make and a C compiler. On Windows supply --proverif PATH or use WSL. Python 3.12+.
Use --timeout SECONDS to change the per-model budget. A missing/incomplete required
verdict or an unexpected result makes the process exit nonzero after saving evidence.

Source notebook: https://github.com/umborhan/MobiHeal/blob/main/code/MobiHeal.ipynb
Models reproduced under the MIT license printed below. The ProVerif sources and
published Z3 model are byte-identical to the notebook-generated files. The runner
also requires the effects of the six positive Z3 witnesses and actual index reuse
in the rollback control. See the saved SMT-LIB inputs for these constraints.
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
import csv
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

PV_VERSION = "2.05"
PV_SUM = "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4"
OCAML_SUM = "c2d706432f93ba85bd3383fa451d74543c32a4e84a1afaf3e8ace18f7f097b43"


def unpack(directory, name, sha256, urls):
    """Download one official release and verify its opam-repository digest before extraction."""
    archive = directory / (name + ".tgz")
    errors = []
    for url in urls:
        try:
            with (
                urllib.request.urlopen(url, timeout=60) as response,
                archive.open("wb") as dest,
            ):
                shutil.copyfileobj(response, dest)
            if hashlib.sha256(archive.read_bytes()).hexdigest() != sha256:
                raise ValueError("release digest mismatch")
            with tarfile.open(archive, "r:gz") as contents:
                contents.extractall(directory, filter="data")
            return directory / name
        except (OSError, ValueError, tarfile.TarError) as error:
            errors.append(f"{url}: {error}")
    raise RuntimeError("\n".join(errors))


def identify_pv(exe):
    text = subprocess.run(
        [str(exe), "-help"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    ).stdout
    return re.search(r"ProVerif\s+2\.05\b", text, re.I) is not None


def get_proverif(requested, cache, log_path):
    if requested:
        exe = Path(requested).expanduser().resolve()
        if not exe.is_file() or not identify_pv(exe):
            raise RuntimeError(f"Expected a ProVerif 2.05 executable at {exe}")
        return exe
    candidate = shutil.which("proverif")
    if candidate and identify_pv(candidate):
        return Path(candidate)
    cache = Path(cache).expanduser().resolve()
    target = cache / "proverif-2.05"
    if target.is_file() and identify_pv(target):
        return target
    if os.name != "posix":
        raise RuntimeError(
            "Supply the official Windows ProVerif 2.05 binary via --proverif, or run this script in WSL."
        )
    for program in ("make", "cc", "sh"):
        if not shutil.which(program):
            raise RuntimeError(
                f"The first-run ProVerif build requires {program} or an installed ProVerif 2.05."
            )
    cache.mkdir(parents=True, exist_ok=True)
    print("Building ProVerif 2.05 locally. First run only.", flush=True)
    with (
        tempfile.TemporaryDirectory(prefix="build-", dir=cache) as temp,
        log_path.open("w") as log,
    ):
        root = Path(temp)
        env = os.environ.copy()
        # Some systems expose a read-only system temporary directory.
        env["TMPDIR"] = str(root)

        def build(cmd, cwd):
            print(" ".join(map(str, cmd)), file=log, flush=True)
            subprocess.run(
                cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT, check=True
            )

        # ProVerif 2.05 targets OCaml 4. Use the pinned compiler for other major versions.
        compiler = shutil.which("ocamlopt")
        if not compiler or not subprocess.check_output(
            [compiler, "-version"], text=True
        ).strip().startswith("4."):
            ocaml = unpack(
                root,
                "ocaml-4.14.2",
                OCAML_SUM,
                [
                    "https://opam.ocaml.org/cache/sha256/"
                    + OCAML_SUM[:2]
                    + "/"
                    + OCAML_SUM,
                    "https://github.com/ocaml/ocaml/archive/4.14.2.tar.gz",
                ],
            )
            prefix = root / "compiler"
            build(["./configure", "--prefix=" + str(prefix)], ocaml)
            build(["make", "-j" + str(min(6, os.cpu_count() or 1)), "world.opt"], ocaml)
            build(["make", "install"], ocaml)
            env["PATH"] = str(prefix / "bin") + os.pathsep + env["PATH"]
        pv = unpack(
            root,
            "proverif2.05",
            PV_SUM,
            [
                "https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz",
                "https://opam.ocaml.org/cache/sha256/" + PV_SUM[:2] + "/" + PV_SUM,
            ],
        )
        build(["sh", "build", "-nointeract"], pv)
        exe = pv / "proverif"
        if not identify_pv(exe):
            raise RuntimeError(f"Version check failed. See {log_path}")
        os.replace(exe, target)
    return target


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


# Ordered model names and manuscript objectives. Each source below is embedded verbatim.
PV_TASKS = {
    "Explicit_Transcript": "PV1–PV3",
    "Single_Challenge_Privacy": "PV4",
    "Target_Credential_Leak_Mutant": "PV5",
    "Two_Hops_Same_Root": "PV6–PV7",
    "Two_Challenge_Identity_Swap": "PV8",
    "Two_Challenge_Linkability": "PV8",
    "Replicated_AKE": "Supplement — replicated AKE",
    "AKE_Baseline": "Supplement — baseline",
}
BOUNDS = dict(nrecords=2, nkeys=3, q=2, steps=10)
SAFETY = (
    "no_reuse",
    "no_rollback",
    "no_multiple_decap",
    "gate_invalid",
    "counter_guard",
    "no_double_allocation",
    "offered_then_spent_or_abandoned",
)


def store_json(path, data):
    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run_states(model_path, out, seconds):
    """Keep the published transitions, and require each reachability witness to take effect."""
    import importlib.util
    import z3

    spec = importlib.util.spec_from_file_location("published_bounded_model", model_path)
    source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(source)
    rows = []

    def solve(solver, m, name, category, condition, expected):
        solver.push()
        solver.add(condition)
        solver.set(timeout=seconds * 1000)
        t = time.monotonic()
        actual = str(solver.check())
        elapsed = time.monotonic() - t
        suffix = name + ".smt2"
        (out / "models" / suffix).write_text(solver.to_smt2(), encoding="utf-8")
        witness = None
        if actual == "sat":
            model = solver.model()

            def val(expr):
                return model.eval(expr, model_completion=True).as_long()

            witness = []
            for i in range(BOUNDS["steps"]):
                witness.append(
                    {
                        "t": i,
                        "action": source.ACTIONS[val(m["act"][i])],
                        "group": val(m["who"][i]),
                        "key_argument": val(m["idx"][i]),
                        "keys_after": [val(x) for x in m["ks"][i + 1]],
                        "counters_after": [val(x) for x in m["counter"][i + 1]],
                    }
                )
        log = {
            "property": name,
            "result": actual,
            "expected": expected,
            "seconds": elapsed,
            "reason_unknown": solver.reason_unknown() if actual == "unknown" else None,
            "witness": witness,
        }
        store_json(out / "logs" / (name + ".json"), log)
        rows.append(
            {
                "model": "Z3 bounded state",
                "id": category,
                "query": name,
                "verdict": actual,
                "expected": expected,
                "run_status": "complete",
                "seconds": round(elapsed, 4),
            }
        )
        solver.pop()

    s, m = source.model(**BOUNDS)
    for prop in SAFETY:
        solve(s, m, prop, "Z1–Z7", source.violation(m, prop), "unsat")
    # Guard witnesses explicitly. In the historical model, inapplicable actions can stutter.
    O, F, C, T, X, R, B, D, I = (
        source.OFFER,
        source.FINISH,
        source.CONFIRM_M3,
        source.TIMEOUT,
        source.CRASH,
        source.RETX_M2,
        source.SLOW_B0,
        source.AUTH_B3,
        source.BAD_B3,
    )
    sequences = [
        ("complete_and_confirm", [(O, 0, 0), (F, 0, 0), (C, 0, 0)]),
        ("two_records_interleaved", [(O, 0, 0), (O, 1, 1), (F, 0, 0), (F, 1, 1)]),
        (
            "retry_after_timeout",
            [(O, 0, 0), (T, 0, 0), (O, 0, 1), (F, 0, 1), (C, 0, 1)],
        ),
        (
            "crash_abandons_then_retry",
            [(O, 0, 0), (X, 0, 0), (O, 0, 1), (F, 0, 1), (C, 0, 1)],
        ),
        (
            "crash_preserves_completed_M3",
            [(O, 0, 0), (F, 0, 0), (X, 0, 0), (R, 0, 0), (C, 0, 0)],
        ),
        ("slow_recovery_counter", [(O, 0, 0), (B, 0, 0), (D, 0, 0), (I, 0, 0)]),
    ]
    guards = {
        O: "offers",
        F: "finishes",
        T: "timeouts",
        C: "confirms",
        B: "slow_b0",
        D: "slow_b3",
    }
    for name, seq in sequences:
        constraints = []
        for i, (action, group, index) in enumerate(seq):
            constraints.extend(
                (m["act"][i] == action, m["who"][i] == group, m["idx"][i] == index)
            )
            if action in guards:
                constraints.append(m["expr"][guards[action]][i][group])
            if action == R:
                constraints.extend(
                    (
                        m["gs"][i][group] == source.COMPLETED,
                        m["m3cache"][i][group],
                        m["decap"][i][index] == m["decap"][i + 1][index],
                    )
                )
        if name in ("crash_abandons_then_retry", "retry_after_timeout"):
            constraints.append(m["ks"][2][0] == source.ABANDONED)
        if name == "slow_recovery_counter":
            constraints.extend((m["counter"][3][0] == 1, m["counter"][4][0] == 1))
        solve(s, m, name, "Z8", z3.And(*constraints), "sat")
    mutant, m = source.model(**BOUNDS, rollback_mutant=True)
    solve(
        mutant,
        m,
        "rollback_reoffers_index",
        "Z9",
        source.violation(m, "no_reuse"),
        "sat",
    )
    return rows


def result_lines(logpath):
    # ProVerif prints one RESULT line per query. The non-conclusive grammar omits “is”.
    pattern = re.compile(
        r"^RESULT\s+(.+?)\s+(?:(?:is\s+)?(true|false)|((?:cannot|could not) be proved))(?:\s*\([^\n]*\))?\.\s*$",
        re.I,
    )
    found = []
    with logpath.open(encoding="utf-8", errors="replace") as lines:
        for line in lines:
            if not line.lstrip().startswith("RESULT "):
                continue
            match = pattern.match(line.strip())
            if match:
                found.append((match[1], match[2].lower() if match[2] else "no verdict"))
            else:
                found.append((line.strip(), "unparsed result"))
    return found


def pv_expectation(name, query):
    q = query.lower()
    if name.startswith("Two_Challenge_"):
        return "open"
    if "equivalence" in q:
        return "true"
    if "==>" in q:
        if (
            name == "Target_Credential_Leak_Mutant"
            and "rsucompleted" in q.split("==>")[0]
        ):
            return "false"
        return "true"
    if "attacker(" in q:
        return "false" if name == "Target_Credential_Leak_Mutant" else "true"
    if "event(" in q:
        return "false"  # ProVerif prints the NEGATION of event reachability.
    return "inspect"


def run_one_pv(exe, out, seconds, privacy_seconds, memory_mib, name, obj):
    rows = []
    filename = "MobiHeal_" + name + ".pv"
    path = out / "models" / filename
    log_path = out / "logs" / (name + ".log")
    t = time.monotonic()
    command = [str(exe), str(path)]
    # A separate single-threaded launcher sets the cap only on this solver process.
    # preexec_fn is unsafe when called by a multithreaded Python parent.
    bounded_memory = obj == "PV8" and os.name == "posix" and memory_mib > 0
    if bounded_memory:
        launcher = (
            "import os,resource,sys; n=int(sys.argv[1])*1024*1024; "
            "soft,hard=resource.getrlimit(resource.RLIMIT_AS); "
            "limit=min(n,hard) if hard!=resource.RLIM_INFINITY else n; "
            "resource.setrlimit(resource.RLIMIT_AS,(limit,hard)); "
            "os.execv(sys.argv[2],sys.argv[2:])"
        )
        command = [sys.executable, "-I", "-c", launcher, str(memory_mib), *command]
    with log_path.open("w") as log:
        try:
            proc = subprocess.run(
                command,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=privacy_seconds if obj == "PV8" else seconds,
            )
            status = (
                "complete"
                if proc.returncode == 0
                else f"error (exit {proc.returncode})"
            )
        except subprocess.TimeoutExpired:
            status = "timeout"
    if bounded_memory and status.startswith("error"):
        with log_path.open(encoding="utf-8", errors="replace") as diagnostics:
            if any(
                re.search(
                    r"out[ _]of[ _]memory|cannot allocate memory|out of memory",
                    line,
                    re.I,
                )
                for line in diagnostics
            ):
                status = "resource limit (memory)"
    elapsed = round(time.monotonic() - t, 4)
    queries = result_lines(log_path)
    expected_n = max(1, len(re.findall(r"^query\b", path.read_text(), re.M)))
    if status == "complete" and len(queries) != expected_n:
        status = f"incomplete output ({len(queries)}/{expected_n} queries)"
    for query, verdict in queries:
        rows.append(
            {
                "model": name,
                "id": obj,
                "query": query,
                "verdict": verdict,
                "expected": pv_expectation(name, query),
                "run_status": status,
                "seconds": elapsed,
            }
        )
    if len(queries) < expected_n:
        rows.append(
            {
                "model": name,
                "id": obj,
                "query": f"{expected_n - len(queries)} unanswered query/queries",
                "verdict": "no verdict",
                "expected": "open" if name.startswith("Two_Challenge_") else "inspect",
                "run_status": status,
                "seconds": elapsed,
            }
        )
    print(f"{obj}: {name} — {status}, {len(queries)} solver results", flush=True)
    return rows


def run_pv(exe, out, seconds, privacy_seconds, memory_mib):
    # Open equivalence searches have their own budget and do not block the AKE checks.
    from concurrent.futures import ThreadPoolExecutor

    found = {}
    with ThreadPoolExecutor(max_workers=2 if (os.cpu_count() or 1) >= 3 else 1) as pool:
        open_jobs = {
            name: pool.submit(
                run_one_pv, exe, out, seconds, privacy_seconds, memory_mib, name, obj
            )
            for name, obj in PV_TASKS.items()
            if obj == "PV8"
        }
        for name, obj in PV_TASKS.items():
            if name not in open_jobs:
                found[name] = run_one_pv(
                    exe, out, seconds, privacy_seconds, memory_mib, name, obj
                )
        for name, task in open_jobs.items():
            found[name] = task.result()
    return [row for name in PV_TASKS for row in found[name]]


def main():
    import datetime
    import z3

    p = argparse.ArgumentParser(
        description="Run the MobiHeal symbolic and bounded-state verification experiments."
    )
    p.add_argument("--out", type=Path, default=Path("mobiheal_formal_results"))
    p.add_argument("--proverif", help="Path to an installed ProVerif 2.05 executable")
    p.add_argument(
        "--tools-dir",
        type=Path,
        default=Path(".mobiheal-tools"),
        help="Reusable first-run compiler cache",
    )
    p.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Wall-clock seconds per main ProVerif model or Z3 query",
    )
    p.add_argument(
        "--privacy-timeout",
        type=int,
        default=600,
        help="Seconds per open two-challenge equivalence experiment",
    )
    p.add_argument(
        "--privacy-memory-mib",
        type=int,
        default=512,
        help="POSIX address-space limit per open privacy search in MiB; 0 disables it",
    )
    args = p.parse_args()
    if args.privacy_memory_mib < 0:
        p.error("--privacy-memory-mib must be nonnegative")
    if min(args.timeout, args.privacy_timeout) < 1:
        p.error("--timeout must be positive")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    out = (args.out / stamp).resolve()
    (out / "logs").mkdir(parents=True)
    (out / "models").mkdir()
    print(f"Verification output: {out}", flush=True)
    for filename, content in MODEL_SOURCES.items():
        (out / "models" / filename).write_bytes(content.encode("utf-8"))
    origin = {name: digest(out / "models" / name) for name in MODEL_SOURCES}
    info = {
        "python": sys.version,
        "platform": platform.platform(),
        "z3": z3.get_version_string(),
        "steps_and_entities": BOUNDS,
        "timeout_s": args.timeout,
        "extension_timeout_s": args.privacy_timeout,
        "extension_memory_mib": args.privacy_memory_mib if os.name == "posix" else None,
        "script_sha256": digest(Path(__file__)),
        "model_sha256": origin,
        "notebook_git_blob": NOTEBOOK_BLOB,
        "interpretation": "Z3 checks bounded atomic transitions. ProVerif checks symbolic roles and a challenge payload. Reconciliation is an abstract state action. Computational AKE, full erasure and physical deployment require separate evidence.",
    }
    store_json(out / "environment.json", info)
    state_rows = run_states(
        out / "models" / "mobiheal_z3_current.py", out, args.timeout
    )
    print(f"Z3 finished {len(state_rows)} checks.", flush=True)
    error = None
    try:
        exe = get_proverif(
            args.proverif, args.tools_dir, out / "logs" / "proverif_build.txt"
        )
        info["proverif"] = {"version": PV_VERSION, "executable_sha256": digest(exe)}
        rows = state_rows + run_pv(
            exe, out, args.timeout, args.privacy_timeout, args.privacy_memory_mib
        )
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        error = f"ProVerif unavailable: {exc}. See the build log if present."
        rows = state_rows + [
            {
                "model": name,
                "id": obj,
                "query": "model not run",
                "verdict": "no verdict",
                "expected": "inspect",
                "run_status": error,
                "seconds": 0,
            }
            for name, obj in PV_TASKS.items()
        ]
    store_json(out / "environment.json", info)
    with (out / "formal_results.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    issues = [
        r
        for r in rows
        if (
            r["verdict"] == "unparsed result"
            or (
                r["expected"] not in ("open",)
                and (r["expected"] != r["verdict"] or r["run_status"] != "complete")
            )
            or (
                r["expected"] == "open"
                and r["run_status"]
                not in ("complete", "timeout", "resource limit (memory)")
            )
        )
    ]
    open_without_verdict = sum(
        r["expected"] == "open" and r["verdict"] == "no verdict" for r in rows
    )
    store_json(
        out / "summary.json",
        {
            "rows": rows,
            "unexpected_or_missing": issues,
            "open_queries_without_verdict": open_without_verdict,
            "setup_error": error,
            "scope": info["interpretation"],
        },
    )
    lines = [
        "# MobiHeal formal verification",
        "",
        info["interpretation"],
        "",
        "| ID | Model or property | Actual verdict |",
        "|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f"| {row['id']} | {row['model']} / `{row['query']}` | {row['verdict']}"
            + (f" ({row['run_status']})" if row["verdict"] == "no verdict" else "")
            + " |"
        )
    lines.extend(
        [
            "",
            "Reachability queries printed as `not event(...) is false` have a reachable event. The two PV8 extensions are open research queries. The CSV retains solver status for every model.",
        ]
    )
    if error:
        lines.extend(["", error])
        print(error, file=sys.stderr)
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    store_json(
        out / "manifest.json",
        {
            str(x.relative_to(out)): digest(x)
            for x in sorted(out.rglob("*"))
            if x.is_file() and "__pycache__" not in x.parts
        },
    )
    print(
        f"{len(issues)} required-result discrepancies. {open_without_verdict} open extension queries have no verdict. Summary: {out / 'summary.md'}",
        flush=True,
    )
    return int(bool(issues or error))


NOTEBOOK_BLOB = "c7eb4eb12b30112b9238912c29d81b54e083b138"
MODEL_SOURCES = {
    "MobiHeal_AKE_Baseline.pv": r"""(* MobiHeal M0-M3 single-target symbolic AKE abstraction. UNPROVED until ProVerif runs.
   Source: MobiHeal Sections 3.3-3.5; equations (2)-(6).
   Old RSU's credential, derived from the same vehicle root using a DIFFERENT
   target ID, is deliberately leaked to the Dolev-Yao attacker before M0.
   The target and vehicle root are not compromised before the challenge.
   The vehicle root is disclosed after the target completes one handover.
   Public radio channel is fully attacker-controlled.
   One ephemeral target key and one prepared target record are modeled.

   IDEALIZATIONS: ML-KEM is abstract public-key encryption with perfect secrecy;
   KMAC is a free (unbreakable) constructor; XOR/PRF combiner an opaque function;
   certified ML-DSA/Merkle membership represented by a trusted verification
   key and signed leaf. Crash persistence, B0-B3 recovery, multiple attempts,
   revocation/epoch state, and transcript unlinkability are NOT modeled here.
   This is neither a computational PQ proof nor a full-paper proof.
*)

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

(* Sanity checks: ProVerif prints "not event(...) is false" when
   a matching event IS reachable (and "true" if dead/vacuous). *)
query sid:bitstring,k:bitstring; event(RSUCompleted(sid,k)).
query sid:bitstring,k:bitstring; event(VehicleAccepted(sid,k)).
query attacker(challenge_payload).
query sid:bitstring,k:bitstring;
  event(RSUCompleted(sid,k)) ==> event(VehicleSentM2(sid,k)).
query sid:bitstring,k:bitstring;
  event(VehicleAccepted(sid,k)) ==> event(RSUCompleted(sid,k)).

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
  new root:bitstring;
  new counter:bitstring;
  new kem_sk:skey;
  new sign_sk:signsk;
  new done:channel;
  let P = pseud(root,honest_target,counter,attempt_id) in
  let A = auth(root,honest_target,counter,attempt_id) in
  let Aold = auth(root,previous_target,counter,attempt_id) in
  event OldRSULeaked;
  out(c,Aold);
  out(c,spk(sign_sk));
  out(c,pk(kem_sk));
  (Vehicle(A,P,honest_target,window_id,spk(sign_sk))
   | Target(A,P,honest_target,window_id,epoch_id,pool_index,kem_sk,sign_sk,done)
   | (in(done,ack:bitstring); event VehicleRootLeaked; out(c,root)) )
""",
    "MobiHeal_Explicit_Transcript.pv": r"""(* EXPERIMENTAL strengthened model: explicit authorization context and full M0,M1,M2
   in authenticated event tuples. Must be parsed and proved by ProVerif before citing.
   Retains original idealized KEM/Merkle constructs and distinct-root replication. *)
(* MobiHeal M0-M3 single-target symbolic AKE abstraction. UNPROVED until ProVerif runs.
   Source: MobiHeal Sections 3.3-3.5; equations (2)-(6).
   Old RSU's credential, derived from the same vehicle root using a DIFFERENT
   target ID, is deliberately leaked to the Dolev-Yao attacker before M0.
   The target and vehicle root are not compromised before the challenge.
   The vehicle root is disclosed after the target completes one handover.
   Public radio channel is fully attacker-controlled.
   One ephemeral target key and one prepared target record are modeled.

   IDEALIZATIONS: ML-KEM is abstract public-key encryption with perfect secrecy;
   KMAC is a free (unbreakable) constructor; XOR/PRF combiner an opaque function;
   certified ML-DSA/Merkle membership represented by a trusted verification
   key and signed leaf. Crash persistence, B0-B3 recovery, multiple attempts,
   revocation/epoch state, and transcript unlinkability are NOT modeled here.
   This is neither a computational PQ proof nor a full-paper proof.
*)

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
event VehicleSentM2(bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring).
event RSUCompleted(bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring).
event VehicleAccepted(bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring).
event OldRSULeaked.
event VehicleRootLeaked.

(* Unbounded sessions from distinct, freshly enrolled vehicles. No vehicle root
   leaks before its OWN target completion. Non-injective baseline queries
   are strengthened to INJECTIVE correspondence. This file MUST BE RUN.
   It does not model two handovers under one retained vehicle root. *)
event TargetAttemptStarted(bitstring,bitstring).
query sid:bitstring,k:bitstring,p:bitstring,r:bitstring,w:bitstring,m0v:bitstring,m1v:bitstring,m2v:bitstring;
  inj-event(RSUCompleted(sid,k,p,r,w,m0v,m1v,m2v)) ==> inj-event(VehicleSentM2(sid,k,p,r,w,m0v,m1v,m2v)).
query sid:bitstring,k:bitstring,p:bitstring,r:bitstring,w:bitstring,m0v:bitstring,m1v:bitstring,m2v:bitstring;
  inj-event(VehicleAccepted(sid,k,p,r,w,m0v,m1v,m2v)) ==> inj-event(RSUCompleted(sid,k,p,r,w,m0v,m1v,m2v)).
query attacker(challenge_payload).
query sid:bitstring,k:bitstring,p:bitstring,r:bitstring,w:bitstring,m0v:bitstring,m1v:bitstring,m2v:bitstring; event(RSUCompleted(sid,k,p,r,w,m0v,m1v,m2v)).
query sid:bitstring,k:bitstring,p:bitstring,r:bitstring,w:bitstring,m0v:bitstring,m1v:bitstring,m2v:bitstring; event(VehicleAccepted(sid,k,p,r,w,m0v,m1v,m2v)).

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
        event VehicleSentM2(sid,Kapp,P,R,W,M0,received1,M2);
        out(c,M2);
        in(c,received3:bitstring);
        let m3(=sid,actual_tauR:bitstring) = received3 in
        if actual_tauR = expected_tauR then
          event VehicleAccepted(sid,Kapp,P,R,W,M0,received1,M2);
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
        event RSUCompleted(sid,Kapp,P,R,W,received0,M1,received2);
        out(c,senc(challenge_payload,Kapp));
        out(c,m3(sid,tauR));
        out(done,sid);
        0.

(* Replicated VEHICLE registrations: sessions may interleave arbitrarily, but
   root and prepared target credential are independent per registration. *)
process
  !(
    new root:bitstring;
    new counter:bitstring;
    new kem_sk:skey;
    new sign_sk:signsk;
    new done:channel;
    let P = pseud(root,honest_target,counter,attempt_id) in
    let A = auth(root,honest_target,counter,attempt_id) in
    let Aold = auth(root,previous_target,counter,attempt_id) in
    event OldRSULeaked;
    out(c,Aold);
    out(c,spk(sign_sk));
    out(c,pk(kem_sk));
    (Vehicle(A,P,honest_target,window_id,spk(sign_sk))
     | Target(A,P,honest_target,window_id,epoch_id,pool_index,kem_sk,sign_sk,done)
     | (in(done,ack:bitstring); event VehicleRootLeaked; out(c,root)) )
   )
""",
    "MobiHeal_Replicated_AKE.pv": r"""(* MobiHeal M0-M3 single-target symbolic AKE abstraction. UNPROVED until ProVerif runs.
   Source: MobiHeal Sections 3.3-3.5; equations (2)-(6).
   Old RSU's credential, derived from the same vehicle root using a DIFFERENT
   target ID, is deliberately leaked to the Dolev-Yao attacker before M0.
   The target and vehicle root are not compromised before the challenge.
   The vehicle root is disclosed after the target completes one handover.
   Public radio channel is fully attacker-controlled.
   One ephemeral target key and one prepared target record are modeled.

   IDEALIZATIONS: ML-KEM is abstract public-key encryption with perfect secrecy;
   KMAC is a free (unbreakable) constructor; XOR/PRF combiner an opaque function;
   certified ML-DSA/Merkle membership represented by a trusted verification
   key and signed leaf. Crash persistence, B0-B3 recovery, multiple attempts,
   revocation/epoch state, and transcript unlinkability are NOT modeled here.
   This is neither a computational PQ proof nor a full-paper proof.
*)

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

(* Unbounded sessions from distinct, freshly enrolled vehicles. No vehicle root
   leaks before its OWN target completion. Non-injective baseline queries
   are strengthened to INJECTIVE correspondence. This file MUST BE RUN.
   It does not model two handovers under one retained vehicle root. *)
event TargetAttemptStarted(bitstring,bitstring).
query sid:bitstring,k:bitstring;
  inj-event(RSUCompleted(sid,k)) ==> inj-event(VehicleSentM2(sid,k)).
query sid:bitstring,k:bitstring;
  inj-event(VehicleAccepted(sid,k)) ==> inj-event(RSUCompleted(sid,k)).
query attacker(challenge_payload).
query sid:bitstring,k:bitstring; event(RSUCompleted(sid,k)).
query sid:bitstring,k:bitstring; event(VehicleAccepted(sid,k)).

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

(* Replicated VEHICLE registrations: sessions may interleave arbitrarily, but
   root and prepared target credential are independent per registration. *)
process
  !(
    new root:bitstring;
    new counter:bitstring;
    new kem_sk:skey;
    new sign_sk:signsk;
    new done:channel;
    let P = pseud(root,honest_target,counter,attempt_id) in
    let A = auth(root,honest_target,counter,attempt_id) in
    let Aold = auth(root,previous_target,counter,attempt_id) in
    event OldRSULeaked;
    out(c,Aold);
    out(c,spk(sign_sk));
    out(c,pk(kem_sk));
    (Vehicle(A,P,honest_target,window_id,spk(sign_sk))
     | Target(A,P,honest_target,window_id,epoch_id,pool_index,kem_sk,sign_sk,done)
     | (in(done,ack:bitstring); event VehicleRootLeaked; out(c,root)) )
   )
""",
    "MobiHeal_Single_Challenge_Privacy.pv": r"""(* ONE matched-context left/right privacy experiment for MobiHeal M0-M3.
   Both eligible candidate roots remain confidential; both old-RSU credentials
   are exposed, but their MSC mappings and TARGET records are not.
   All public timing, target, epoch, window, schedule are identical.
   Symbolic constructors, one challenge only, no metadata/location.
   ProVerif 'Observational equivalence is true' is required to claim proof.
   File is UNRUN and MAY yield cannot be proved (not necessarily an attack).
*)
(* MobiHeal M0-M3 single-target symbolic AKE abstraction. UNPROVED until ProVerif runs.
   Source: MobiHeal Sections 3.3-3.5; equations (2)-(6).
   Old RSU's credential, derived from the same vehicle root using a DIFFERENT
   target ID, is deliberately leaked to the Dolev-Yao attacker before M0.
   The target and vehicle root are not compromised before the challenge.
   The vehicle root is disclosed after the target completes one handover.
   Public radio channel is fully attacker-controlled.
   One ephemeral target key and one prepared target record are modeled.

   IDEALIZATIONS: ML-KEM is abstract public-key encryption with perfect secrecy;
   KMAC is a free (unbreakable) constructor; XOR/PRF combiner an opaque function;
   certified ML-DSA/Merkle membership represented by a trusted verification
   key and signed leaf. Crash persistence, B0-B3 recovery, multiple attempts,
   revocation/epoch state, and transcript unlinkability are NOT modeled here.
   This is neither a computational PQ proof nor a full-paper proof.
*)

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
  new counter:bitstring;
  new kem_sk:skey;
  new sign_sk:signsk;
  new done:channel;
  (* The adversary obtains history credentials for BOTH eligible candidates. *)
  let old0 = auth(root0,previous_target,counter,attempt_id) in
  let old1 = auth(root1,previous_target,counter,attempt_id) in
  out(c,old0);
  out(c,old1);
  let root = choice[root0,root1] in
  let P = pseud(root,honest_target,counter,attempt_id) in
  let A = auth(root,honest_target,counter,attempt_id) in
  out(c,spk(sign_sk));
  out(c,pk(kem_sk));
  (Vehicle(A,P,honest_target,window_id,spk(sign_sk))
   | Target(A,P,honest_target,window_id,epoch_id,pool_index,kem_sk,sign_sk,done))
""",
    "MobiHeal_Target_Credential_Leak_Mutant.pv": r"""(* MobiHeal M0-M3 single-target symbolic AKE abstraction. UNPROVED until ProVerif runs.
   Source: MobiHeal Sections 3.3-3.5; equations (2)-(6).
   Old RSU's credential, derived from the same vehicle root using a DIFFERENT
   target ID, is deliberately leaked to the Dolev-Yao attacker before M0.
   The target and vehicle root are not compromised before the challenge.
   The vehicle root is disclosed after the target completes one handover.
   Public radio channel is fully attacker-controlled.
   One ephemeral target key and one prepared target record are modeled.

   IDEALIZATIONS: ML-KEM is abstract public-key encryption with perfect secrecy;
   KMAC is a free (unbreakable) constructor; XOR/PRF combiner an opaque function;
   certified ML-DSA/Merkle membership represented by a trusted verification
   key and signed leaf. Crash persistence, B0-B3 recovery, multiple attempts,
   revocation/epoch state, and transcript unlinkability are NOT modeled here.
   This is neither a computational PQ proof nor a full-paper proof.
*)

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

(* Sanity checks: ProVerif prints "not event(...) is false" when
   a matching event IS reachable (and "true" if dead/vacuous). *)
query sid:bitstring,k:bitstring; event(RSUCompleted(sid,k)).
query sid:bitstring,k:bitstring; event(VehicleAccepted(sid,k)).
query attacker(challenge_payload).
query sid:bitstring,k:bitstring;
  event(RSUCompleted(sid,k)) ==> event(VehicleSentM2(sid,k)).
query sid:bitstring,k:bitstring;
  event(VehicleAccepted(sid,k)) ==> event(RSUCompleted(sid,k)).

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
  new root:bitstring;
  new counter:bitstring;
  new kem_sk:skey;
  new sign_sk:signsk;
  new done:channel;
  let P = pseud(root,honest_target,counter,attempt_id) in
  let A = auth(root,honest_target,counter,attempt_id) in
  let Aold = A in  (* INTENTIONALLY BROKEN: old-RSU compromise reveals target A *)
  event OldRSULeaked;
  out(c,Aold);
  out(c,spk(sign_sk));
  out(c,pk(kem_sk));
  (Vehicle(A,P,honest_target,window_id,spk(sign_sk))
   | Target(A,P,honest_target,window_id,epoch_id,pool_index,kem_sk,sign_sk,done)
   | (in(done,ack:bitstring); event VehicleRootLeaked; out(c,root)) )
""",
    "MobiHeal_Two_Challenge_Identity_Swap.pv": r"""(* Research extension: two consecutive matched public-context sessions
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
    "MobiHeal_Two_Challenge_Linkability.pv": r"""(* Research extension: matched-context TWO-SESSION LINKABILITY game.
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
    "MobiHeal_Two_Hops_Same_Root.pv": r"""(* Research extension: exactly two TARGET handovers with ONE retained vehicle root.
  Prior RSU target credentials for both counters are revealed; new-target
  credentials and KEM decapsulation keys remain uncompromised. The first
  VEHICLE acceptance is the sequencing boundary before the second handover.
  KEM, KMAC, ML-DSA/Merkle and state durability are IDEALIZED. This is
  symbolic q=2 evidence, NOT a computational or unbounded-q PCS proof. *)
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
event VehicleSentM2(bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring).
event RSUCompleted(bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring).
event VehicleAccepted(bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring,bitstring).
event TwoVehicleAcceptances.
event OldRSULeaked.
event VehicleRootLeaked.

(* Unbounded sessions from distinct, freshly enrolled vehicles. No vehicle root
   leaks before its OWN target completion. Non-injective baseline queries
   are strengthened to INJECTIVE correspondence. This file MUST BE RUN.
   It does not model two handovers under one retained vehicle root. *)
event TargetAttemptStarted(bitstring,bitstring).
query sid:bitstring,k:bitstring,p:bitstring,r:bitstring,w:bitstring,m0v:bitstring,m1v:bitstring,m2v:bitstring;
  inj-event(RSUCompleted(sid,k,p,r,w,m0v,m1v,m2v)) ==> inj-event(VehicleSentM2(sid,k,p,r,w,m0v,m1v,m2v)).
query sid:bitstring,k:bitstring,p:bitstring,r:bitstring,w:bitstring,m0v:bitstring,m1v:bitstring,m2v:bitstring;
  inj-event(VehicleAccepted(sid,k,p,r,w,m0v,m1v,m2v)) ==> inj-event(RSUCompleted(sid,k,p,r,w,m0v,m1v,m2v)).
query attacker(challenge_payload).
query sid:bitstring,k:bitstring,p:bitstring,r:bitstring,w:bitstring,m0v:bitstring,m1v:bitstring,m2v:bitstring; event(RSUCompleted(sid,k,p,r,w,m0v,m1v,m2v)).
query sid:bitstring,k:bitstring,p:bitstring,r:bitstring,w:bitstring,m0v:bitstring,m1v:bitstring,m2v:bitstring; event(VehicleAccepted(sid,k,p,r,w,m0v,m1v,m2v)).

let Vehicle(A:bitstring, P:bitstring, R:bitstring, W:bitstring, trusted_sign_pk:signpk,vehicle_done:channel) =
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
        event VehicleSentM2(sid,Kapp,P,R,W,M0,received1,M2);
        out(c,M2);
        in(c,received3:bitstring);
        let m3(=sid,actual_tauR:bitstring) = received3 in
        if actual_tauR = expected_tauR then
          event VehicleAccepted(sid,Kapp,P,R,W,M0,received1,M2);
          out(vehicle_done,sid);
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
        event RSUCompleted(sid,Kapp,P,R,W,received0,M1,received2);
        out(c,senc(challenge_payload,Kapp));
        out(c,m3(sid,tauR));
        out(done,sid);
        0.

(* Replicated VEHICLE registrations: sessions may interleave arbitrarily, but
   root and prepared target credential are independent per registration. *)
query event(TwoVehicleAcceptances).
process
  new root:bitstring;
  new counter0:bitstring;
  new counter1:bitstring;
  new kem_sk0:skey;
  new kem_sk1:skey;
  new sign_sk:signsk;
  new j0:bitstring;
  new j1:bitstring;
  new veh_done0:channel;
  new veh_done1:channel;
  new done0:channel;
  new done1:channel;
  let A0 = auth(root,honest_target,counter0,attempt_id) in
  let P0 = pseud(root,honest_target,counter0,attempt_id) in
  let A1 = auth(root,honest_target,counter1,attempt_id) in
  let P1 = pseud(root,honest_target,counter1,attempt_id) in
  let OldA0 = auth(root,previous_target,counter0,attempt_id) in
  let OldA1 = auth(root,previous_target,counter1,attempt_id) in
  event OldRSULeaked;
  out(c,OldA0);
  out(c,OldA1);
  out(c,spk(sign_sk));
  out(c,pk(kem_sk0));
  out(c,pk(kem_sk1));
  ( Vehicle(A0,P0,honest_target,window_id,spk(sign_sk),veh_done0)
  | Target(A0,P0,honest_target,window_id,epoch_id,j0,kem_sk0,sign_sk,done0)
  | (in(veh_done0,accepted0:bitstring);
     (Vehicle(A1,P1,honest_target,window_id,spk(sign_sk),veh_done1)
     | Target(A1,P1,honest_target,window_id,epoch_id,j1,kem_sk1,sign_sk,done1)
     | (in(veh_done1,accepted1:bitstring); event TwoVehicleAcceptances; 0))) )
""",
    "mobiheal_z3_current.py": r'''"""MobiHeal Section 3.5: bounded *symbolic state-machine* safety verification.

Requires: pip install z3-solver (Google Colab). Cryptographic guards and atomic
persistence are assumptions, NOT proven by these constraints. Concurrent records
are represented by all interleavings of atomic actions, not overlapping writes.
"""
from z3 import *
FREE, RESERVED, SPENT, ABANDONED = range(4)
UNUSED, OFFERED, COMPLETED, EXPIRED = range(4)
NOOP, OFFER, FINISH, TIMEOUT, CRASH, BAD_M0, BAD_M2, RETX_M0, RETX_M2, CONFIRM_M3, SLOW_B0, AUTH_B3, BAD_B3 = range(13)
ACTIONS = ['noop','authenticated_M0_and_durable_M1','valid_M2_and_spent_commit','offer_timeout','crash_restart','invalid_M0','invalid_M2','retransmit_exact_M0','retransmit_exact_M2','verify_M3','slow_recovery_B0','authenticated_slow_B3','invalid_slow_B3']

def model(nrecords=2, nkeys=3, q=2, steps=10, rollback_mutant=False):
    s=Solver()
    ks=[[Int(f'ks_{t}_{j}') for j in range(nkeys)] for t in range(steps+1)]
    ko=[[Int(f'owner_{t}_{j}') for j in range(nkeys)] for t in range(steps+1)]
    offered=[[Int(f'numoffers_{t}_{j}') for j in range(nkeys)] for t in range(steps+1)]
    decap=[[Int(f'numdecaps_{t}_{j}') for j in range(nkeys)] for t in range(steps+1)]
    gs=[[Int(f'group_{t}_{r}') for r in range(nrecords)] for t in range(steps+1)]
    attempts=[[Int(f'attempts_{t}_{r}') for r in range(nrecords)] for t in range(steps+1)]
    active=[[Int(f'active_{t}_{r}') for r in range(nrecords)] for t in range(steps+1)]
    counter=[[Int(f'counter_{t}_{r}') for r in range(nrecords)] for t in range(steps+1)]
    m1cache=[[Bool(f'm1cache_{t}_{r}') for r in range(nrecords)] for t in range(steps+1)]
    m3cache=[[Bool(f'm3cache_{t}_{r}') for r in range(nrecords)] for t in range(steps+1)]
    confirmed=[[Bool(f'confirmed_{t}_{r}') for r in range(nrecords)] for t in range(steps+1)]
    slow_pending=[[Bool(f'slow_pending_{t}_{r}') for r in range(nrecords)] for t in range(steps+1)]
    act=[Int(f'act_{t}') for t in range(steps)]
    who=[Int(f'who_{t}') for t in range(steps)]
    idx=[Int(f'idx_{t}') for t in range(steps)]
    for j in range(nkeys): s.add(ks[0][j]==FREE,ko[0][j]==-1,offered[0][j]==0,decap[0][j]==0)
    for r in range(nrecords):
        s.add(gs[0][r]==UNUSED,attempts[0][r]==0,active[0][r]==-1,counter[0][r]==0)
        s.add(m1cache[0][r]==False,m3cache[0][r]==False,confirmed[0][r]==False,slow_pending[0][r]==False)
    expr={'offers':[],'finishes':[],'timeouts':[],'confirms':[],'slow_b0':[],'slow_b3':[]}
    for t in range(steps):
        s.add(act[t]>=0,act[t]<=BAD_B3,who[t]>=0,who[t]<nrecords,idx[t]>=0,idx[t]<nkeys)
        for j in range(nkeys): s.add(ks[t][j]>=FREE,ks[t][j]<=ABANDONED,ko[t][j]>=-1,ko[t][j]<nrecords)
        for r in range(nrecords): s.add(gs[t][r]>=UNUSED,gs[t][r]<=EXPIRED,attempts[t][r]>=0,attempts[t][r]<=q,active[t][r]>=-1,active[t][r]<nkeys)
        offer_r=[]; finish_r=[]; timeout_r=[]; confirm_r=[]; slow_r=[]; b3_r=[]
        for r in range(nrecords):
            offer=And(act[t]==OFFER,who[t]==r,gs[t][r]==UNUSED,attempts[t][r]<q,Not(slow_pending[t][r]),Or(*[And(idx[t]==j,ks[t][j]==FREE) for j in range(nkeys)]))
            finish=And(act[t]==FINISH,who[t]==r,gs[t][r]==OFFERED,Or(*[And(active[t][r]==j,ks[t][j]==RESERVED,ko[t][j]==r) for j in range(nkeys)]))
            timeout=And(act[t]==TIMEOUT,who[t]==r,gs[t][r]==OFFERED)
            confirm=And(act[t]==CONFIRM_M3,who[t]==r,gs[t][r]==COMPLETED,m3cache[t][r],Not(confirmed[t][r]))
            slow=And(act[t]==SLOW_B0,who[t]==r,Or(gs[t][r]==OFFERED,gs[t][r]==EXPIRED),Not(slow_pending[t][r]))
            b3=And(act[t]==AUTH_B3,who[t]==r,gs[t][r]==EXPIRED,slow_pending[t][r])
            offer_r.append(offer);finish_r.append(finish);timeout_r.append(timeout);confirm_r.append(confirm);slow_r.append(slow);b3_r.append(b3)
            s.add(gs[t+1][r] == If(offer,OFFERED,If(finish,COMPLETED,If(timeout,If(attempts[t][r]<q,UNUSED,EXPIRED),If(slow,EXPIRED,If(And(act[t]==CRASH,gs[t][r]==OFFERED), If(attempts[t][r]<q,UNUSED,EXPIRED),gs[t][r]))))))
            s.add(attempts[t+1][r] == attempts[t][r]+If(offer,1,0))
            s.add(active[t+1][r] == If(offer,idx[t],If(Or(timeout,slow,And(act[t]==CRASH,gs[t][r]==OFFERED)),-1,active[t][r])))
            s.add(m1cache[t+1][r] == Or(m1cache[t][r],offer))
            s.add(m3cache[t+1][r] == Or(m3cache[t][r],finish))
            s.add(confirmed[t+1][r] == Or(confirmed[t][r],confirm))
            s.add(slow_pending[t+1][r] == If(b3,False,Or(slow_pending[t][r],slow)))
            s.add(counter[t+1][r] == counter[t][r] + If(Or(confirm,b3),1,0))
        for j in range(nkeys):
            alloc=Or(*[And(offer_r[r],idx[t]==j) for r in range(nrecords)])
            finish=Or(*[And(finish_r[r],active[t][r]==j) for r in range(nrecords)])
            abandon=Or(*[And(Or(timeout_r[r],slow_r[r]),active[t][r]==j,ks[t][j]==RESERVED,ko[t][j]==r) for r in range(nrecords)])
            crash_abandon=And(act[t]==CRASH,ks[t][j]==RESERVED)
            rollback=And(rollback_mutant,crash_abandon)
            s.add(ks[t+1][j]==If(rollback,FREE,If(alloc,RESERVED,If(finish,SPENT,If(Or(abandon,crash_abandon),ABANDONED,ks[t][j])))))
            s.add(ko[t+1][j]==If(rollback,-1,If(alloc,who[t],ko[t][j])))
            s.add(offered[t+1][j]==offered[t][j]+If(alloc,1,0))
            s.add(decap[t+1][j]==decap[t][j]+If(finish,1,0))
        expr['offers'].append(offer_r); expr['finishes'].append(finish_r);expr['timeouts'].append(timeout_r);expr['confirms'].append(confirm_r);expr['slow_b0'].append(slow_r);expr['slow_b3'].append(b3_r)
    return s,locals()

def violation(m,kind):
    steps=len(m['act']); nr=len(m['gs'][0]); nk=len(m['ks'][0]);
    if kind=='no_reuse': return Or(*[m['offered'][-1][j]>1 for j in range(nk)])
    if kind=='no_rollback': return Or(*[And(m['ks'][t][j]!=FREE,m['ks'][t+1][j]==FREE) for t in range(steps) for j in range(nk)])
    if kind=='no_multiple_decap': return Or(*[m['decap'][-1][j]>1 for j in range(nk)])
    if kind=='gate_invalid':
        return Or(*[And(Or(m['act'][t]==BAD_M0,m['act'][t]==BAD_M2,m['act'][t]==BAD_B3), Or(*[Or(m['offered'][t+1][j]!=m['offered'][t][j],m['decap'][t+1][j]!=m['decap'][t][j]) for j in range(nk)])) for t in range(steps)])
    if kind=='counter_guard':
        return Or(*[And(m['counter'][t+1][r]>m['counter'][t][r], Not(Or(m['expr']['confirms'][t][r],m['expr']['slow_b3'][t][r]))) for t in range(steps) for r in range(nr)])
    if kind=='no_double_allocation':
        return Or(*[And(m['gs'][t][r]==OFFERED,m['gs'][t][r2]==OFFERED,m['active'][t][r]==m['active'][t][r2]) for t in range(steps+1) for r in range(nr) for r2 in range(r+1,nr)])
    if kind=='offered_then_spent_or_abandoned':
        return Or(*[And(m['ks'][t][j]==SPENT, m['ks'][t+1][j]!=SPENT) for t in range(steps) for j in range(nk)]+[And(m['ks'][t][j]==ABANDONED,m['ks'][t+1][j]!=ABANDONED) for t in range(steps) for j in range(nk)])
    raise ValueError(kind)

def show_trace(sol,m):
    mo=sol.model()
    def v(x):return mo.eval(x).as_long()
    for t in range(len(m['act'])):
        print(f'   t={t} action={ACTIONS[v(m["act"][t])]} record={v(m["who"][t])} key={v(m["idx"][t])} states={[v(x) for x in m["ks"][t]]} groups={[v(x) for x in m["gs"][t]]} attempts={[v(x) for x in m["attempts"][t]]}')
    print('   final key-states:',[v(x) for x in m['ks'][-1]])
    print('   offers:',[v(x) for x in m['offered'][-1]])
    print('   decaps:',[v(x) for x in m['decap'][-1]])

def run():
    cfg=dict(nrecords=2,nkeys=3,q=2,steps=10)
    import json
    results=[]
    for prop in ['no_reuse','no_rollback','no_multiple_decap','gate_invalid','counter_guard','no_double_allocation','offered_then_spent_or_abandoned']:
        s,m=model(**cfg); s.add(violation(m,prop)); res=str(s.check()); print('SAFETY',prop,res,flush=True)
        results.append(dict(kind='safety',property=prop,result=res))
        if res=='sat': show_trace(s,m)
    # Positive witnesses test protocol is not all dead states.
    for label, sequence in [
        ('complete_and_confirm',[OFFER,FINISH,CONFIRM_M3]),
        ('two_records_interleaved',[OFFER,OFFER,FINISH,FINISH]),
        ('retry_after_timeout',[OFFER,TIMEOUT,OFFER,FINISH,CONFIRM_M3]),
        ('crash_abandons_then_retry',[OFFER,CRASH,OFFER,FINISH,CONFIRM_M3]),
        ('crash_preserves_completed_M3',[OFFER,FINISH,CRASH,RETX_M2,CONFIRM_M3]),
        ('slow_recovery_counter',[OFFER,SLOW_B0,AUTH_B3,BAD_B3])
    ]:
        s,m=model(**cfg)
        for t,a in enumerate(sequence): s.add(m['act'][t]==a)
        if label=='two_records_interleaved':
            s.add(m['who'][0]==0,m['who'][1]==1,m['who'][2]==0,m['who'][3]==1, m['idx'][0]!=m['idx'][1])
        else:
            for t in range(len(sequence)): s.add(m['who'][t]==0)
        if label in ('retry_after_timeout','crash_abandons_then_retry'): s.add(m['idx'][0]!=m['idx'][2])
        result=str(s.check()); print('REACHABILITY',label,result,flush=True)
        results.append(dict(kind='reachability',property=label,result=result))
        if result=='sat': show_trace(s,m)
    s,m=model(**cfg,rollback_mutant=True); s.add(violation(m,'no_rollback')); res=str(s.check());print('NEGATIVE_CONTROL','broken_crash_rollback',res,flush=True)
    results.append(dict(kind='negative-control',property='broken_crash_rollback',result=res))
    if res=='sat': show_trace(s,m)
    with open('MobiHeal_Current_Z3_results.json','w') as f:json.dump({'configuration':cfg,'results':results},f,indent=2)
if __name__=='__main__':run()
''',
}

if __name__ == "__main__":
    ensure_packages(["z3-solver>=4.12"], ["z3"], "formal")
    raise SystemExit(main())
