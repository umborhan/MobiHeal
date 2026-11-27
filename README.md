# MobiHeal: One-Hop Recovery After Roadside Unit Compromise in Post-Quantum Vehicular Handover

**Research documentation and reproducibility resources for target-isolated authentication, post-quantum session establishment, transcript privacy, and crash-safe mobility in the Internet of Vehicles (IoV).**

> **Research manuscript:** *MobiHeal: One-Hop Recovery After Roadside Unit Compromise in Post-Quantum Vehicular Handover*  
> **Authors:** Anam Nasir, Uddin Md. Borhan, Arif Raza, Xiang He, and Zhongjie Wang  
> **Core construction:** target-specific KMAC256 credentials, ML-KEM-768, ML-DSA-65-authenticated Merkle pools, request-bound offers, and persistent single-use key state  
> **Repository contents:** six standalone Python research drivers, architecture and evaluation graphics, this README, and an MIT license  
> **Evidence rule:** numerical values from the manuscript, newly executed native measurements, simulated observations, symbolic verdicts, bounded-state checks, and analytical message-size calculations are distinguished throughout.

## Overview

Vehicle-to-infrastructure (V2I) communication involves repeated handovers between roadside units (RSUs). An attacker who obtains an RSU's local state may retain its authorization records, transcripts, application keys, signing material, and encapsulation secrets that have not been retired. A change of serving RSU does not by itself establish that the next session is protected.

**MobiHeal asks how soon a vehicle can recover secure communication after an earlier RSU is exposed.** The intended recovery point is the first eligible exchange completed at a different, independently provisioned honest target. The vehicle and Mobility Security Controller (MSC) retain a protected root; the new target receives derived authorization material rather than the root or the previous RSU's credentials.

The design brings together three research objectives:

1. **Target-isolated mobility authentication.** Authorization is derived for the specific target, validity window, vehicle counter, and retry alternative. Knowledge of a previous target's credentials is not sufficient to calculate those of a distinct, protected target.
2. **Exposure-aware session and transcript protection.** A separate post-quantum KEM contribution complements the authorization secret. The manuscript distinguishes authentication, fresh application-key secrecy, secrecy of retired sessions, and passive transcript unlinkability under comparable public circumstances.
3. **Durable authenticated handover.** A four-message exchange uses precomputed Merkle-authenticated public keys, two early admission checks, a request-specific offer tag, and irreversible key allocation. Committed confirmations can be replayed exactly after a lost response. Uncertain completion can invoke an MSC-assisted activation procedure.

The repository contains several generations of the experimental implementation. The broad native experiment driver and the later paper-specific driver have overlapping functionality, but different protocol details and measurement boundaries. The formal scripts likewise contain both historical and extended models. Use the [code tour](#repository-structure-and-code-tour) to select the relevant driver rather than treating the six files as a single production protocol library.

### At a glance

| Aspect | Manuscript result or design | Scope or qualification |
|---|---|---|
| Recovery distance | **One qualifying handover**, `d_heal ≤ 1` | Recovery is assessed after vehicle acceptance at a fresh, independently provisioned honest target |
| Root of trust | Protected **256-bit vehicle/MSC root** | No RSU receives the root; active root or MSC compromise is outside the guarantee |
| Authentication records | Target-bound `(Pₐ, Aₐ)` from **KMAC256** | Exposure of a target's own authorization secret defeats authentication isolation at that target |
| Key establishment | **ML-KEM-768** with independently generated ephemeral pairs | Retired-key protection requires effective erasure of all relevant copies |
| Key-pool authentication | **ML-DSA-65** signature on a Merkle descriptor; SHA3-384 membership proofs | Certificate, epoch, descriptor, validity, and request context matter |
| Prepared handover | Four messages, **`M₀`–`M₃`** | No synchronous MSC call in the prepared fast path |
| Full configuration (C), mean / p95 | **6.609 / 7.493 ms** | Native local processing on the reported workstation; not wireless handover delay |
| Vehicle / target mean | **2.708 / 3.901 ms** | Local endpoint processing |
| Warm / cold protocol payload, `B=1024` | **3,064 / 11,830 bytes** | Cold cache includes descriptor acquisition in the accounting; radio framing and retries are additional |
| Relative to online signed-offer control (P) | **46.2%** lower mean processing; **48.0%** smaller warm payload | Same-platform control, not a cross-paper performance ranking |
| Fast-path process-restart tests | **240/240** | Six persistence boundaries |
| Two-target controller recovery | **160/160** | Six-message recovery through durable activation and a subsequent authenticated exchange |
| Completion at 20% whole-message loss | **96.66%** fixed inputs; **96.68%** measured-stage inputs | Controlled simulations; frame-level erasure gives different results |

---

## Contents

- [Methodology and trust architecture](#methodology-and-trust-architecture)
- [Protocol walkthrough](#protocol-walkthrough)
- [Security experiments and assumptions](#security-experiments-and-assumptions)
- [Repository structure and code tour](#repository-structure-and-code-tour)
- [Requirements and installation](#requirements-and-installation)
- [Quick start and reproducibility workflow](#quick-start-and-reproducibility-workflow)
- [Figures and graphs: descriptions and interpretation](#figures-and-graphs-descriptions-and-interpretation)
- [Results tables: values and analysis](#results-tables-values-and-analysis)
- [Metrics and result interpretation](#metrics-and-result-interpretation)
- [Limitations, validation gaps, and future experiments](#limitations-validation-gaps-and-future-experiments)
- [Research attribution and use](#research-attribution-and-use)

---

## Methodology and trust architecture

### Participants and trust boundaries

The architecture separates advance provisioning from the exchange over the adversarial wireless channel.

| Participant | Responsibility | Security boundary |
|---|---|---|
| Vehicle `Vᵢ` | Holds a protected root `Sᵢ`, monotone counter `cᵢ`, and pending exchange state | Root and relevant challenge secrets remain protected during active recovery |
| Previously visited RSU `Rⱼ` | Earlier serving node with locally held credentials, keys, and reports | Full historical RSU corruption is permitted |
| Target RSU `Rₖ` | Keeps its own provisioned authorization groups and ephemeral ML-KEM key pool | Must be distinct from every RSU exposed in the challenge and remain honest |
| Mobility Security Controller (MSC) | Maintains roots, private vehicle mappings, target records, counters, and reconciliation state | Protected controller state and authenticated confidential infrastructure provisioning are assumed |
| Trust Authority (TA) | Certifies infrastructure signature keys | Trusted certificate and revocation checks are required by the protocol |
| Wireless adversary | Observes, reorders, loses, replays, and alters messages | Controls delivery; cryptographic claims remain subject to freshness and exposure restrictions |

![MobiHeal architecture showing previous-RSU exposure, protected vehicle root, MSC provisioning, and target fast path](graphs/mobiheal-arch.png)

**Architecture.** The previous RSU's local records can enter the attacker's view, while the MSC supplies the next target with its own record group. The protected root does not travel along the chain of RSUs. This figure describes the trust relationships; it is not a performance measurement.

### N1 — One-hop recovery with target-specific credentials

For target identifier `rₖ`, provisioning window `w`, hidden vehicle counter `c`, and retry alternative `a ∈ {0, …, q−1}`, the credential context is:

$$
C_{k,w,c,a}=\mathsf{enc}(r_k,w,c,a)
$$

$$
A_a=\mathrm{KMAC}_{S_i}(C_{k,w,c,a};256,d_A)
$$

$$
P_a=\mathrm{Trunc}_{128}\left(\mathrm{KMAC}_{S_i}(C_{k,w,c,a};256,d_P)\right)
$$

`Aₐ` is a 256-bit authorization key and `Pₐ` is a 128-bit pseudonym. Separate domain labels distinguish the two derivations. The target identifier is the crucial isolation input: two otherwise identical contexts for different RSUs yield independent-looking credentials if KMAC behaves as the assumed PRF.

The MSC records a private mapping `g → (i,c,k,w)` and supplies the intended target with `Qₖ,g = (g,w,{(Pₐ,Aₐ)},u)`. The opaque group handle `g` supports record management without revealing the permanent identity or readable counter to the target. Group state `u` manages one outstanding attempt, retirement of used alternatives, and group closure after completion.

The manuscript requires idempotent provisioning for the same vehicle/counter/target/window and rejection of ambiguous pseudonym/window lookups. As the credential context does not include the pool epoch, changing the pool must not reset already consumed authorization alternatives. Provisioning `m` candidate targets with `q` alternatives produces `mq` credential pairs and `m` group handles (default protocol `q=4`; experiment fixtures may choose other values).

**Healing distance** counts the qualifying completed transitions after the last allowed historical RSU exposure. Entering a cell, receiving an offer, or merely sending the encapsulation message does not constitute healing. A successful qualifying `M₃` acceptance establishes the intended recovery point.

### N2 — Joint security model and independent post-quantum entropy

A target prepares a pool of `B` independent ML-KEM-768 key pairs `(pⱼ,sⱼ)` for epoch `e`. A Merkle leaf commits to the target, epoch, index, and public key; an ordered hash path links the leaf to a signed root. The descriptor binds the target and pool parameters, including validity and the algorithm context.

With a cached, verified descriptor, the vehicle can authenticate a member public key with a Merkle proof instead of verifying a fresh ML-DSA signature on every offer. Descriptor membership alone does not establish which request owns an offer. The separate `β₁` tag supplies this request-specific check.

After encapsulation, `(ct,Z) ← Enc(pⱼ)`, the endpoints derive two contributions using the same transcript context:

$$
h_2=H(d_2\parallel\mathsf{enc}(M_0,M_1,P_a,N_V,ct))
$$

$$
Y_A=\mathrm{KMAC}_{A_a}(h_2;256,d_{mA}),\qquad
Y_Z=\mathrm{KMAC}_{Z}(h_2;256,d_{mZ})
$$

$$
K^*=Y_A\oplus Y_Z
$$

Here `H` is SHA3-384 and `enc` is the canonical length-delimited encoding. Distinct `MOBIHEAL-...` customization labels separate the credential, transcript, mixer, confirmation, and application roles.

The final transcript hash and the three output keys are:

$$
h=H(d_h\parallel\mathsf{enc}(M_0,M_1,M_2))
$$

$$
K_V=\mathrm{KMAC}_{K^*}(h_2;256,d_{cv})
$$

$$
K_R=\mathrm{KMAC}_{K^*}(h;256,d_{cr})
$$

$$
K_{\mathrm{app}}=\mathrm{KMAC}_{K^*}(h;256,d_{app})
$$

The two contributions have different security purposes. During the active one-hop test, the protected target authorization contribution masks the KEM contribution in the paper's PRF hybrids. In the retired-session experiment, the KEM contribution instead protects the schedule after the root is disclosed, under the separate KEM secrecy and effective-erasure assumptions. The active result does not amount to recovery from a compromised vehicle root or current target.

The manuscript formulates passive unlinkability against an observer of multiple fresh groups. The public target, allocation and execution circumstances are coupled across the challenge worlds. The cryptographic values still follow their own distributions; exact retries retain their within-group equality. The property does not conceal physical movement, application identifiers, or controller recovery traffic.

### N3 — Durable control of ephemeral keys

The target manages an irreversible pool lifecycle:

```text
free --(admitted M0; durable owner and exact M1)--> reserved
reserved --(verified M2; durable completion)------> spent
reserved --(expiry / terminal failure / restart)-> abandoned

Forbidden: spent -> free
Forbidden: abandoned -> free
```

The two relevant invariants are different:

- **One-time allocation:** a public key that has been offered cannot be assigned to a different request later.
- **At-most-once decapsulation:** duplicate handling, write failures, and process restarts must not trigger a second decapsulation at the same offered index.

The target commits completion and the exact confirmation before sending `M₃`. A duplicate `M₂` therefore retrieves a receipt rather than repeating expensive cryptographic work. On restart, an unresolved reservation is made terminal before processing further traffic. Availability is traded for safe non-reuse when the process cannot reliably determine how far the previous handler progressed.

Logical deletion in a durable store is not effective erasure. The retired-key claim also requires removal of unneeded KEM private keys, shared secrets, mixer outputs, confirmation material, and expired application keys, including recoverable copies and regeneration material.

---

## Protocol walkthrough

### Four-message authenticated fast path

The following table uses the manuscript's fixed-suite payload accounting at `B=1024`, with a verified descriptor already available.

| Message | Direction | Ordered payload fields | Bytes | Required receiver check |
|---|---|---|---:|---|
| **`M₀`** | Vehicle → target RSU | `Pₐ, w, N₀, α₀` | 72 | Verify admission before allocating an index |
| **`M₁`** | Target RSU → vehicle | `rₖ, e, w, j, Nᴿ, pⱼ, πⱼ, β₁` | 1,728 | Check request binding, descriptor, key and proof |
| **`M₂`** | Vehicle → target RSU | `Pₐ, Nⱽ, ct, α₂, τⱽ` | 1,184 | Verify pre-authentication before decapsulation and confirmation afterward |
| **`M₃`** | Target RSU → vehicle | `sid, τᴿ` | 80 | Verify target confirmation before accepting the key and updating the counter |
| **Total** | | | **3,064** | |

At this pool size, `M₁` includes a 1,184-byte KEM public key and ten 48-byte sibling hashes. `M₂` includes a 1,088-byte ciphertext. The manuscript's accounting groups the context fields; the Python fixture's `wire()` and `decode()` methods define its particular field widths. Cryptographic encoding and serialized transmission are distinct concepts.

#### Step 1 — Advance provisioning and descriptor validation

The MSC distributes the authorization record to the candidate target. The target creates the KEM key pool, builds the ordered Merkle tree, and signs its descriptor. Before using a descriptor, the vehicle is required to check the certificate and revocation status, expiry, epoch progression, signature, and consistency with any cached descriptor for that epoch. These preparation operations are outside the warm-cache four-message processing boundary.

#### Step 2 — `M₀`: authenticated admission

The vehicle selects a nonce `N₀` and calculates:

$$
\alpha_0=\mathrm{KMAC}_{A_a}\left(H(d_0\parallel\mathsf{enc}(r_k,w,P_a,N_0));256,d_{adm}\right)
$$

An unknown record, invalid credential window, or wrong admission tag must not cause reservation. An eligible exact retry can retrieve its original live offer. If no free index is available, an authenticated BUSY response indicates capacity exhaustion without consuming a new credential alternative.

#### Step 3 — `M₁`: reserve and authenticate the offered key

The target chooses a free index `j` and nonce `Nᴿ`, then authenticates the offer using:

$$
h_1=H(d_1\parallel\mathsf{enc}(r_k,e,w,H(\mathsf{enc}(M_0)),j,N_R,p_j,\rho_{k,e}))
$$

$$
\beta_1=\mathrm{KMAC}_{A_a}(h_1;128,d_\beta)
$$

The reservation records the owner, request, exact reply and expiry before the offer is released. The vehicle verifies `β₁` against its own request and verifies the proof against the authenticated root. A public key may still have a valid Merkle proof long after it was offered; the request digest prevents that proof from authorizing a different exchange.

#### Step 4 — `M₂`: encapsulate and confirm the transcript

For the current offer, the vehicle encapsulates, chooses `Nⱽ`, and derives the mixer and confirmation values:

$$
\alpha_2=\mathrm{KMAC}_{A_a}(h_2;256,d_{pre})
$$

$$
\tau_V=\mathrm{KMAC}_{K_V}(h_2\parallel\alpha_2;256,d_{fv})
$$

Prior to sending the message, the vehicle commits the exact outgoing bytes and protected pending material at its current counter. The pending slot covers candidate targets, not simply the currently selected radio link.

At the target, ownership, reservation status, expiry, group eligibility, and pre-authentication are checked before the KEM call. An invalid `α₂` leaves a valid reservation intact. Once decapsulation starts, an unsuccessful terminal outcome abandons the key rather than making it reusable.

#### Step 5 — `M₃`: commit and confirm

Both endpoints calculate:

$$
sid=H(d_s\parallel\mathsf{enc}(r_k,e,w,j,P_a,h))
$$

$$
\tau_R=\mathrm{KMAC}_{K_R}(h\parallel sid;256,d_{fr})
$$

The target transaction marks the index spent, records the completed group, stores the wrapped application key and exact receipt, saves the duplicate-check commitment for `M₂`, logically deletes its KEM secret, and queues a controller report. Only afterward can it transmit `M₃`.

The vehicle authenticates the current confirmation and commits application-key acceptance together with clearing its pending slot and advancing its counter once. The target's successful commit and the vehicle's successful acceptance are deliberately separate events: losing `M₃` need not invalidate the target's matching completion.

### Loss, replay, crash, and controller recovery

| Event | Manuscript policy | Purpose |
|---|---|---|
| Unknown pseudonym or invalid `α₀` | Reject before allocation | Avoid unauthorized consumption of the key pool |
| Wrong `β₁` or proof | Reject the offer | Prevent stale or unrelated key substitution |
| Wrong `α₂` | Reject before decapsulation | Avoid unauthorized expensive work |
| Valid pre-authentication but failed confirmation | Durably abandon the index | Prevent reuse after KEM processing |
| Pool exhaustion | Authenticated BUSY | Report capacity without consuming an attempt; does not clear pending state |
| Exact duplicate `M₀` | Retrieve exact cached live `M₁` | Preserve reservation ownership |
| Exact duplicate completed `M₂` | Retrieve retained `M₃` even after expiry | Receipt recovery without another decapsulation |
| Reservation expiry or restart | Abandon unresolved indices | No emitted key returns to the pool |
| Authenticated abandonment | Check the exact reservation/context before retiring the alternative | Avoid clearing an unrelated pending exchange |
| Missing trustworthy completion outcome | Freeze the counter and enter reconciliation | Serialize ordinary acceptance against recovery |
| Delayed completion report | Tie report to its original group and counter | Do not regress newly activated authorization state |

A repeat transmission is not a fresh attempt. The manuscript normally allows four credential alternatives and the network model uses four transmissions per request stage; these are separate quantities.

#### Authenticated MSC-assisted recovery: `B₀`–`B₅`

The controller path addresses the case in which a vehicle cannot tell whether its pending handover completed. Before reconciling, the vehicle durably marks the pending exchange as being in recovery. A late ordinary receipt or abort is then evidence rather than authorization to advance independently.

| Phase | Main action |
|---|---|
| **`B₀` — Request** | Vehicle authenticates a new recovery identifier, controller handle, nonce, and pending session identifier under the protected root |
| **`B₁` — Offer** | MSC replies with a fresh certified and signed ML-KEM public key, bound to the current recovery request |
| **`B₂` — Status** | Vehicle encapsulates; encrypted status identifies the old counter, target, attempted session, and pending-message commitment. MSC checks a root-authenticated outer tag before processing the KEM ciphertext |
| **`B₃` — Prepared decision** | MSC validates the status, fences relevant old records, prepares a consistent next-counter record set, and returns a protected decision |
| **`B₄` — Acknowledgment** | Vehicle persists the pending counter and acknowledges the exact decision; it still cannot use the next record set |
| **`B₅` — Activation receipt** | MSC confirms the activated target set after authenticated target acknowledgments. Vehicle enables the new counter only on the matching final receipt |

A recovery identifier and message-type-specific protection bind encrypted recovery messages to their context. Exact retransmission preserves the committed message bytes. The manuscript requires a fresh authenticated recovery transaction rather than reuse of an unresolved controller KEM key after a restart.

The older `mobiheal_results.py` contains a single-candidate `B₀`–`B₄` loopback experiment. **`paper_results.py` is the relevant later driver for the two-target `B₅` activation study.** Both are research fixtures, not deployed controller services. Their implementation boundaries are described below.

---

## Security experiments and assumptions

The adversary may control classical online protocol delivery and make admissible exposure queries while using quantum-capable computation. The cryptographic arguments rely on suitable assumptions for KMAC, SHA3-384, ML-DSA and, for the retired-session result, ML-KEM.

| Security objective | Permitted experiment | Boundary | Manuscript evidence |
|---|---|---|---|
| Target isolation | Disclosure of earlier RSUs' complete state | Distinct honest target; protected root and MSC | Target-specific derivation and PRF argument; native two-target tests |
| Authenticated agreement | Active network with corruption/reveal queries subject to freshness | No challenge secrets enabling forged admission or confirmation; matching is transcript-based | Conditional fast-path theorem; injective symbolic correspondences |
| Application-key secrecy and one-hop recovery | Real-or-random test at a partnered fresh session | Relevant key-schedule material stays secret through the final guess | Computational game-hybrid proof sketch |
| Retired-key secrecy | Late root, controller and signing-key disclosure for a recorded matching session | Honest encapsulation; effective erasure of all key-determining secrets and application-key copies | Separate conditional KEM/PRF proof sketch and symbolic secrecy |
| Matched-context privacy | Passive, multi-group vehicle assignment comparison | Public context coupled; experiment excludes challenge credentials, roots, mappings and controller traffic | Multi-user PRF hybrid argument; single- and passive two-challenge symbolic checks |
| Durable one-time use | Loss, duplicate messages, concurrent processing, restart | Atomic terminal changes, exclusive ownership and non-rollback storage | State invariants, theorem arguments, bounded checks and native fault injection |

### Authentication and key-secrecy reasoning

Authentication is a separate experiment from secrecy: accepting without the required unique matching peer action is an adversarial success, not a reason to declare the session ineligible. Matching uses the authorization context and transcript `(M₀,M₁,M₂)`. The target's acceptance requires a valid vehicle transmission and durable commit; the vehicle's acceptance requires the matching committed target session.

The active proof replaces protected credential derivations, authorization-dependent tags and mixed-key derivations with consistent random functions, excluding signature forgeries, relevant collisions, correctness errors and successful tag guesses. The resulting application-key value is independent of the confirmation fields in the idealized game. The manuscript gives a schematic hybrid-loss expression, not a complete numerically instantiated reduction.

The recorded-session retired-key argument instead replaces the honest KEM shared secret under the ML-KEM IND-CCA assumption. After late disclosure of the root, the authorization contribution can be recomputed while the erased, independent KEM contribution remains protected. The proof is scoped to the recorded challenge and does not constitute a full adaptive multi-session late-exposure reduction.

### Formal verification boundaries

**ProVerif** models cryptography symbolically. **Z3** and the controller state exploration check declared finite transition systems. These tools do not establish physical media erasure, nor do they by themselves verify the executable Python code against all adversarial schedules.

| Check family | Manuscript outcome | Interpretation |
|---|---|---|
| Injective agreement | Two ProVerif queries true | Opposite-role matching in the encoded symbolic model |
| Single-challenge privacy | Equivalence established | One matched-context challenge |
| Passive two-challenge privacy | Identity and linkability resolved | Two modeled, observed handovers under matched public context |
| Retired-session secrecy | Symbolic secrecy established | Late disclosure under the encoded retirement rules |
| Fast-path state safety | Seven Z3 violation queries UNSAT | Two groups, three indices, two attempts per group, ten transitions |
| Controller state safety | Nine invariants hold; 490 states, 1,364 transitions | Finite two-target activation model |
| Final-receipt safety | Five Z3 violation queries UNSAT | Model-specific activation/counter safety |
| Controller progress | Two Z3 queries SAT | Existence of valid progress witnesses, not unconditional liveness |
| Ordinary delayed-report safety | 48 reachable states, 72 state-changing transitions | Two honest candidates; at most one commit at the old counter in the stated exploration |

The archived formal runner includes additional negative controls, reachability queries, and open two-challenge searches. The extension and active-privacy drivers expose further experiments; a solver verdict from any of them must be read from that execution's logs. In particular, the supplied manuscript does **not** claim general active multi-challenge computational privacy, and the presence of an active-privacy script is not evidence of a successful run.

---

## Repository structure and code tour

The current repository contains the following files. All paths in this tree refer to the supplied source snapshot.

```text
MobiHeal-main/
├── README.md
├── LICENSE
├── code/
│   ├── mobiheal_results.py        # Broad native, persistence, loss and load experiments
│   ├── paper_results.py           # Updated fast path, B0-B5 recovery, open-loop load
│   ├── measure_remaining.py       # Storage footprint and provisioning-grid measurements
│   ├── mobiheal_formal.py         # Embedded ProVerif models and bounded Z3 checks
│   ├── remaining_formal.py        # Controller exploration, receipt safety and privacy
│   ├── mobiheal_active_privacy.py # Focused two-challenge symbolic privacy checks
│   └── a.txt                      # Placeholder
├── figs/
│   └── a.txt                      # Placeholder
└── graphs/
    ├── mobiheal-arch.png
    ├── local-process.png
    ├── msg-comp.png
    ├── open-loop.png
    ├── cont-rec.png
    ├── native-conc.png
    ├── loss-latency.png
    ├── size-spec.png
    ├── pool-prep.png
    ├── frame-loss.png
    └── a.txt                      # Placeholder
```

There is no notebook in this snapshot. Some script docstrings refer to an earlier notebook as source provenance; that is not a dependency required to execute the current drivers. The files are deliberately self-contained and contain repeated protocol helpers and endpoint classes. They should not be assumed to import a shared production implementation from one another.

### Which file should I read first?

| Research question | Main entry point | Where to look next |
|---|---|---|
| How does the four-message exchange work in code? | [`paper_results.py`](code/paper_results.py) | `M0`–`M3`, `Vehicle`, `Target`, `session` |
| How are chronological exposure, restart and network experiments conducted? | [`mobiheal_results.py`](code/mobiheal_results.py) | `functional`, `restart_campaign`, `network`, `concurrency` |
| How does the MSC handle uncertain completion and target activation? | [`paper_results.py`](code/paper_results.py) | `RecoveringVehicle`, `Recovery`, `run_recovery` |
| How much storage and provisioning traffic are required? | [`measure_remaining.py`](code/measure_remaining.py) | `measure_storage`, `provision_payload`, `measure_provisioning` |
| How are the original symbolic and bounded-state results generated? | [`mobiheal_formal.py`](code/mobiheal_formal.py) | `MODEL_SOURCES`, `run_states`, `run_pv` |
| How is the controller's final receipt verified? | [`remaining_formal.py`](code/remaining_formal.py) | `State`, `edges`, `violations`, `controller`, `receipt_queries` |
| How are two-challenge active privacy models investigated? | [`mobiheal_active_privacy.py`](code/mobiheal_active_privacy.py) | `get_models`, `annotate`, `make_inputs`, `check_model` |

### 1. `code/paper_results.py` — updated fast path, controller recovery and open-loop experiments

This driver is a useful starting point for reading the protocol because it explicitly includes the expanded offer-context hash and the final `B₅` receipt. It uses native PQ primitives and local durable SQLite stores, with separate experimental configurations rather than a deployed V2X network.

#### Cryptographic and serialization layer

| Function or class | Role |
|---|---|
| `h`, `u64`, `canon`, `label`, `mac` | SHA3-384, typed canonical encoding and domain-separated KMAC256 evaluations. `canon` includes suite context and message roles |
| `keypair`, `encaps`, `decaps`, `signed`, `verify` | Adapters to the native ML-KEM-768 and ML-DSA-65 APIs; verification failure is treated as an error |
| `credentials` | Computes the pseudonym and authorization key from the root and target/window/counter/alternative context |
| `leaf`, `parent`, `tree`, `proof`, `proof_root` | Builds the ordered Merkle tree, extracts sibling paths and recomputes the root for an offered public key |
| `M0`, `M1`, `M2`, `M3`, `decode` | Message dataclasses, field access, compact wire bytes and mode-dependent decoding/length checks |
| `request_hash`, `offer_hash`, `th2`, `mixed`, `final_keys` | Implements admission context, full request-bound offer context, pre-confirmation transcript hash, XOR mixer and final transcript-derived message/key |
| `Cert`, `certify`, `certify_check`, `Descriptor`, `VehicleIdentity` | Local TA-signed certificates, descriptor construction, fixture root/signing/wrapping material |

Trace the cryptographic processing by reading `offer_hash` and `th2` before `mixed` and `final_keys`. The later `offer_hash(rid, e, w, m0, j, nr, pk, root)` receives the target, window and Merkle root explicitly, in addition to the digest of the original request. The deterministic `offer_vector()` checks this updated context and records a reproducible vector in `equation6_vector.json`. Do not change serialization or a customization label without checking both endpoints and any corresponding symbolic model.

#### Fast-path endpoints and transaction boundaries

| Code location | What to follow |
|---|---|
| `connect`, `atomic` | Opens SQLite in WAL/FULL mode; uses explicit write transactions and rollback on an exception |
| `Vehicle.descriptor`, `Vehicle.material`, `Vehicle.start` | Validates the fixture descriptor, derives current credential material and creates the tagged request |
| `Target.provision`, `Target.offer` | Creates experiment record groups; checks admission and group state, chooses a free index, produces its proof/signature and durably stores the offer |
| `Vehicle.send`, `Vehicle.retry` | Checks expected context and offer tag, verifies the proof, encapsulates, and stores the exact pending `M₂` with expected receipt and key; retries deserialize the stored message |
| `Target.finish` | Checks for a cached completion first, then ownership and admission before decapsulation; verifies vehicle confirmation and commits the terminal state |
| `Vehicle.accept` | Compares the expected confirmation with the received receipt and atomically advances the counter; duplicate receipt processing returns the existing accepted key |
| `Target.abandon`, `Target.recover`, `Target.restored` | Makes outstanding offers terminal on failed/expired/restarted reservations, and restores committed wrapped application records |
| `session`, `pair` | Drives both endpoints for a full native handover, records per-stage timings and payload sizes, and constructs isolated fixture stores |

The main target tables are `pool` (public/private key and state), `grp` (authorization-group lifecycle), `rec` (attempt, offer and duplicate-check information), `app` (wrapped active key), `queue` (pending report), and `wrapseq` (wrapping nonce counter). The vehicle table holds its counter and pending/accepted session state; `epochs` records the highest observed target epoch in the fixture.

`durable_wrap` reserves a new nonce counter in its own committed transaction before encrypting a target application record with AES-GCM. `app_aad` binds the encrypted record to group, session, target and epoch. `restored` opens the record using the same associated data. The additional `storage_probe` exercises the interrupted-reservation case.

#### Controller handshake and target activation

`RecoveringVehicle` extends the ordinary vehicle class with a recovery gate. `Recovery` opens the vehicle, MSC, and per-target durable stores; its methods split the controller path into explicit steps.

| Function(s) | Implementation task |
|---|---|
| `packet`, `fields`, `tagged`, `trusted` | Typed recovery packets, length-delimited fields and authenticated envelopes |
| `slot`, `envelope`, `open_envelope` | Recovery-message protection, with context and per-message nonce slots |
| `prepare_meta`, `get`, `save`, `once`, `stamp` | Stores durable phase information, retains exact messages and tracks commit times |
| `Recovery.b0`, `b1`, `b2` | Creates the vehicle's root-authenticated request, signed controller offer and encapsulated, protected status message |
| `Recovery.freeze`, `validate` | Checks and freezes the incoming status message; seals validated recovery results for reopening |
| `Recovery.fence`, `package`, `prepare` | Closes old groups, constructs a different counter's authorization package and installs target-specific prepared records |
| `Recovery.b3`, `b4`, `receive4` | Commits a controller decision and the vehicle's still-pending acknowledgment |
| `Recovery.activate_target`, `ack_target`, `b5`, `accept5` | Activates eligible records only after acknowledgment, collects target acknowledgments, issues the final receipt and transitions the vehicle to the enabled counter |
| `Recovery.old_report` | Checks a delayed report against its original handover and pending-message digest; repeats are idempotent |

`setup` builds a fixture with an unresolved prior exchange. `CUTS` and `CASES` specify the ten process-exit boundaries and six non-crash cases (lost messages, delayed report, reordered target acknowledgments and competing attempts). `run_recovery` drives the complete sequence, checks that the counter cannot be used while recovery is pending, and finishes with an authenticated handover under the new records. `recovery_child` and `one_trial` terminate/reopen the local processes at selected boundaries.

The controller experiment transports messages through local in-process dispatch across independent persistent stores. It is not a measured network round trip. The fixture deals with one unresolved exchange and requires acknowledgments from all its selected targets. In particular, the pre-seal crash path reopens the frozen `B₂` and reprocesses it when no validated outcome survived; the test is about recovery/activation state and is not evidence that the manuscript's stronger controller KEM non-reuse rule has been implemented for that fault.

#### Experiment organization and evidence

- `fast_run` compares A (diagnostic), C (complete MobiHeal), P (online signed offer), and S (signed vehicle/offer) with precomputed pools and recorded local processing stages.
- `open_loop` issues handovers at scheduled arrival times against a shared target, recording issue lag, waiting time, local work and completion. `render` separates completed-during-offer-window from completed-after-drain.
- `storage_probe` and `offer_vector` provide focused implementation checks rather than performance comparisons.
- `replay_trace`, `archive_audit`, `project_inventory` and `hardware_evidence` accept optional investigator-supplied input for replay, historical-result comparison, manuscript inventory and external-hardware records. No capture, historical evidence ZIP, or hardware index is bundled here.

The default output parent is `paper_results_runs/`. Representative outputs:

| Output | Use |
|---|---|
| `config.json`, `environment.json`, source snapshot | Configuration, host/library versions and run provenance |
| `fastpath_raw.csv`, `fastpath_summary.csv` | Per-mode native processing measurements |
| `controller_raw.csv`, `controller_summary.csv`, `controller_b4_summary.csv` | Recovery cases, timings to B4 and B5, fence/activation and follow-up checks |
| `open_loop_raw.csv`, `open_loop_summary.csv`, `open_loop_rates.csv` | Arrival-to-end observations and offered-window/drain accounting |
| `equation6_vector.json`, `storage_wrap_probe.json` | Full offer-context test vector and wrapping-counter interruption check |
| `graphs/`, `graph.zip`, `tables.tex`, `system.tex` | Per-run figures and LaTeX exports |
| `summary.json`, `manifest.json` | Passed/total counts, evidence scope and file hashes |

### 2. `code/mobiheal_results.py` — broad native and simulation evaluation

This standalone driver provides the earlier consolidated measurement and regression workflow. By default it executes the full experiment suite; `--quick` reduces the counts while retaining native primitives.

#### Protocol and endpoint layer

The driver has its own instances of `credentials`, `tree`, `proof_root`, `M0`–`M3`, `Vehicle`, `Target`, and `session`. Read these alongside rather than import them in place of the implementations in `paper_results.py`. In this archived generation, `offer_hash(m0, e, j, nr, pk)` has fewer explicit inputs than the later full offer-context function. Some controller experiments in this file also predate the B5 activation protocol.

`Loopback` tests packet transfer using local TCP with message-length prefixes. `session` measures endpoint processing separately from transport; the warm payload is distinct from framed transport bytes.

#### Experimental modules

| Function | Purpose and measurement boundary |
|---|---|
| `make_config` | Selects seeds, warm-ups, pool size, repeats, concurrency settings and loss-trial counts |
| `measured_exchanges` | Native A/C/P/S measurements and same-platform comparison; collects per-stage and combined timing, agreement and payload sizes |
| `persistence` | Paired completion-persistence study and local receipt-delivery behavior; this is an auxiliary storage-on/off experiment |
| `pool_and_wire` | Generates pools for 64, 256, 1,024 and 4,096 entries; measures preparation, descriptor validation, actual serialized messages and exhaustion/refill |
| `functional` | Runs admission/replay checks, same-root chronological two-target recovery, primitive measurements and mechanism controls |
| `restart_campaign`, `crash_worker` | Abrupt child-process exits at six fast-path persistence boundaries; checks terminal index state, application/report row counts, cached receipts and counter recovery |
| `concurrency` | Sequential worker sessions against one shared target; records batch throughput and session latency for different worker counts |
| `reference_trial`, `timed_trial`, `network` | Fixed-input and measured-stage whole-message simulations, plus independent and correlated frame-erasure sensitivity |
| `SecureRPC`, `Actor`, `target_actor`, `controller_actor`, `controller_study` | Earlier three-process local TCP controller fixture through B4 with one target; distinct from the later B5 experiment |
| `statistics_for`, `figures`, `publication_outputs`, `write_tex` | Summaries, comparison tables, plotted observations and TeX exports |

The native recovery experiment retains a vehicle root between two target sessions, collects historical RSU state, and injects negative cases against the next target. The component controls distinguish equality tests, reconstructed-key comparisons, shadow offer guards and abstract rollback observations from full weakened-protocol attacks.

The simulation layer has two distinct input paths. `reference_trial` uses stored reference stage times and 1,024-key payloads; the `fresh_stages` and fragmentation paths use observed stage medians and mode-A sizes from that execution. Therefore, a new simulation run must be interpreted together with `network_config.json`, rather than assumed to represent fresh mode-C timing. The independent and correlated frame modes are stylized models with 512-byte fragments, not calibrated radio-channel experiments.

The default output parent is `mobiheal_experiment_results/`, with a timestamped `quick-...` or `full-...` directory.

| Output | Interpretation |
|---|---|
| `handover_raw.csv`, `local_processing.csv`, `same_platform_comparison.csv` | Native timings and comparative summary from this driver |
| `persistence_paired_raw.csv`, `persistence_summary.csv`, `receipt_checks.csv` | Auxiliary persistence/receipt tests |
| `wire_bytes.csv`, `cold_preparation.csv`, `pool_preparation_raw.csv`, `pool_preparation.csv`, `pool_refill.csv` | Size, pool generation, descriptor and replenishment data; the one 4,096-key run is retained in cold-preparation data |
| `chronological_trials.csv`, `chronological_summary.csv`, `admission_checks.csv`, `component_controls.csv`, `component_removal.csv` | Exposure and mechanism-level regression observations |
| `restart_raw.csv`, `restart_summary.csv` | Fast-path fault injection and restored state |
| `concurrency_sessions.csv.gz`, `concurrency_batches.csv`, `concurrency.csv` | Session latency and shared-target closed-loop load |
| `published_inputs_raw.csv.gz`, `fresh_stages_raw.csv.gz`, `fragment_iid_raw.csv.gz`, `fragment_correlated_raw.csv.gz` | Simulated observations; corresponding `*_cells.csv` and `*_by_loss.csv` summarize outcomes |
| `controller_loopback_raw.csv`, `controller_loopback.csv` | Earlier single-target controller fixture |
| `environment.json`, `progress.json`, `summary.json`, `summary.md`, `manifest.json`, `figures/`, `tables/` | Run configuration, completion status, documented scope, hashes and generated presentation assets |

### 3. `code/measure_remaining.py` — completion storage and provisioning grid

This independent Linux-oriented driver addresses the detailed completion-storage and sender-side provisioning rows. It embeds the archived native fast-path implementation and does not parse a previous results CSV to obtain measurements.

| Function | What it measures |
|---|---|
| `pair`, `session` | Runs a real native C/P/S exchange with independent fixture databases |
| `checkpoint`, `footprint`, `allocated` | Checkpoints the vehicle and target WALs and records allocated blocks for the database and WAL files |
| `measure_storage` | Captures baseline allocation after provisioning/checkpoint, allocation upon completion, and retained allocation after a truncating checkpoint. Reads logical application/report/receipt BLOB lengths from the completed records |
| `provision_payload` | Constructs the canonical group envelope for each candidate target, with its pseudonym/authorization alternatives and expiry |
| `measure_provisioning` | Repeats the full `m,q ∈ {1,2,4,8}` grid in seeded order. Mode S uses the native vehicle public key in its authorization record encoding |
| `summarize`, `tex_results`, `run` | Validates row populations and sizes, produces summaries and exports LaTeX and a reproducible result archive |

For each storage observation, the script compares actual target/vehicle DB and WAL allocation across transaction and checkpoint boundaries. SHM files are excluded. This is allocated-file footprint, not cumulative physical disk I/O or an estimate of flash wear.

Provisioning timing is sender-side record construction for an already enrolled vehicle. Certificate issuance, infrastructure transport, installation, and target-side verification are outside that measurement. At full defaults the script uses 10 seeds, 100 measured handovers plus 10 warm-ups per mode and seed, and 50 timed constructions per mode/grid cell.

Outputs appear in `remaining_results/<run>/`:

- `storage_sessions.csv`: logical record bytes and allocated-file deltas.
- `provisioning_observations.csv`, `provisioning_grid.csv`: individual observations and complete grid summary.
- `environment.json`, `summary.json`: boundary, dependency versions, modes, counts and calculated means.
- `remaining_metrics.tex`, `manifest.json`, `remaining_results.zip`: manuscript-table export and evidence package.

### 4. `code/mobiheal_formal.py` — original ProVerif and bounded Z3 experiments

The original formal driver embeds model source text in `MODEL_SOURCES` rather than depending on an external notebook or separate checked-in `.pv` files. At execution it writes the sources, obtains ProVerif 2.05, runs the queries, and retains the solver's actual output.

| Model family | Purpose |
|---|---|
| `Explicit_Transcript` | Transcript-based correspondence and payload-secrecy queries |
| `Single_Challenge_Privacy` | One matched-context symbolic equivalence experiment |
| `Target_Credential_Leak_Mutant` | Negative control for exposure of the target-specific credential |
| `Two_Hops_Same_Root` | Same-root chronology with earlier-target exposure and a later honest target |
| `Two_Challenge_Identity_Swap`, `Two_Challenge_Linkability` | Historical two-challenge equivalence experiments, recorded as open when the solver cannot resolve them |
| `Replicated_AKE`, `AKE_Baseline` | Additional symbolic AKE variants and comparison model |
| `mobiheal_z3_current.py` | Embedded bounded state-machine source, extracted during execution |

`PV_TASKS` identifies the model families. `run_states` invokes the embedded state transition model with declared `BOUNDS` and `SAFETY` properties. It writes each violation query in SMT-LIB form, and for SAT results records the corresponding transition trace. Reachability witnesses are constrained to ensure their actions have the intended effects rather than merely allowing a stuttering trace. The rollback mutant intentionally seeks reuse and serves as a negative control.

`get_proverif` checks a supplied executable or attempts a version-pinned first-run build on compatible POSIX systems. `run_one_pv`, `pv_expectation`, and `run_pv` classify actual model verdicts, timeouts, resource limits and errors. A missing or inconclusive required verdict is not converted into a proof.

The output parent is `mobiheal_formal_results/`. Read `formal_results.csv` per query, along with `models/`, `logs/`, `environment.json`, `summary.json`, `summary.md` and `manifest.json`. The historical model uses an abstract controller recovery transition; use the extension driver for final-receipt state properties.

### 5. `code/remaining_formal.py` — controller state space, final receipt and privacy extensions

The extension driver targets the activation protocol and additional symbolic experiments with fixed public contexts.

#### Finite controller state exploration

`State` represents recovery ownership, phase, fenced/prepared/enabled/acknowledged target sets, pending vehicle installation, counters, an old report, and the currently stopped actor. `edges` enumerates valid actions such as fencing a target, installing a prepared record, processing B4, collecting activation acknowledgments and receiving B5.

`violations` tests nine invariants, including exclusive recovery ownership, monotone counters, fencing before preparation, activation only after B4, acknowledgment only for enabled targets, waiting for target acknowledgments before B5, and a frozen vehicle counter until final reception. `controller` performs breadth-first exploration, retains counterexamples if present and records explicit reachability witnesses. The default two-target model uses one recovery generation, two competing recovery identifiers and at most one stopped actor at a time; `--targets` can select two, three or four targets.

`receipt_queries` constructs the final-receipt Z3 checks and progress queries. A SAT progress witness means one modeled completion path exists, not that a malicious network must deliver messages.

#### Symbolic extensions

`PV_DECLARATIONS`, `ACTIVE_ROLES`, `PASSIVE_ROLE` and `model` construct ProVerif jobs. The passive identity/linkability models examine two honest observed sessions. The active model family contains identity, linkage and retired-key experiments, and `--archived-pv8` enables the original historical two-challenge comparison inputs. `solve` applies the configured solver limits; `interpret` reports a verdict without equating an unfinished search with a security result.

`budgets` emits a reduction-audit checklist and, when given explicit investigator counts, arithmetic for its own schematic terms. This is supplementary bookkeeping from that source revision, not an automated proof of the final manuscript's reduction or a substitute for its multi-user collision and guessing-factor analysis.

The output parent is `remaining_formal_runs/`. Key files are `controller_state_space.json`, `reduction_audit.json`, `formal_results.csv`, `summary.json`, `models/`, `logs/`, `environment.json` and `manifest.json`. Inspect the model-specific bounds and every actual verdict.

### 6. `code/mobiheal_active_privacy.py` — focused two-challenge symbolic privacy runner

This supplementary runner isolates two historical active-network privacy biprocesses. The identity experiment compares root assignments `(0,0)` and `(1,1)`; the linkability experiment compares `(0,0)` and `(0,1)`. The second modeled handover is gated by the first vehicle's acceptance. Public contexts are matched, and old-target disclosures remain part of the model view.

| Function | Purpose |
|---|---|
| `get_models` | Retrieves the embedded original sources and checks their expected hashes; optionally checks matching models in an investigator-supplied archive |
| `annotate` | Adds explicit empty name-argument annotations to four private fresh values and verifies that reverting those edits restores the original source |
| `project_world`, `witness_model`, `make_inputs` | Produces the two annotated biprocesses and three single-world reachability models, retains original/annotated sources and diffs |
| `find_solver`, `check_model`, `classify` | Locates ProVerif 2.05, applies time/memory limits, and separates equivalence, reachability, open, error and unexpected outcomes |
| `package_evidence` | Packages exact model inputs, logs, configuration, results and SHA-256 manifest |

The purpose of the world-specific reachability checks is to exclude vacuous successful equivalence results for these selected processes. They are not independent proofs of unlinkability. The runner treats a complete expected run as two `PROVED` equivalences and three `REACHABLE` witnesses, but that counts only if those statuses actually appear in the result.

Outputs under `active_privacy_runs/<run>/` include `models/original/`, `models/annotated/`, `models/reachability/`, `changes/`, `logs/`, `results.csv`, `environment.json`, `summary.json`, `manifest.json`, and `mobiheal_privacy_evidence.zip`.

The manuscript's supported privacy conclusion remains passive matched-context indistinguishability. A successful execution of this focused symbolic runner would concern two encoded active challenges, not arbitrary active multi-session computational privacy.

### Source-version and implementation boundaries

The scripts were developed for different evaluation tasks; a function with the same name may not implement identical transcript inputs or persistence logic in every driver. The following distinctions are useful when extending the code:

- Use the expanded `offer_hash` in `paper_results.py` when studying the manuscript's current request/target/epoch/window/root binding. The broad and storage runners retain an earlier implementation snapshot.
- Use `paper_results.py` for the B5 multi-target activation fixture; the B4 loopback results in `mobiheal_results.py` are a different measurement.
- The fixture certificates are compact, single-TA artifacts. A durable epoch high-water mark is an implemented check in the native code, but the full policy for same-epoch descriptor consistency, distributed idempotent provisioning, authenticated abort handling and cross-epoch group retention requires separate integration validation. Fixture windows, expiry timers and candidate counts can differ from the deployment policy.
- The ordinary fixture endpoints serialize individual processing under locks and use database commits. They do not implement a hardware anti-rollback mechanism, guarantee physical erasure, or constitute a crash-safe distributed storage service.
- The later controller fixture tests one pending session with an all-target activation barrier. It is not a general proof or implementation of an MSC servicing arbitrarily many competing recoveries, malicious targets or partially reachable infrastructure.
- Do not combine a formal verdict from an archived model with performance measured from a later source and call the resulting implementation fully verified. Match the actual protocol inputs and modeled conditions first.

**Not bundled:** the manuscript source or compiled paper, raw historical campaign archives, radio captures, hardware erasure/power-cut traces, production PKI integration and solver binaries. The PNGs in `graphs/` are supplied reference graphics; each new run produces its own evidence.

---

## Requirements and installation

### A. Python environment

The manuscript reports a Dell Pro Max workstation with a Core Ultra 7 CPU, Ubuntu 22.04.5, Python 3.12.16 and SQLite 3.54.1. The native experiments use CPU execution, SQLite WAL mode and FULL synchronization. These host and storage details are part of the reported timing boundary; installation on another machine is not expected to produce identical millisecond results.

Use **Python 3.12 or later** to cover all six drivers (several also support Python 3.10+). Linux is recommended for the storage-allocation study and the POSIX solver resource limits. From the extracted repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate                 # Windows: .venv\Scripts\activate

python -m pip install --upgrade pip
python -m pip install 'pqcrypto==1.0.0' 'pycryptodome>=3.20' \
    'cryptography>=42' 'numpy>=1.26' 'pandas>=2.1' \
    'matplotlib>=3.8' 'z3-solver>=4.12'
```

| Dependency | Purpose |
|---|---|
| `pqcrypto` | Native ML-KEM-768 encapsulation/decapsulation and ML-DSA-65 signing/verification |
| `pycryptodome` | KMAC256 with customization labels |
| `cryptography` | AES-GCM for protected session/recovery records |
| `numpy`, `pandas`, `matplotlib` | Statistical summaries, CSV processing and plotting in the native drivers |
| `z3-solver` | Bounded state verification |
| Python `sqlite3` | Local persistence, explicit commits, WAL and recovery |

The Python scripts use native cryptography rather than a development-only stand-in backend. Some drivers can prepare a local environment automatically when a dependency is missing; preinstall and record dependencies for a controlled or offline run. In particular, the broad native and original formal drivers may build a virtual environment under `.mobiheal-tools/`.

A basic runtime check:

```bash
python -c "import sqlite3; from pqcrypto.kem import ml_kem_768; from pqcrypto.sign import ml_dsa_65; from Crypto.Hash import KMAC256; print(sqlite3.sqlite_version)"
```

### B. Formal-tool requirements

Install **ProVerif 2.05** separately and make the executable available on `PATH`, or supply its path with `--proverif`. The original `mobiheal_formal.py` runner can also attempt a pinned-source setup on POSIX if no installed binary is found. Such setup may need a C compiler, make, network access and compatible system tooling. The extension runners can use the original driver's cached ProVerif executable.

Keep ProVerif and Z3 execution logs, not only the summary status. A resource limit, unavailable solver, timeout, or inconclusive query is not an affirmative verification result.

### C. Driver profiles and important defaults

| Driver | Default behavior | Reduced or configurable run |
|---|---|---|
| `mobiheal_results.py` | Ten seeds, 100 measured handovers per seed per mode, 10 warm-ups, pool 1,024; full regression, simulations, restart and load suite | `--quick`: two seeds, three measured handovers, one warm-up, pool 16; other module populations reduced |
| `paper_results.py` | Ten seeds, 100 measured fast-path handovers per mode/seed, 10 warm-ups, two controller targets, 16 scenarios, 64 arrivals per seed at 25/100/400 per second | `--quick`; `--seeds`, `--trials`, `--targets`, `--rates`, `--workers`, `--load-count`, `--fast-count`, `--pool` |
| `measure_remaining.py` | 10 seeds, 100 measured and 10 warm-up sessions per mode/seed, pool 1,024, five provisioning repeats per seed/cell | `--seeds`, `--sessions`, `--warmup`, `--provision-repeats` |
| `mobiheal_formal.py` | Eight embedded ProVerif models and the bounded Z3 suite | `--timeout`, `--privacy-timeout`, `--privacy-memory-mib`, `--proverif` |
| `remaining_formal.py` | Two-target controller model, Z3 final-receipt checks and five symbolic extension jobs | `--targets {2,3,4}`, `--seconds`, `--memory-mib`, `--archived-pv8` |
| `mobiheal_active_privacy.py` | Two annotated biprocesses and three reachability witnesses | `--seconds`, `--memory-mib`, `--archive`, `--proverif` |

The native drivers generate fixtures locally. Published schedule seeds organize repetition and simulation; cryptographic keys and nonces are created with system randomness. Identical seed lists do not imply identical cryptographic randomness or native timing.

---

## Quick start and reproducibility workflow

### 1. Open the repository

```bash
# If using the supplied archive, extract it and change to its root.
cd MobiHeal-main

# Display the command-line options.
python code/paper_results.py --help
python code/mobiheal_results.py --help
python code/measure_remaining.py --help
```

Install the required packages before running. All commands below assume the repository root as the working directory. Each runner accepts `--out` as a parent for a new run directory, so previous successful results need not be overwritten.

### 2. Run reduced native integration checks

```bash
python code/paper_results.py --quick --out runs/paper-quick
python code/mobiheal_results.py --quick --out runs/native-quick

# Small storage/provisioning smoke run (no --quick flag in this driver)
python code/measure_remaining.py --seeds 1 --sessions 3 --warmup 1 \
    --provision-repeats 1 --out runs/storage-quick
```

These commands retain native cryptographic operations but use smaller populations. The broad experiment driver's pool/wire sweep still includes all four pool sizes, and the paper driver still tests the controller scenarios. Reduced-run results are useful for integration and environment checks; they are not the manuscript's full trial populations.

### 3. Run the native manuscript-sized campaigns

```bash
# Later offer-context, controller and open-loop measurements
python code/paper_results.py --out runs/paper-full

# Broad native experiments, fast-path crash checks, pool and loss studies
python code/mobiheal_results.py --out runs/native-full

# Completion storage and complete provisioning grid
python code/measure_remaining.py --out runs/storage-full
```

For the later paper driver, choose `--pool` as a power of two that covers both the measured fast-path sessions plus warm-ups and the total arrivals in a shared-load fixture. Select only the intended experiment configuration when quoting performance. Full runs can be substantially longer and produce large raw and compressed CSV datasets.

### 4. Execute the formal experiments

```bash
# Use an installed ProVerif 2.05 executable (replace path as appropriate).
python code/mobiheal_formal.py --proverif /path/to/proverif \
    --out runs/formal

python code/remaining_formal.py --proverif /path/to/proverif \
    --targets 2 --seconds 300 --memory-mib 1024 \
    --out runs/formal-extensions

# Optional focused active two-challenge experiments
python code/mobiheal_active_privacy.py --proverif /path/to/proverif \
    --seconds 300 --memory-mib 1024 --out runs/active-privacy
```

The main formal driver distinguishes expected required verdicts from its historical open privacy queries. The remaining-formal and focused privacy scripts distinguish completed checks from open/resource-limited checks with their own exit statuses. Inspect the CSV, logs, and model sources even if the process exits successfully. Solver memory and time budgets can affect whether an equivalence query finishes.

### 5. Optional investigator-supplied evidence

The following inputs are optional and are **not** required for the generated-data experiments. Supply them only when the corresponding artifacts are available.

```bash
# Audit a historical native-results archive against named reference values.
python code/paper_results.py --quick --archive /path/to/native-results.zip

# Offline replay of recorded whole-message opportunities, not frame drops.
python code/paper_results.py --quick --trace /path/to/radio.csv \
    --trace-source "capture ID, radio, site and date"

# Check original symbolic model provenance against a retained formal-run ZIP.
python code/mobiheal_active_privacy.py --archive /path/to/remaining_formal_runs.zip \
    --proverif /path/to/proverif
```

The trace interface expects `trace_id,offset_ms,direction,delivered,delay_ms`; directions are `up` or `down`, delivery is represented by 0 or 1, and offsets must be monotone within a trace. Replay consumes recorded whole-message opportunities in order and combines them with native stage measurements. Its configurable dwell time, retry timer and retransmission count are separate from the broad driver's 50 ms/four-transmission simulation. A trace replay is not a new on-road measurement. The `--hardware-index` and `--project` flags in the later driver likewise require actual external evidence or manuscript files.

### 6. Inspect and retain exported evidence

The six drivers create independent output families:

```text
runs/
├── paper-full/<run>/           # Later native timings, controller, open loop
├── native-full/full-<run>/      # Broad native, restart, simulation and load
├── storage-full/<run>/         # Storage sessions and provisioning grid
├── formal/<run>/               # Original formal models and logs
├── formal-extensions/<run>/    # Controller, receipt and privacy extension
└── active-privacy/<run>/       # Annotated biprocesses, witnesses and archive
```

The exact directory names are printed at runtime. Preserve each run's configuration/environment, raw observations, solver input and output, summaries, source revision and `manifest.json`. Check the expected trial counts and denominator of each statistic before using it in a table. The checked-in graphics are reference assets, not proof that a new run reproduced the manuscript.

For a numerical comparison, place manuscript-reported values alongside actual run values and record which driver, source revision, hardware, mode, cache state and persistence policy were used. A confidence interval for the mean is not an interval for p95. Tail latency computed across completed sessions excludes failures unless the metric explicitly says otherwise.

---

## Figures and graphs: descriptions and interpretation

The repository supplies one architecture illustration and nine evaluation graphics in `graphs/`. These are reference assets associated with the research documentation. The figures below are intentionally identified by subject and filename, rather than page or figure number, to remain useful when the manuscript's float numbering changes.

### Local endpoint processing

![Local processing of diagnostic, MobiHeal, signed-offer and signed-vehicle configurations](graphs/local-process.png)

**Interpretation.** The bars compare A, C, P and S on the reported host. Configuration C is the complete MobiHeal comparison. A omits selected completion-storage operations and is useful for estimating their cost, not as a security-equivalent baseline. P isolates replacing a per-offer signature with a cached Merkle descriptor and membership proof while retaining MobiHeal's other mechanisms.

### Completion under whole-message erasure

![Completion under fixed-input and measured-stage whole-message loss simulations](graphs/msg-comp.png)

**Interpretation.** Both modeled completion curves remain high at the studied loss probabilities. The result uses bounded retransmission, residence deadlines and specified stage inputs. It does not measure actual on-road packet delivery.

### Open-loop arrival-to-completion latency

![Mean and p95 open-loop handover latency under offered arrival rates](graphs/open-loop.png)

**Interpretation.** Scheduled arrival-to-completion latency includes queueing rather than only endpoint processing. The growth at 400 arrivals/s indicates contention or backlog in this finite workload. Eventual completion during drain must not be counted as completion within the offered-arrival window.

### Controller recovery and final activation

![Controller recovery times to B4 and B5 across sixteen fault scenarios](graphs/cont-rec.png)

**Interpretation.** Each interval distinguishes the vehicle's prepared-result acknowledgment from confirmed activation of its new authorization records. The final receipt is a different state boundary from B4, so B4 timing alone is not complete recovery latency.

### Native shared-target concurrency

![Completed native handovers per second across worker settings](graphs/native-conc.png)

**Interpretation.** Throughput peaks near eight workers in the reported fixture, then plateaus or declines under higher concurrency. Each worker performs sequential sessions against a shared target. This is not a benchmark of independent distributed RSUs.

### Successful-exchange latency under whole-message loss

![Successful-exchange p95 latency across loss probabilities and one-way delays](graphs/loss-latency.png)

**Interpretation.** Delay and retransmission increase successful-exchange tail latency. Failed exchanges are excluded from this percentile. Completion rates must be consulted alongside these curves.

### Protocol size versus Merkle pool size

![Serialized sizes of M0 through M3 across four pool sizes](graphs/size-spec.png)

**Interpretation.** The major payload contributions are the KEM public key and ciphertext. A doubling of a power-of-two pool increases the sibling path by one 48-byte SHA3-384 hash, without adding a per-offer ML-DSA signature.

### Offline pool preparation

![Offline Merkle pool preparation time and sample-count distinction](graphs/pool-prep.png)

**Interpretation.** Pool preparation includes KEM key generation, persistent insertion, tree construction, and descriptor signing. The 4,096-entry measurement is based on only one run; interpret its point differently from the repeated measurements for the smaller sizes.

### Frame-level fragmentation sensitivity

![Independent and correlated frame erasure effects on completion and tail delay](graphs/frame-loss.png)

**Interpretation.** Fragment losses can prevent reassembly even when an individual message-level erasure probability looks modest. This supplementary graphic distinguishes independent erasures and a lag-one correlated process. Use the explicit frame model parameters and completion counts when analyzing it, rather than treating it as a calibrated wireless-channel result.

---

## Results tables: values and analysis

The following values summarize the **current supplied manuscript**, not freshly executed measurements. Tables are grouped by evaluation purpose to make them easier to relate to the corresponding drivers. Small rounding differences should be resolved using the manuscript and raw historical observation data, not by reading points from rendered images.

### Research positioning

| Representative direction | Main mechanism | MobiHeal's different emphasis |
|---|---|---|
| Lattice-based conditional privacy and anonymous batch authentication | Privacy-oriented verification in vehicular/fog networks | Recovery at a new honest target after prior infrastructure exposure |
| Hierarchical blockchain authentication | Cloud/edge coordination and access control | Independent authorization at the next target |
| Decentralized threshold credential management | Distributed trust and fine-grained authentication | Separation of the new target's credential from historical RSU state |
| Post-quantum V2G authentication | Lattice-based authentication mechanisms | Transcript-bound key recovery through vehicular handover |
| Quantum-secure broadcast and revocation | Protected broadcast identity and membership | Exposure-aware session secrecy and restricted unlinkability |
| Bundled authenticated key exchange | Merkle-authenticated prekeys and exposure analysis | Binding an offer to its request and managing its one-time use under failure |

This is a comparison of research goals—not evidence that a different scheme lacks all security or performs worse on the same hardware. The same-platform results below come from the study's explicit controls.

### Native chronological target recovery and formal checks

| Observation | Manuscript result |
|---|---|
| Native two-target recovery | All seven checks passed in each of 100 trials |
| Earlier credential and transcript replay | Rejected at the distinct target; no unauthorized allocation/decapsulation in the stated trials |
| Eligible new handover | Matching fresh application keys |
| Injective agreement | Two ProVerif queries true |
| Single-challenge privacy | Equivalence established |
| Passive two-challenge privacy | Identity and linkability resolved |
| Retired-session secrecy | Symbolic secrecy established |
| Bounded fast-path checks | Seven UNSAT violations |
| Delayed ordinary reports, two-target state check | 48 states / 72 transitions; at most one target commits at the tested counter |
| Controller state exploration | 490 states / 1,364 transitions; nine invariants hold |
| Controller final-receipt checks | Five UNSAT safety queries; two SAT progress queries |

The chronological tests retain the vehicle root while changing the target. They exercise the intended separation after historical state exposure; functional trial success is not a cryptographic probability bound. See [Security experiments and assumptions](#security-experiments-and-assumptions) for the different security experiments.

### Native fast-path performance (`B=1024`)

All four configurations report 1,000/1,000 completed handovers. Times are in ms; byte counts refer to protocol payload.

| Metric | A: Diagnostic | C: MobiHeal | P: Signed offer | S: Signed vehicle |
|---|---:|---:|---:|---:|
| Mean | 5.374 | **6.609** | 12.283 | 23.841 |
| 95% CI for mean | [5.321, 5.437] | **[6.562, 6.649]** | [12.216, 12.359] | [23.724, 23.951] |
| p50 | 5.209 | **6.406** | 11.994 | 23.511 |
| p95 | 5.893 | **7.493** | 14.144 | 26.189 |
| p99 | 8.530 | **8.909** | 16.476 | 30.697 |
| Vehicle mean | 2.696 | **2.708** | 2.856 | 13.890 |
| Target mean | 2.678 | **3.901** | 9.427 | 9.950 |
| Warm bytes | 3,064 | **3,064** | 5,893 | 12,431 |
| Cold bytes | 11,830 | **11,830** | 11,215 | 23,091 |

**Configuration meanings.** C includes persistent application-session and report records. A excludes the selected completion/report writes while retaining the smaller-message exchange. P retains the C schedule and other mechanisms but signs offers online. S authenticates the vehicle and offers with signatures, and uses a different KEM-based key schedule.

The mean processing decrease from P to C is 46.2%; the warm payload decreases by 48.0%. The target accounts for most of the processing difference. Control P's cold acquisition is smaller than C's, so the warm result must not be generalized to an uncached exchange.

If both designs have the same descriptor/cache-hit probability `p`, their expected payloads are:

$$
E[C]=3064p+11830(1-p)
$$

$$
E[P]=5893p+11215(1-p)
$$

C uses fewer expected bytes when `p > 615/3444 ≈ 17.9%`. This is a two-state analytical comparison, not an observed cache-hit rate. Individually pre-signed keys are another analytical comparison: replacing the 480-byte path by a 3,309-byte ML-DSA-65 signature gives 5,893 warm bytes even if the signatures were prepared offline. Online signature creation is not necessary for that byte count.

### Completion storage

| Metric per accepted handover | C | P | S |
|---|---:|---:|---:|
| Application / report / cached M3 logical bytes | 124 / 80 / 80 | 124 / 80 / 80 | 124 / 80 / 80 |
| DB+WAL live growth (bytes) | **79,094** | 100,762 | 127,631 |
| Retained growth after truncating checkpoint (bytes) | **410** | 5,366 | 10,609 |

The allocated-file differences are larger than the logical BLOB records because SQLite keeps additional storage and WAL pages. This does not indicate that 79,094 bytes of new application payload are transmitted, nor does it directly measure device write amplification. At the reported 90.90 completions/s closed-loop peak, linear extrapolation of C's pre-checkpoint growth is approximately 7.19 MB/s.

### Native process restart at fast-path persistence boundaries

| Termination boundary | Passed / trials | Restored index | App / report rows | Vehicle counter after reopen/recovery |
|---|---:|---|---|---|
| After offer reservation | 10/10 | Abandoned | 0 / 0 | 0 |
| During M2 handling | 10/10 | Abandoned | 0 / 0 | 0 |
| During completion transaction | 100/100 | Abandoned | 0 / 0 | 0 |
| After durable completion | 100/100 | Spent | 1 / 1 | 1 |
| Before vehicle acceptance commit | 10/10 | Spent | 1 / 1 | 1 after recovery |
| After vehicle acceptance commit | 10/10 | Spent | 1 / 1 | 1, no double advance |
| **Total** | **240/240** | | | |

All ten eight-caller duplicate-delivery trials per message type (M0, M2 and M3) passed. The 1,000 post-reopen redeliveries returned the expected receipt. These observations establish logical recovery in the tested fixtures, not physical power-failure resistance or effective removal of all media copies.

### Controller-assisted recovery

| Metric | Manuscript result |
|---|---|
| Candidate targets | 2 |
| Fault scenarios | 16 |
| Trials per scenario | 10 |
| Successful recovery with subsequent authenticated handover | **160/160** |
| Mean local time to B4, range across scenarios | 31.46–68.00 ms |
| Mean local time to B5, range across scenarios | **40.41–76.99 ms** |

The cases include lost receipts and recovery messages, delayed old reports, competing attempts, reordered target acknowledgments and process exits. The vehicle enables the new counter on the authenticated final receipt, not on the prepared acknowledgment. These are local controller fixture times and do not include wireless delay or general retry waits.

### Open-loop rate and queueing

| Offered arrivals/s | Completed after drain | Mean arrival-to-completion (ms) | p95 (ms) |
|---:|---:|---:|---:|
| 25 | 640/640 | 16.88 | 31.98 |
| 100 | 640/640 | 7.20 | 8.63 |
| 400 | 640/640 | 122.32 | 220.46 |

At 400 arrivals/s, 255 of 640 sessions complete during the offer window, with the remaining 385 completing during drain. The manuscript reports 166.35 completions/s across the two intervals. The offered rate is not the sustainable completion rate, and low-load timer/scheduling effects can explain why the 25-arrivals/s mean is higher than the 100-arrivals/s mean.

### Network and fragmentation outcomes at 20% modeled loss

Success latencies are conditional on completion; retry-limit and dwell failures are disjoint.

| Scenario | Completed / trials | Completion % (95% interval) | Retry failures | Dwell failures | p50 / p95 / p99 (ms) |
|---|---:|---|---:|---:|---|
| Whole message, fixed inputs | 46,399 / 48,000 | 96.66 [96.51, 96.81] | 1,571 | 30 | 96.96 / 204.78 / 266.17 |
| Whole message, measured stages | 46,407 / 48,000 | 96.68 [96.53, 96.84] | 1,571 | 22 | 89.31 / 199.31 / 262.08 |
| Measured, 120 km/h, 10 m, 20 ms | 964 / 1,000 | 96.40 (cell rate) | 27 | 9 | 137.96 / 238.08 / 286.73 |
| Independent frame erasures | 701 / 1,000 | 70.10 [67.60, 72.40] | 299 | 0 | 128.87 / 230.10 / 327.52 |
| Correlated frame erasures | 779 / 1,000 | 77.90 [75.90, 80.30] | 221 | 0 | 30.10 / 180.10 / 278.87 |

**Whole-message simulation parameters:** loss probabilities `{0,1,3,5,10,20}%`, one-way delays `{1,5,10,20} ms`, speeds `{30,60,90,120} km/h`, zones `{10,25,50} m`, and ten seeds with 100 trials per parameter cell per seed. Each whole-message model has 288,000 exchanges (48,000 per loss rate); the separate fragmentation models use their own smaller trial grids.

The modeled radio rate is 6 Mb/s, the retry timer is 50 ms, and a stage permits up to four transmissions. The residence time in seconds is `3.6 × zone_length_m / speed_kmh`. The frame sensitivity model uses 512-byte payload fragments. At `B=1024`, M0–M3 occupy `1+4+3+1=9` fragments. At 20% independent frame erasure, first-attempt survival of all nine is `0.8^9 ≈ 13.4%`. A simpler independent per-message repetition calculation gives about 82.6% with four transmissions and no dwell bound; the reported request/response simulation is a different, more detailed schedule. Correlation may cluster errors and leave some whole exchanges unaffected.

### Native shared-target closed-loop load

| Workers | Throughput (handovers/s) | Mean session (ms) | p95 session (ms) |
|---:|---:|---:|---:|
| 1 | 77.13 | 12.95 | 17.08 |
| 8 | **90.90** | 86.54 | 116.86 |
| 32 | 86.83 | 341.77 | 445.61 |
| 64 | 86.01 | 635.57 | 882.14 |
| 128 | 84.81 | 1,067.72 | 1,654.31 |

All 64,000 sessions completed (12,800 per worker setting). Throughput and session latency describe different aspects of the load test. A high worker count can preserve batch completions while increasing waiting/lock contention, and one-worker timing is not the isolated 6.609-ms processing metric.

### Offline pool preparation and payload scaling

| Pool `B` | Mean preparation [95% CI] (ms) | Prep p95 (ms) | ms/key | DB+WAL length (B) | Mean validation (ms) | Warm bytes | Runs |
|---:|---|---:|---:|---:|---:|---:|---:|
| 64 | 23.38 [22.72, 24.28] | 25.68 | 0.365 | 354,328 | 1.60 | 2,872 | 10 |
| 256 | 32.28 [31.61, 32.99] | 33.92 | 0.126 | 1,145,368 | 1.73 | 2,968 | 10 |
| 1,024 | **85.32 [81.38, 88.78]** | 92.29 | 0.083 | 8,598,184 | 2.00 | 3,064 | 10 |
| 4,096 | 227.55 | — | 0.056 | — | 16.90 | 3,160 | 1 |

The preparation boundary covers independently generated keys, database storage, Merkle-tree construction and descriptor signing; separate TA certificate issuance is excluded in the native driver. DB+WAL here denotes file lengths after pool construction, whereas the storage-growth experiment uses allocated-block differences over a session.

At 1,024 entries, the reported preparation footprint corresponds to approximately 8,397 bytes per index. With one key per completion and no abandonment, the pool would last about 11.3 s at the peak closed-loop completion rate, or 6.2 s at the reported open-loop completion rate including drain. Abandoned keys shorten that lifetime.

| Exhaustion probe pool size | Mean service-resumption time (ms) |
|---:|---:|
| 8 | 34.65 |
| 32 | 34.77 |
| 64 | 36.89 |

All 30 exhaustion probes returned authenticated BUSY and all 30 subsequent next-epoch handovers completed. These are measured local replenishment fixtures, not a guarantee that future target provisioning is always available.

### Sender-side target provisioning

The manuscript uses `m` candidate targets and `q` retry alternatives per target. For each cell below, mean construction time (ms) is based on 50 observations.

| Mode | Targets `m` | `q=1` | `q=2` | `q=4` | `q=8` |
|---|---:|---:|---:|---:|---:|
| C | 1 | 0.019 | 0.035 | 0.067 | 0.130 |
| C | 2 | 0.037 | 0.069 | 0.133 | 0.258 |
| C | 4 | 0.073 | 0.136 | 0.262 | 0.518 |
| C | 8 | 0.144 | 0.273 | 0.527 | 1.030 |
| P | 1 | 0.020 | 0.037 | 0.072 | 0.140 |
| P | 2 | 0.039 | 0.074 | 0.144 | 0.280 |
| P | 4 | 0.080 | 0.147 | 0.281 | 0.558 |
| P | 8 | 0.152 | 0.289 | 0.565 | 1.113 |
| S | 1 | 0.007 | 0.012 | 0.023 | 0.044 |
| S | 2 | 0.014 | 0.025 | 0.045 | 0.088 |
| S | 4 | 0.028 | 0.048 | 0.092 | 0.177 |
| S | 8 | 0.055 | 0.096 | 0.181 | 0.352 |

The C/P sender envelope requires `m(52+63q)` bytes; S uses `m(52+1983q)` bytes in this record encoding. For C/P at `q=4`, 100 vehicle–target pairs occupy around 30.4 kB before database/runtime overhead. The construction timings exclude enrollment, certificate transmission/verification, infrastructure communication, and database installation.

### Mechanism controls and consistency checks

| Mechanism | Observable | Manuscript outcome |
|---|---|---|
| Target-bound credentials | Equality across distinct target contexts | 0/10 equal with binding; 10/10 equal without target identifier |
| Independent KEM entropy | Reconstruction using the symmetric-only schedule | 0/10 matches for the intact mixer; 10/10 for the reduced schedule |
| Request-bound offer | Stale valid-leaf offer acceptance | 0/10 intact; 10/10 weakened shadow guard |
| Admission and pre-decapsulation tags | Unauthorized allocation or KEM calls | No unauthorized actions in 10,000 invalid requests per intact guard |
| Non-rollback state | Reallocation of a previously emitted index | 0/10 intact abstract state; 10/10 under abstract rollback |
| Durable application-key wrapping | Nonce reservation after interruption | Counters 1 and 2 reserved; interrupted reservation abandoned; 3 recovered; record binding verified |
| Retry and pool lifecycle | Expiry, fresh alternative, exhaustion and refill | 10/10 expiry/retry; 30/30 BUSY; 30/30 next-epoch success |

These controls test distinct failure mechanisms. Credential equality under omitted target binding and reduced-schedule key reconstruction are controlled observations, not automatically full impersonation attacks. The stale-offer test concerns an intentionally weakened shadow verification guard, not proof of unauthorized acceptance in a complete deployed endpoint.

---

## Metrics and result interpretation

| Metric | Meaning in this study | What it does **not** mean |
|---|---|---|
| `d_heal` | Number of qualifying completed transitions after allowed past-RSU exposure | Number of packets or guaranteed elapsed time to recovery |
| Authenticated agreement | Matching opposite-role action with injectivity under freshness | Agreement while the selected target is corrupt |
| Application-key secrecy | Real-or-random test under the defined challenge restrictions | Secrecy of a key that was directly revealed |
| Retired-key secrecy | Conditional protection following late root disclosure and effective secret erasure | A storage sanitization or hardware audit |
| Transcript unlinkability | Indistinguishability with matched public circumstances and permitted observations | Protection against physical tracking or all active attacks |
| Local processing time | Endpoint cryptography, serialization, locking, durable operations and acceptance | Wireless airtime, on-road delay, provisioning or controller RTT |
| Successful p95 | Empirical 95th percentile of successful exchanges in the specified dataset | Worst-case bound or percentile across failed transactions |
| Open-loop arrival-to-end time | Scheduled arrival through completion including waiting | Pure cryptographic processing time |
| Closed-loop throughput | Completed sessions per second in a shared-target fixture | Sustainable offered load in an arbitrary deployment |
| Warm/cold payload | Protocol bytes with cached or acquired descriptor/certificate context | Full radio traffic including all link headers and retries |
| Pool size | Count of one-use KEM entries | Guaranteed number of completions; failures may consume keys |
| DB+WAL growth | Change in allocated storage or file length, according to the experiment boundary | Network bandwidth or cumulative physical device writes |
| Z3 UNSAT | No violating assignment in the declared state/query bounds | Unbounded proof for arbitrary code or storage behavior |
| Z3 SAT | Concrete modeled witness or counterexample, depending on query | Automatic security verdict or unconditional liveness |
| ProVerif TRUE/equivalence | Property of the encoded symbolic process | Computational PQ reduction, executable-code verification or a physical erasure test |

### Evidence categories

1. **Reported manuscript measurements:** native timings, payload sizes derived from the implementation, preparation, persistence, recovery and shared-target observations on the specified host.
2. **Controlled simulations:** message and frame-erasure outcomes with specified stage times, deadlines and retransmission rules.
3. **Analytical accounting:** wire-size formulas, cache-hit threshold, collision and tag-guessing expressions, estimated preparation footprint and exhaustion lifetime.
4. **Formal reasoning and model-specific checks:** conditional computational arguments, symbolic correspondence/equivalence verdicts, bounded safety and reachability tests.
5. **New execution evidence:** raw observations, solver outputs, model snapshots, host/run configuration and hashes produced by the supplied scripts.

A plot, summary CSV, or expected-result label is not a substitute for underlying trial denominators and model inputs. Retain the evidence category when interpreting or reusing a value.

---

## Limitations, validation gaps, and future experiments

### Security scope

MobiHeal does not rotate or heal a compromised vehicle root or MSC. One-hop recovery relies on a distinct, previously unexposed target and fresh authorization and handshake material. Compromise of the current target-specific authorization key can enable impersonation at that target. A malicious target can also violate the prescribed terminal-state handling.

The retired-key claim assumes effective erasure of all recoverable secrets sufficient to recreate the key, including application-key copies, intermediate secrets and regeneration material. The use of SQLite and AES-GCM does not establish physical secure erasure or resistance to restoring an older storage snapshot.

Passive matched-context privacy excludes location, timing or allocation differences not captured by the coupling, radio identifiers, controller traffic, persistent identity oracles, and within-attempt retransmission equality. An adversary can interrupt delivery indefinitely; the recovery definition therefore does not promise availability.

### Validation gaps and unfinished claims

| Area | What the manuscript and fixtures address | Further work |
|---|---|---|
| One-hop authentication and key secrecy | Target-isolation argument, conditional active proof sketch and native chronology | Fully quantified adaptive multi-user reductions and wider model-to-implementation validation |
| Retired-session secrecy | Recorded-session late-exposure proof sketch and symbolic experiment | Full adaptive multi-session reduction; independently validated erasure |
| Transcript privacy | Multi-group passive matched-context proof and symbolic checks | Active multi-challenge computational analysis; realistic side-channel observations |
| Durable fast-path state | One-time allocation and decapsulation arguments, bounded model, process-exit tests | Power-cut/rollback testing, full expiry/abort handling, continued authorization-state retention at epoch rollover |
| Multi-target ordinary handover | Bounded two-target state check with delayed reports | Native two-eligible-target runs and delayed completion-report campaigns |
| Controller-assisted activation | Local B0–B5 fixture, 16 scenarios and bounded activation-state checks | Full server-side recovery serialization, fresh transaction after unresolved KEM processing, partial availability, production infrastructure authentication and cryptographic analysis |
| PKI and provisioning | Experimental TA certificates, local provisioning/epoch fixtures | Production certificate-chain/revocation policy, durable descriptor consistency and idempotent distributed target provisioning |
| Performance and mobility | Host measurements, simulations and local loopback/load fixtures | Embedded vehicle/RSU runs, realistic MAC/radio contention, calibrated mobility/fragmentation traces and multi-host evaluation |

### Recommended research validation workflow

First run the reduced native configurations. Then collect full native results on a documented workstation or embedded target and retain the exact source revision. For formal analysis, inspect each required verdict and save its source and solver logs; open results must remain open.

For regressions, distinguish unauthorized allocation, unauthorized decapsulation, stale-offer acceptance, session-key mismatch, unauthorized session completion, duplicate counter movement, unsafe restart reuse and incorrect activation. They protect different properties. Include tests of cross-target credentials, epoch/root/request substitutions, invalid admission/confirmation, exact duplicates, authenticated abort and BUSY, restart at commit boundaries, delayed reports and partial activation.

For future implementations, compare the native and recovery code directly against the manuscript's full transition requirements, including cases outside the present fixtures. Durable implementation, effective erasure, protected root storage, anti-rollback support and actual radio behavior require independent evidence.

### Research-use note

MobiHeal is a **research protocol and experimental implementation**, not certified production automotive or V2X authentication software. Its reported advantages depend on the prepared path and the stated assumptions, comparison modes and evaluation settings. Use the results to understand the design and reproduce the experimental methods—not to infer unrestricted deployment safety.

---

## Research attribution and use

**Manuscript:** *MobiHeal: One-Hop Recovery After Roadside Unit Compromise in Post-Quantum Vehicular Handover*  
**Authors:** Anam Nasir, Uddin Md. Borhan, Arif Raza, Xiang He, and Zhongjie Wang.  
**Research domain:** Internet of Vehicles, post-quantum authentication and key establishment, one-hop compromise recovery, transcript privacy, and durable mobility security.

The manuscript's contributions and reported figures are attributed to its authors. This README is an explanatory guide to the supplied manuscript and repository source snapshot, not an independent replication of the measurements or formal verdicts. Cite the manuscript when using MobiHeal in research; verify the final bibliographic details and publication status separately.

The repository is distributed with the [MIT License](LICENSE), including the supplied 2026 copyright notice. The underlying cryptographic libraries, external research sources and manuscript may have separate terms. Preserve attribution, exact run provenance, and the distinction between the manuscript's evidence and newly generated results.
