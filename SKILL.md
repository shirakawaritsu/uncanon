---
name: uncanon
description: >-
  Use when invoked with /uncanon or when the user wants to question underlying
  assumptions, beat an existing OSS or closed product, or invent a non-obvious
  mechanism that works in real everyday environments (software, algorithms, or
  physical/hardware). 「既存の前提を疑って新しい仕組み・別原理を考えたい」「既存OSSや製品の限界を超えたい」といった相談で使う。
  Do NOT use for routine coding, bug diagnosis, refactoring, UI styling, or
  standard parameter tuning.
compatibility: Python 3.10+ standard library (optional helper CLI in scripts/kit.py)
---

# uncanon — Break Canonical Averaging & Test Against Reality

When a user throws a rough goal or bottleneck at you, extract hidden XY assumptions, generate genuinely orthogonal mechanisms, test them against a ruthless cheap baseline (`Baseline 0`), and anchor every claim to a discriminating real-world check.

**Language, Fidelity & Honesty Rules**
- Write all replies and `case.md` files in the **user's language**, preserving the exact `raw_request` inside `case.md` / `brief.json` and quoting decision-critical raw complaints verbatim without smoothing sensory descriptions into generic jargon.
- **Keep truth levels strict**: label unmeasured claims `[予測 / Prediction]`, state *"Works if convention X is relaxed"* when an idea conflicts with repo conventions (`AGENTS.md`), cite prior-art rejection reasons **only** with a verified source (otherwise write `理由未確認 / Unverified`), and require pre-capture changes or declare out-of-scope when information is already destroyed (saturation, aliasing).

---

## 1. Identify the Scene & Prevent Context Contamination

| Scene | Situation | Anti-Bias Rule |
|---|---|---|
| **A. Mid-Project Call** | Improving one feature in an active repo | Reply inline first without writing repo scratch notes; persist cases centrally via `scripts/kit.py` only in Turn 2+. |
| **B. Beat Visible OSS** | Surpassing an open-source library | Read code **only after** drafting a 2–3 sentence **Clean Problem Statement** (black-box I/O, budget, observed failure; zero class/library names or OSS structures). Use `Baseline 0 = that OSS as-is`. |
| **C. Beat Closed Product** | Surpassing a black-box product | Anchor `Baseline 0` to public specs, benchmarks, and observed failures; mark internal guesses `[推定 / Inferred]`. |
| **D. Blank-Slate / Physical / Anomaly** | New concept or unexpected result | Start from physical/information bounds or ask *"Can the anomaly itself become the primary mechanism?"* |

---

## 2. Light Gear (Turn 1 Stop Gate: One Concise Screen, Then Stop)

**Turn 1 Stop Gate**: In Turn 1, answer **directly in text** (one concise screen, 4 parts below) using only the user's message plus context already in chat, and **STOP**. Save workspace scans, file creation, external searches, and `scripts/kit.py` for Turn 2+ when the user asks to verify or go deeper.

### Thinking Order (Anti-Anchoring)
- If you already read target implementation code in this chat (Scene A/B) and your harness supports subagents (`invoke_subagent`, `Agent`), delegate `Candidate 2` generation to one clean-context subagent given **only** the Clean Problem Statement.
- Otherwise, generate `Candidate 2 (Off-frame)` **first**, `Candidate 1` **second**, and `Baseline 0` **last**. Merge candidates sharing the same assumption and failure mode.

### 4-Part Output Structure
1. **Unpacked Request (Raw Quote + Split XY)**: Quote key raw phrases, then separate **`[達成したい結果 / Goal]`**, **`[指定された手段 / Specified How]`** (or `指定なし / None`), **`[AI仮置き / AI Assumption]`**, and **`[不明 / Unknown]`** (only unknowns changing the very first check).
2. **Baseline 0 (Strongest Cheap Current Option)**: Include *"do nothing"*, *"change placement/workflow"*, *"flip one existing config flag"* (list doc checks to verify via Context7/`gh` in Turn 2 if needed), or *"target OSS as-is"*. In **Scene A**, if it solves the goal, state so and stop; in **Scene B/C/D**, use it to pinpoint the structural ceiling to beat.
3. **Core Shifted Premise (1–3) + 2 Orthogonal Candidates**:
   - **Candidate 1 (In-Frame / Boundary-Preserving Alternative)**: Keep existing I/O boundaries and hard interfaces intact while replacing the internal mechanism. Keep `[Specified How]` **only** when genuinely fixed by the environment; drop it if absent or if `[Specified How]` itself causes the bottleneck/XY failure, keeping Candidate 1 distinct from Candidate 2.
   - **Candidate 2 (Off-Frame / Operational-Constraint Shift)**: Name the dominant cost/error term `X` (`[仮説ボトルネック X / Hypothesis X]` if unmeasured), then impose `X = 0` or an operational constraint (*"zero extra frame wait"*, *"zero per-file open"*, *"unprivileged user only"*). Mark any relaxed hard constraint explicitly.
   - **Ablation & Immature-Principle Shield**: For multi-part ideas, name the single component whose removal eliminates the gain. Judge immature off-frame ideas separately on whether they bypass `Baseline 0`'s structural ceiling vs. fixable early flaws.
   - *When stuck, probe the 5 Levers*: (a) invariant/conserved quantity, (b) noise cancellation/exploitation, (c) reference-frame shift (*"Where is the same cost paid twice?"*), (d) software–physical boundary move, (e) **Isomorphic Transfer** onto a distant field—always stating **which implicit source assumption (coplanarity, linearity, SNR, sparsity) breaks first in the everyday target environment**.
4. **Net-Budget Ruler & Differential Adversarial-Pair Test**:
   - Verify the ruler separates known good vs. bad samples and judge limits (RAM, latency, power) on the **whole process/device** (including runtime/OS/idle fixed overhead and per-event throughput).
   - Define **one cheapest test** running: (1) **Baseline-Breaking Case** (observed or `[予測 / Predicted]`), and (2) **Candidate-Breaking / Differential Case** where `Baseline 0` and candidate diverge under real-world mud (skew/burst/p99/state bloat/clock tick, thermal drift/saturation/setup drop-off).

---

## 3. Turn-2 Routing & Deep Gear (Only When Testing Beyond Baseline 0)

1. **Initialize First, Route by Benchmark Speed, Escalate on 2-Round Stagnation**: Run `scripts/kit.py init` first in Turn 2 (inspect `ready_workers`, `manual_or_ask_workers`, and worker `note`s).
   - **Fast objective local benchmark (≤5 min/run)**: Without mutating the target repo, test `Baseline 0` first (in Scene A, stop if all targets pass) and log each round's binding-gate metric via `scripts/kit.py checkpoint`. While the binding metric improves, keep iterating freely (10+ rounds is fine); **Stagnation Gate**: if the **same** binding wall stalls for **2 consecutive rounds** (`consult_auto`) or a mechanism is rejected before trying a new one, **STOP** solo guessing.
   - **Costly rigs / subjective goals / major rewrites (before coding), or upon 2-round stagnation / mechanism rejection**: Update `kit.py init --update` (`clean_problem`, `anomalies` including eliminated approaches + measured metrics—**zero file/function names or fixed bugs**), then run `scripts/kit.py run --role diverge --blind --with-critic` using **only** auto-allowed `ready_workers` (follow worker `note`s and vary pairs/roles across rounds; **never** auto-run `manual_or_ask_workers`—offer a 1-line user choice when warranted; if Solo/blocked, use a clean-context subagent or `kit.py prompt`).
2. **Evidence Tags & Stopping Rule**: Tag every result `[予測 / Prediction]`, `[合成データ / Synthetic]` (boundary-finding only), `[実録の再生 / Recorded Replay]`, or `[実機での観測 / Real Observation]`. Run no free-form agent debates; stop loops for real device measurements when physical noise is unmeasured.
3. **Prior Art, Post-Consult Loop & Shelving**: Search novelty separately (`site:patents.google.com`, `gh search`, OpenAlex; abstract queries for `L2`/`L3`). After **each** `diverge --blind --with-critic` run, test the single cheapest discriminating mechanism and record the binding metric via `kit.py checkpoint`—re-consulting autonomously (without pausing for user confirmation) whenever a wall stalls, while continuing local work if auto-consult budget is reached; shelve rejects with `[Wrong | Premise Not Ready | Untestable Yet | Deferred by User]` + re-open trigger, and read `domains/` notes listed by `kit.py`.

---

## 4. Gotchas (Replace Traps with Operational Rules)

- **Word-ban evasion**: Replacing *"smoothing"* produces *"temporal averaging"*; enforce physical/operational bounds (*"zero extra frame latency"*).
- **Uniform-random toy benchmarks**: Uniform synthetic inputs mask skew, OS `open()` cost, and clock tick collisions; include burst/degenerate inputs.
- **Privilege/setup drop-off**: Features needing admin rights, drivers, or daily calibration see 100% real-world drop-off; keep the zero-setup constraint hard unless waived.

---

## 5. Helper CLI (`scripts/kit.py`) & Resources

All paths below are relative to this skill directory (`case.md` is auto-updated by `kit.py`; do **not** manually transcribe JSON results). Examples: [sample-case.md](./references/sample-case.md) | [case.template.md](./assets/case.template.md)
- `python scripts/kit.py doctor` — Environment, CLI & harness MCP check
- `python scripts/kit.py init --json-stdin [--update | --reuse-existing]` — Create/update/reuse a case; returns auto `ready_workers`, `manual_or_ask_workers`, `blind_hygiene_warnings`, and `recommended_next_step`
- `python scripts/kit.py checkpoint --case <case-dir> --wall <name> --metric <val> [--target <t>] [--direction lower|higher] [--note <text>] [--all-passed]` — Track binding-gate progress and mechanically trigger `continue_local` / `consult_auto` / `done`
- `python scripts/kit.py run --case <case-dir> --role diverge [--blind] --with-critic [--tier <name>] [--critic-tier <name>]` — Run Stage 1 divergence + pitch-stripped Stage 2 `critic` (returns `recommended_next_step`; auto-use `ready_workers` only), or `--role critic --from-job <id>`
- `python scripts/kit.py prompt --case <case-dir> --role <diverge|critic> [--blind] [--from-job <id>]` — Neutral manual copy-paste prompt with output schema hints
- `python scripts/kit.py freeze --case <case-dir> [--check | --force]` — Seal/verify evidence SHA-256 (rejects symlinks)
