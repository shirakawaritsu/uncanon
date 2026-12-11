#!/usr/bin/env python3
"""uncanon helper CLI: environment doctor, case initializer, clean-room worker launcher,
two-stage independent critic launcher, manual prompt builder, and SHA-256 evidence freezer.

Pure Python 3 standard library. Fail-closed on privacy and schema errors.
Outputs machine-readable JSON on stdout and diagnostics on stderr.

Exit codes:
  0  Success
  2  Invalid input, missing file, or incomplete brief
  3  Privacy policy blocked external transmission (L3 or unapproved L2)
  4  Missing CLI dependency or evidence tamper/verification failure
  5  External worker execution timeout, error, or invalid schema output
"""
from __future__ import annotations

import argparse
import datetime as dt
from decimal import Decimal
import errno
import hashlib
import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SKILL_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = SKILL_DIR / "assets"
KIT_VERSION = "1.11.0"
CHECKPOINT_STATE_FILE = "checkpoint_state.json"
DEFAULT_MAX_AUTO_CONSULTS = 6
VALID_DIRECTIONS = {"lower", "higher"}
SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$")
VALID_PRIVACY = {"L1", "L2", "L3"}
PRIVACY_RANK = {"L1": 1, "L2": 2, "L3": 3}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
VALID_SCENES = {"A", "B", "C", "D"}
VALID_ROLES = {"diverge", "baseline", "critic"}
TIER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
VALID_WORKER_TYPES = {"codex_exec", "openai_compatible_api", "cli_exec"}

SECRET_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}", re.IGNORECASE),
    re.compile(r"\b(sk-[A-Za-z0-9_\-]{12,})\b"),
    re.compile(r"((?:api[_-]?key|token|secret)\s*[:=]\s*)['\"]?[A-Za-z0-9._\-]{8,}['\"]?", re.IGNORECASE),
)

CODE_FILE_LEAK_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])([A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*\.(?:rs|py|ts|tsx|js|jsx|mjs|cjs|c|cc|cpp|h|hpp|go|java|kt|swift|cs|rb|php|cu|wgsl|glsl|wasm))(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
BENIGN_DOTTED_ENV_NAMES = {
    "node.js",
    "next.js",
    "nuxt.js",
    "vue.js",
    "react.js",
    "svelte.js",
    "three.js",
    "d3.js",
    "pdf.js",
    "chart.js",
    "bun.js",
    "deno.js",
    "nw.js",
    "electron.js",
}
SCOPED_IDENT_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*::[A-Za-z_][A-Za-z0-9_]*)(?![A-Za-z0-9_])")
SNAKE_OR_CALL_IDENT_RE = re.compile(
    r"(?<![A-Za-z0-9_])([a-z][a-z0-9]*_[a-z0-9_]+(?![A-Za-z0-9_])|[A-Za-z_][A-Za-z0-9_]*\(\))"
)

REQUIRED_BRIEF_STRINGS = (
    "case_id",
    "privacy_level",
    "scene",
    "raw_request",
    "clean_problem_statement",
    "goal",
    "specified_how",
    "target_environment",
)

ALLOWED_INIT_STDIN_KEYS = {
    "slug",
    "title",
    "raw_request",
    "clean_problem",
    "clean_problem_statement",
    "goal",
    "specified_how",
    "target_env",
    "target_environment",
    "constraints",
    "known_constraints",
    "shift_constraint",
    "operational_constraint_to_shift",
    "privacy",
    "privacy_level",
    "scene",
    "target_repo",
    "anomalies",
    "observed_anomalies",
}


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_stamp() -> str:
    now = dt.datetime.now(dt.timezone.utc)
    return f"{now.strftime('%Y%m%dT%H%M%SZ')}_{now.microsecond // 1000:03d}_{os.getpid()}"


def _redact_secrets(text: str) -> str:
    out = text
    out = SECRET_PATTERNS[0].sub(r"\1[REDACTED]", out)
    out = SECRET_PATTERNS[1].sub("[REDACTED_KEY]", out)
    out = SECRET_PATTERNS[2].sub(r"\1[REDACTED]", out)
    return out


def _emit(payload: dict[str, Any], exit_code: int = 0) -> int:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    sys.stdout.flush()
    return exit_code


def _warn(msg: str) -> None:
    sys.stderr.write(f"[uncanon] warning: {msg}\n")
    sys.stderr.flush()


def _err(code: str, message: str, next_step: str, exit_code: int = 2) -> int:
    return _emit(
        {
            "ok": False,
            "error_code": code,
            "message": message,
            "next_step": next_step,
        },
        exit_code=exit_code,
    )


def _is_windowsapps_python() -> bool:
    exe = str(Path(sys.executable)).lower().replace("/", "\\")
    return "windowsapps" in exe


def _merge_config(base_cfg: dict[str, Any], user_cfg: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base_cfg)
    base_workers = dict(base_cfg.get("workers", {}))
    merged.update(user_cfg)
    if isinstance(user_cfg.get("workers"), dict):
        for tier_name, tier_val in user_cfg["workers"].items():
            base_tier = base_workers.get(tier_name)
            if (
                isinstance(tier_val, dict)
                and isinstance(base_tier, dict)
                and (not tier_val.get("type") or tier_val.get("type") == base_tier.get("type"))
            ):
                tier_merged = dict(base_tier)
                tier_merged.update(tier_val)
                base_workers[tier_name] = tier_merged
            else:
                base_workers[tier_name] = tier_val
        merged["workers"] = base_workers
    return merged


def _validate_top_level_config_fields(cfg: dict[str, Any], source_path: Path) -> dict[str, Any]:
    auto_w = cfg.get("auto_workers")
    if auto_w is not None:
        if not isinstance(auto_w, list) or not all(
            isinstance(x, str) and bool(TIER_RE.match(x.strip())) for x in auto_w
        ):
            raise ValueError(
                f"Invalid 'auto_workers' in {source_path}: must be a JSON array of valid worker tier names (or null/omitted)."
            )
    max_consults = cfg.get("max_auto_consults_per_case")
    if max_consults is not None:
        if isinstance(max_consults, bool) or not isinstance(max_consults, int) or max_consults < 0:
            raise ValueError(
                f"Invalid 'max_auto_consults_per_case' in {source_path}: must be a non-negative integer (or null/omitted)."
            )
    return cfg


def _resolve_config() -> tuple[dict[str, Any], Path, bool]:
    """Resolve configuration fail-closed if UNCANON_CONFIG is explicitly set."""
    default_cfg_path = ASSETS_DIR / "config.example.json"
    base_cfg = json.loads(default_cfg_path.read_text(encoding="utf-8"))

    env_path = os.environ.get("UNCANON_CONFIG", "").strip()
    if env_path:
        p = Path(env_path).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"UNCANON_CONFIG points to missing file: {p}")
        user_cfg = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(user_cfg, dict):
            raise ValueError(f"Config must be a JSON object: {p}")
        return _validate_top_level_config_fields(_merge_config(base_cfg, user_cfg), p), p, True

    candidates = [
        SKILL_DIR.parent.parent / "config.local.json",
        Path.home() / ".config" / "uncanon" / "config.local.json",
        Path.home() / "Documents" / "uncanon" / "config.local.json",
    ]
    for c in candidates:
        try:
            if c.is_file():
                user_cfg = json.loads(c.read_text(encoding="utf-8"))
                if not isinstance(user_cfg, dict):
                    raise ValueError(f"Config must be a JSON object: {c}")
                resolved_c = c.resolve()
                return _validate_top_level_config_fields(_merge_config(base_cfg, user_cfg), resolved_c), resolved_c, True
        except OSError as exc:
            raise RuntimeError(f"Failed reading config {c}: {exc}") from exc

    return _validate_top_level_config_fields(base_cfg, default_cfg_path.resolve()), default_cfg_path.resolve(), False


def _discover_domain_notes(cfg: dict[str, Any]) -> list[str]:
    cases_root = Path(cfg["cases_root"]).expanduser().resolve()
    domains_dir = cases_root.parent / "domains"
    if not domains_dir.is_dir():
        return []
    return sorted(str(p.resolve()) for p in domains_dir.glob("*.md") if p.is_file())


def _validate_brief_and_gate(
    brief_path: Path, cfg: dict[str, Any], require_external_send: bool
) -> dict[str, Any]:
    """Strictly validate brief.json and enforce fail-closed L1/L2/L3 privacy gating."""
    if not brief_path.is_file():
        raise ValueError(f"Missing brief.json at {brief_path}")

    raw = json.loads(brief_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("brief.json root must be a JSON object.")

    for key in REQUIRED_BRIEF_STRINGS:
        val = raw.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"brief.json missing or empty required string field: '{key}'")

    privacy = raw["privacy_level"]
    if privacy not in VALID_PRIVACY:
        raise PermissionError(
            f"Unknown privacy_level '{privacy}' (must be L1, L2, or L3). Blocking fail-closed."
        )

    if raw["scene"] not in VALID_SCENES:
        raise ValueError(f"Invalid scene '{raw['scene']}' (must be A, B, C, or D).")

    kc = raw.get("known_constraints")
    if not isinstance(kc, list) or not all(isinstance(x, str) for x in kc):
        raise ValueError("brief.json 'known_constraints' must be an array of strings.")

    if "operational_constraint_to_shift" not in raw:
        raise ValueError("brief.json missing required field: 'operational_constraint_to_shift' (must be string or null).")
    op_shift = raw.get("operational_constraint_to_shift")
    if op_shift is not None and not isinstance(op_shift, str):
        raise ValueError("brief.json 'operational_constraint_to_shift' must be string or null.")

    anom = raw.get("observed_anomalies", [])
    if not isinstance(anom, list) or not all(isinstance(x, str) for x in anom):
        raise ValueError("brief.json 'observed_anomalies' must be an array of strings.")
    clean_anom = [x.strip() for x in anom if x.strip()]

    if require_external_send:
        if privacy == "L3":
            raise PermissionError(
                "Privacy level is L3 (strictly confidential). External worker transmission is mechanically blocked."
            )
        if privacy == "L2" and cfg.get("allow_l2_external_workers") is not True:
            raise PermissionError(
                "Privacy level is L2, and 'allow_l2_external_workers' is not enabled in config.local.json. Blocking fail-closed."
            )

    res: dict[str, Any] = {
        "case_id": raw["case_id"].strip(),
        "privacy_level": privacy,
        "scene": raw["scene"],
        "raw_request": raw["raw_request"],
        "clean_problem_statement": raw["clean_problem_statement"].strip(),
        "goal": raw["goal"].strip(),
        "specified_how": raw["specified_how"].strip(),
        "target_environment": raw["target_environment"].strip(),
        "known_constraints": kc,
        "operational_constraint_to_shift": op_shift,
    }
    if clean_anom:
        res["observed_anomalies"] = clean_anom
    return res


def _assert_brief_complete(clean_brief: dict[str, Any]) -> str | None:
    for key in ("clean_problem_statement", "goal", "specified_how"):
        if str(clean_brief[key]).startswith("TODO:"):
            return f"brief.json still contains 'TODO:' placeholder in '{key}'."
    return None


def _extract_stripped_proposals(case_dir: Path, from_job: str) -> tuple[list[dict[str, str]], bool]:
    """Strip sales pitches/confidence from a completed prior job's result.json."""
    if not from_job:
        return [], False
    if "/" in from_job or "\\" in from_job or ".." in from_job:
        raise ValueError(f"Invalid job identifier: {from_job}")
    job_dir = case_dir / "jobs" / from_job
    meta_path = job_dir / "meta.json"
    if not meta_path.is_file():
        raise ValueError(f"Prior job meta.json not found at {meta_path}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if not isinstance(meta, dict) or meta.get("ok") is not True or meta.get("status") != "completed":
        raise ValueError(f"Prior job '{from_job}' did not complete cleanly (status={meta.get('status') if isinstance(meta, dict) else 'invalid'}).")

    res_path = job_dir / "result.json"
    if not res_path.is_file():
        raise ValueError(f"Prior job result.json not found at {res_path}")

    data = json.loads(res_path.read_text(encoding="utf-8"))
    stripped: list[dict[str, str]] = []
    b0 = data.get("baseline_zero")
    if isinstance(b0, dict) and b0.get("mechanism"):
        stripped.append(
            {
                "label": "baseline_zero",
                "mechanism_only": str(b0["mechanism"]),
            }
        )
    for idx, cand in enumerate(data.get("candidates", []), start=1):
        if isinstance(cand, dict) and cand.get("mechanism"):
            stripped.append(
                {
                    "label": f"candidate_{idx}_{cand.get('kind', 'unknown')}",
                    "shifted_constraint": str(cand.get("shifted_premise_or_constraint", "")),
                    "mechanism_only": str(cand["mechanism"]),
                }
            )
    if not stripped:
        raise ValueError(f"No mechanisms found to critique in {res_path}")
    return stripped, bool(meta.get("blind", False))


def _infer_response_language(raw_request: str, clean_problem: str) -> str:
    jp_re = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff]")
    if jp_re.search(raw_request) or jp_re.search(clean_problem):
        return "Japanese"
    return "the same language as clean_problem_statement"


def _prepare_worker_brief(
    clean_brief: dict[str, Any], role: str, blind: bool
) -> tuple[dict[str, Any], str]:
    """Return payload for worker input/prompt; strip raw_request, specified_how & case_id when blind=True."""
    lang = _infer_response_language(
        str(clean_brief.get("raw_request", "")),
        str(clean_brief.get("clean_problem_statement", "")),
    )
    anomalies = [str(x).strip() for x in clean_brief.get("observed_anomalies", []) if str(x).strip()]
    if not blind:
        out = dict(clean_brief)
        if not anomalies:
            out.pop("observed_anomalies", None)
        return out, lang
    if role == "baseline":
        _warn("--blind is intended for 'diverge'/'critic'; stripping raw_request/specified_how for role 'baseline' as requested.")
    stripped_brief: dict[str, Any] = {
        "case_id": "blind-session",
        "privacy_level": clean_brief["privacy_level"],
        "scene": clean_brief["scene"],
        "blind_mode": True,
        "response_language": lang,
        "clean_problem_statement": clean_brief["clean_problem_statement"],
        "goal": clean_brief["goal"],
        "target_environment": clean_brief["target_environment"],
        "known_constraints": clean_brief["known_constraints"],
        "operational_constraint_to_shift": clean_brief["operational_constraint_to_shift"],
    }
    if anomalies:
        stripped_brief["observed_anomalies"] = anomalies
    return stripped_brief, lang


def _manual_output_format_block(role: str) -> str:
    if role == "critic":
        return (
            "\nOutput Format (return valid JSON matching this structure, or clearly labeled sections with all fields):\n"
            "{\n"
            '  "role": "critic",\n'
            '  "summary": "<concise verdict>",\n'
            '  "baseline_zero": null | {"mechanism": "...", "why_strong": "...", "expected_break_point": "..."},\n'
            '  "candidates": [],\n'
            '  "adversarial_pair_test": {\n'
            '    "ruler_sanity_check": "...",\n'
            '    "case_breaking_baseline_zero": "...",\n'
            '    "case_breaking_candidate": "...",\n'
            '    "cheapest_procedure": "..."\n'
            "  },\n"
            '  "critic_findings": [\n'
            '    {"failure_condition": "...", "real_world_evidence_or_needs_measurement": "...", "cheapest_verification": "..."}\n'
            "  ],\n"
            '  "open_unknowns": ["..."]\n'
            "}\n"
        )
    return (
        "\nOutput Format (return valid JSON matching this structure, or clearly labeled sections with all fields):\n"
        "{\n"
        f'  "role": "{role}",\n'
        '  "summary": "<concise summary>",\n'
        '  "baseline_zero": {"mechanism": "...", "why_strong": "...", "expected_break_point": "..."},\n'
        '  "candidates": [\n'
        '    {"kind": "off_frame | in_frame", "shifted_premise_or_constraint": "...", "mechanism": "...", "distinct_prediction": "...", "failure_condition": "..."}\n'
        "  ],\n"
        '  "adversarial_pair_test": {\n'
        '    "ruler_sanity_check": "...",\n'
        '    "case_breaking_baseline_zero": "...",\n'
        '    "case_breaking_candidate": "...",\n'
        '    "cheapest_procedure": "..."\n'
        "  },\n"
        '  "critic_findings": [],\n'
        '  "open_unknowns": ["..."]\n'
        "}\n"
    )


def _build_worker_prompt(
    worker_brief: dict[str, Any],
    role: str,
    stripped_proposals: list[dict[str, str]] | None = None,
    blind: bool = False,
    response_language: str = "the same language as raw_request",
    manual_format: bool = False,
) -> str:
    no_shell_rule = (
        "All required information is already embedded in this prompt. "
        "Do NOT run shell commands or search external/parent directories; answer directly.\n"
    )
    if blind:
        header = (
            "You are an independent R&D worker operating in a strictly BLIND isolated clean room.\n"
            "`raw_request` and `specified_how` were intentionally stripped to block anchoring on existing OSS/methods.\n"
            + no_shell_rule
            + "Do NOT assume any undisclosed software architecture, OSS name, or library names.\n"
            f"Write all descriptive text in {response_language}.\n"
            "Do NOT treat your own confidence as evidence; respect physical/information lower bounds.\n\n"
            "In mechanism descriptions use plain terms without file names, function calls or internal identifiers.\n"
            f"Blind Clean Brief JSON:\n{json.dumps(worker_brief, ensure_ascii=False, indent=2)}\n\n"
        )
    else:
        header = (
            "You are an independent R&D worker operating in an isolated clean room.\n"
            + no_shell_rule
            + "Do NOT assume any undisclosed software architecture or library names.\n"
            f"Write all descriptive text in {response_language}.\n"
            "Do NOT treat your own confidence as evidence; respect physical/information lower bounds.\n\n"
            f"Clean Brief JSON:\n{json.dumps(worker_brief, ensure_ascii=False, indent=2)}\n\n"
        )
    if role == "diverge":
        no_spec_how = blind or ("指定なし" in str(worker_brief.get("specified_how", ""))) or (
            str(worker_brief.get("specified_how", "")).strip().lower() in ("none", "none specified")
        )
        anomalies = worker_brief.get("observed_anomalies") or []
        round2_block = (
            "ROUND-2 ANOMALY EXPLOITATION MODE: Real-world tests already produced unexpected observations in 'observed_anomalies'. "
            "Discard contradicted round-1 paper assumptions; design Candidate 2 (`off_frame`) to directly exploit an observed anomaly "
            "as a primary signal/mechanism (or eliminate the measured real-world bottleneck), and focus tests on verifying the anomaly exploit.\n"
            if anomalies
            else ""
        )
        in_frame_step = (
            "2. Generate Candidate 1 (`in_frame`) SECOND: keep existing I/O boundaries intact and propose a strong alternative mechanism "
            "whose assumption and failure mode differ clearly from Candidate 2. Merge ideas sharing the same assumption and failure mode.\n"
            if no_spec_how
            else "2. Generate Candidate 1 (`in_frame`) SECOND: keep existing I/O and system boundaries intact while replacing the internal mechanism. "
            "Preserve `specified_how` ONLY if it is a hard external constraint; if `specified_how` itself causes the bottleneck or XY failure, "
            "drop it instead of patching a broken method, and keep Candidate 1's assumption and failure mode distinct from Candidate 2.\n"
        )
        task = (
            "ROLE: diverge (Independent Off-Frame & In-Frame Mechanism Generator).\n"
            + round2_block
            + "1. Generate Candidate 2 (`off_frame`) FIRST: identify the single dominant cost/error term `X` implied by the problem "
            "(label `[仮説X]` if unmeasured), then keep `goal` and `known_constraints` while enforcing `X = 0` or `operational_constraint_to_shift` "
            "(e.g., zero extra frame wait, zero per-item open, no pre-calibration, unprivileged user only). "
            "When domain-standard mechanisms hit a structural ceiling, optionally use Isomorphic Transfer (map onto a distant field "
            "such as measurement physics, comms/coding, control, compilers, or DB—and if used, state which implicit source assumption "
            "breaks first in the target environment). Do NOT claim post-hoc recovery of destroyed/saturated information.\n"
            + in_frame_step
            + "Keep an additional alternative only if a distinct observation would favor it. Do not pad the list.\n"
            + "3. Construct a ruthless cheap `baseline_zero` LAST to test whether your candidates are actually needed, "
            "while noting separately if an immature candidate bypasses `baseline_zero`'s structural/asymptotic ceiling.\n"
            "4. Propose `adversarial_pair_test` as a Differential Test: include a ruler & net-budget sanity check "
            "(accounting for fixed runtime/OS/idle base overhead and per-event throughput against the whole-process/device budget), "
            "one observed failure—or concrete "
            "`[予測 / Predicted]` input—breaking `baseline_zero`, and one concrete input where `baseline_zero` and your candidate "
            "predict OPPOSITE outcomes (or where real-world mud breaks your candidate). Keep each test field concise (1-2 sentences); "
            "deep counterexample expansion belongs to the downstream critic.\n"
            "Set `critic_findings` to an empty array `[]`."
        )
    elif role == "baseline":
        task = (
            "ROLE: baseline (Strongest Baseline 0 & Differential Test Designer).\n"
            "1. Design the strongest, cheapest `baseline_zero` (including config tweak, workflow/placement change, or standard OS/stdlib primitive) that could defeat complex new mechanisms.\n"
            "2. Add at most one `in_frame` reference candidate if helpful, or leave `candidates` empty.\n"
            "3. Design `adversarial_pair_test` with a ruler sanity check and the minimal differential test separating `baseline_zero` from any alternative.\n"
            "Set `critic_findings` to an empty array `[]`."
        )
    else:
        proposals_block = ""
        if stripped_proposals:
            proposals_block = (
                "Mechanisms Under Falsification (sales pitches stripped for neutrality):\n"
                f"{json.dumps(stripped_proposals, ensure_ascii=False, indent=2)}\n\n"
            )
        task = (
            proposals_block
            + "ROLE: critic (Independent Falsifier & Differential Test Designer — NO unquantified veto power).\n"
            "Actively try to falsify the proposed mechanism(s) under real everyday target-environment conditions "
            "(unprivileged permissions, runtime/OS/idle base overhead & per-event throughput vs. total budget, skew/burst/state bloat, thermal/jitter/setup drop-off).\n"
            "1. Populate `critic_findings` strictly with triplets: (a) exact `failure_condition`, "
            "(b) `real_world_evidence_or_needs_measurement` (never fabricate occurrences—write '要測定 / Needs Measurement' if unmeasured), "
            "and (c) `cheapest_verification`. "
            "Explicitly audit (i) unused slack or tolerance in the acceptance criteria (e.g., percentile tails or error budgets none of the proposals exploit), "
            "and (ii) physical or information-theoretic lower bounds blocking the stated target; report concrete findings with cheapest verification.\n"
            "2. Populate `adversarial_pair_test` with a concrete Difference-Exposing Input where `baseline_zero` and the candidate diverge sharply.\n"
            "Leave `candidates` empty `[]` and set `baseline_zero` only if a stronger trivial baseline was overlooked (else null)."
        )
    suffix = _manual_output_format_block(role) if manual_format else ""
    return header + task + "\n" + suffix


def _kill_process_tree(pid: int) -> None:
    """Force-kill a process and all its descendants (crucial for Windows .cmd wrappers)."""
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                timeout=10,
            )
        except Exception:
            pass
    else:
        import signal

        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except Exception:
            pass


def _run_subprocess_tree_safe(
    cli_args: list[str],
    prompt_text: str,
    timeout_sec: int,
    cwd: str | None = None,
) -> tuple[int, str, str, bool]:
    """Run non-interactive CLI safely without leaving orphan .cmd children or pipe deadlocks."""
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if cwd:
        popen_kwargs["cwd"] = cwd
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(cli_args, **popen_kwargs)
    try:
        out, err = proc.communicate(input=prompt_text, timeout=timeout_sec)
        return proc.returncode, out or "", err or "", False
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc.pid)
        try:
            proc.kill()
        except Exception:
            pass
        try:
            out, err = proc.communicate(timeout=5)
        except Exception:
            out, err = "", ""
        return -9, out or "", err or "", True


def _strip_jsonc_comments(text: str) -> str:
    """Remove // and /* */ comments outside JSON strings (lightweight stdlib helper)."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in ("\r", "\n"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _inspect_harness_mcps(
    deps: dict[str, Any], home: Path, ignored: set[str]
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Inspect MCP server names only (never secrets/URLs) across detected harnesses."""
    integrations = deps.get("harness_integrations", {})
    rec_mcps = deps.get("recommended_mcps", [])
    mcp_summary: dict[str, Any] = {}
    mcp_recs: list[dict[str, str]] = []

    def _expand(p: str) -> Path:
        return Path(p.replace("~", str(home))).expanduser()

    def _collect_antigravity(hcfg: dict[str, Any]) -> tuple[bool, list[str], bool]:
        cfg_file = _expand(hcfg.get("mcp_config", "~/.gemini/config/mcp_config.json"))
        plugins_dir = _expand(hcfg.get("plugins_dir", "~/.gemini/config/plugins"))
        detected = cfg_file.is_file() or plugins_dir.is_dir() or (home / ".gemini").is_dir()
        names: set[str] = set()
        parse_err = False
        if cfg_file.is_file():
            try:
                raw_txt = cfg_file.read_text(encoding="utf-8-sig").strip()
                if raw_txt:
                    data = json.loads(raw_txt)
                    servers = data.get("mcpServers", {})
                    if isinstance(servers, dict):
                        names.update(str(k) for k in servers.keys())
            except Exception:
                parse_err = True
        if plugins_dir.is_dir():
            try:
                for pdir in plugins_dir.iterdir():
                    if not pdir.is_dir():
                        continue
                    names.add(pdir.name)
                    for mf_name in (".mcp.json", "mcp.json", "mcp_config.json", "plugin.json"):
                        mf = pdir / mf_name
                        if mf.is_file():
                            try:
                                mdata = json.loads(mf.read_text(encoding="utf-8"))
                                for key in ("mcpServers", "servers"):
                                    sub = mdata.get(key)
                                    if isinstance(sub, dict):
                                        names.update(str(k) for k in sub.keys())
                            except Exception:
                                pass
            except OSError:
                pass
        mcp_cache_dir = home / ".gemini" / "antigravity" / "mcp"
        if mcp_cache_dir.is_dir():
            try:
                for mdir in mcp_cache_dir.iterdir():
                    if mdir.is_dir():
                        names.add(mdir.name)
            except OSError:
                pass
        return detected, sorted(names), parse_err

    def _collect_codex(hcfg: dict[str, Any]) -> tuple[bool, list[str], bool]:
        cfg_file = _expand(hcfg.get("mcp_config", "~/.codex/config.toml"))
        detected = cfg_file.is_file() or (home / ".codex").is_dir()
        names: set[str] = set()
        parse_err = False
        if cfg_file.is_file():
            try:
                import tomllib  # type: ignore

                data = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
                servers = data.get("mcp_servers", {})
                if isinstance(servers, dict):
                    names.update(str(k) for k in servers.keys())
            except Exception:
                try:
                    raw = cfg_file.read_text(encoding="utf-8", errors="replace")
                    for m in re.finditer(r"^\s*\[mcp_servers\.([A-Za-z0-9_.\-]+)\]", raw, re.MULTILINE):
                        names.add(m.group(1).split(".")[0])
                except Exception:
                    parse_err = True
        return detected, sorted(names), parse_err

    def _collect_claude(hcfg: dict[str, Any]) -> tuple[bool, list[str], bool]:
        cfg_file = _expand(hcfg.get("mcp_config", "~/.claude.json"))
        detected = cfg_file.is_file() or (home / ".claude").is_dir()
        names: set[str] = set()
        parse_err = False
        if cfg_file.is_file():
            try:
                raw_txt = cfg_file.read_text(encoding="utf-8-sig").strip()
                if raw_txt:
                    data = json.loads(raw_txt)
                    servers = data.get("mcpServers", {})
                    if isinstance(servers, dict):
                        names.update(str(k) for k in servers.keys())
            except Exception:
                parse_err = True
        return detected, sorted(names), parse_err

    def _collect_opencode(hcfg: dict[str, Any]) -> tuple[bool, list[str], bool]:
        cfg_file = _expand(hcfg.get("mcp_config", "~/.config/opencode/opencode.jsonc"))
        detected = cfg_file.is_file() or (home / ".config" / "opencode").is_dir()
        names: set[str] = set()
        parse_err = False
        if cfg_file.is_file():
            try:
                raw_txt = cfg_file.read_text(encoding="utf-8-sig").strip()
                if raw_txt:
                    cleaned = _strip_jsonc_comments(raw_txt)
                    cleaned = re.sub(r",\s*([}\]])", r"\1", cleaned)
                    data = json.loads(cleaned)
                    mcp_obj = data.get("mcp", {})
                    if isinstance(mcp_obj, dict):
                        servers = mcp_obj.get("servers")
                        if isinstance(servers, dict):
                            names.update(str(k) for k in servers.keys())
                        else:
                            names.update(str(k) for k in mcp_obj.keys())
            except Exception:
                parse_err = True
        return detected, sorted(names), parse_err

    collectors = {
        "antigravity": _collect_antigravity,
        "codex": _collect_codex,
        "claude-code": _collect_claude,
        "opencode": _collect_opencode,
    }

    for hname, fn in collectors.items():
        hcfg = integrations.get(hname, {})
        detected, server_names, parse_err = fn(hcfg)
        lower_names = [s.lower() for s in server_names]
        rec_status: dict[str, bool] = {}
        for rmcp in rec_mcps:
            mid = rmcp["id"]
            kws = [k.lower() for k in rmcp.get("match_keywords", [mid])]
            present = any(any(kw in sn for kw in kws) for sn in lower_names)
            rec_status[mid] = present
            rec_key = f"mcp:{hname}:{mid}"
            if detected and not present and rec_key not in ignored and mid not in ignored:
                hint = hcfg.get("mcp_install_hints", {}).get(
                    mid, f"Register MCP '{mid}' ({rmcp.get('url', '')}) in {hname}."
                )
                mcp_recs.append(
                    {
                        "id": rec_key,
                        "message": f"Harness '{hname}' is detected, but recommended MCP '{mid}' ({rmcp['purpose']}) was not found.",
                        "action": hint,
                        "fallback": rmcp.get("fallback", "Built-in web search."),
                    }
                )
        mcp_summary[hname] = {
            "harness_detected": detected,
            "mcp_server_count": len(server_names),
            "recommended_mcps": rec_status,
            "parse_warning": parse_err,
        }

    return mcp_summary, mcp_recs


def cmd_doctor(args: argparse.Namespace) -> int:
    try:
        cfg, cfg_path, has_local_cfg = _resolve_config()
    except Exception as exc:
        return _err("CONFIG_ERROR", str(exc), "Fix JSON syntax in config.local.json.", 2)

    deps = json.loads((ASSETS_DIR / "dependencies.json").read_text(encoding="utf-8"))
    ignored = set(cfg.get("ignored_doctor_recommendations", []))

    py_alias = _is_windowsapps_python()
    if py_alias:
        _warn("Running under WindowsApps Python alias; CLI OAuth tokens under AppData may be invisible.")

    cli_status: dict[str, Any] = {}
    recommendations: list[dict[str, str]] = []
    workers_cfg = cfg.get("workers", {}) if isinstance(cfg.get("workers"), dict) else {}
    configured_worker_types = {
        str(v.get("type", "")) for v in workers_cfg.values() if isinstance(v, dict)
    }

    for item in deps.get("optional_clis", []):
        cid = item["id"]
        resolved = shutil.which(item["command"])
        cli_status[cid] = {
            "installed": resolved is not None,
            "path": resolved,
            "purpose": item["purpose"],
        }
        only_type = item.get("only_recommend_if_worker_type")
        should_recommend = (not only_type) or (only_type in configured_worker_types)
        if resolved is None and cid not in ignored and should_recommend:
            recommendations.append(
                {
                    "id": cid,
                    "message": f"Optional CLI '{cid}' not found ({item['purpose']}).",
                    "action": item["install_hint"],
                    "fallback": item["fallback"],
                }
            )

    raw_auto_cfg = cfg.get("auto_workers")
    auto_filter_set = (
        {str(x).strip() for x in raw_auto_cfg}
        if isinstance(raw_auto_cfg, list)
        else None
    )
    configured_workers: dict[str, Any] = {}
    for tier_name, raw_wcfg in workers_cfg.items():
        if not isinstance(raw_wcfg, dict):
            configured_workers[str(tier_name)] = {"ready": False, "issue": "WORKER_INVALID"}
            continue
        _, _, werr = _validate_worker_config(cfg, str(tier_name))
        raw_note = raw_wcfg.get("note")
        note_val = raw_note.strip() if isinstance(raw_note, str) and raw_note.strip() else None
        max_priv_val = str(raw_wcfg.get("max_privacy") or "L2").strip()
        configured_workers[str(tier_name)] = {
            "type": raw_wcfg.get("type"),
            "model": raw_wcfg.get("model") or raw_wcfg.get("command") or None,
            "ready": werr is None,
            "auto_allowed": (str(tier_name) in auto_filter_set) if auto_filter_set is not None else True,
            "max_privacy": max_priv_val if max_priv_val in VALID_PRIVACY else "INVALID",
            "note": note_val,
            "issue": werr[1].get("error_code") if werr is not None else None,
        }

    home = Path.home()
    shared_skill = home / ".agents" / "skills" / "uncanon" / "SKILL.md"
    claude_skill = home / ".claude" / "skills" / "uncanon" / "SKILL.md"
    gemini_dir = home / ".gemini"
    agy_skills_json = gemini_dir / "config" / "skills.json"
    agy_sci_plugin = gemini_dir / "config" / "plugins" / "scientific-literature"

    agy_linked = False
    if agy_skills_json.is_file():
        try:
            sj = json.loads(agy_skills_json.read_text(encoding="utf-8"))
            for ent in sj.get("entries", []):
                p = str(ent.get("path", "")).replace("\\", "/").rstrip("/")
                excl = ent.get("exclude", [])
                if p.endswith("/.agents/skills") and "uncanon" not in excl:
                    agy_linked = True
        except Exception:
            agy_linked = False

    if not shared_skill.is_file() and "shared_skill" not in ignored:
        recommendations.append(
            {
                "id": "shared_skill",
                "message": "Skill is not yet placed in ~/.agents/skills/uncanon.",
                "action": f"Copy '{SKILL_DIR}' to '{home / '.agents' / 'skills' / 'uncanon'}' (or use npx skills / gh skill).",
                "fallback": "Usable only inside this repository workspace.",
            }
        )

    if (home / ".claude").is_dir() and not claude_skill.is_file() and "claude_sync" not in ignored:
        recommendations.append(
            {
                "id": "claude_sync",
                "message": "Claude Code personal skills folder exists, but 'uncanon' is not installed there yet.",
                "action": f"Copy '{SKILL_DIR}' to '{home / '.claude' / 'skills' / 'uncanon'}' (or install via npx skills / gh skill).",
                "fallback": "Available in Antigravity / Codex / OpenCode / dsh via ~/.agents/skills.",
            }
        )

    mcp_summary, mcp_recs = _inspect_harness_mcps(deps, home, ignored)
    recommendations.extend(mcp_recs)

    harnesses_info: dict[str, Any] = {
        "shared_agents_skill_installed": shared_skill.is_file(),
        "claude_code_skill_installed": claude_skill.is_file(),
    }
    if gemini_dir.is_dir():
        harnesses_info["antigravity_skills_json_active"] = agy_linked
        harnesses_info["antigravity_scientific_literature_plugin"] = agy_sci_plugin.is_dir()

    report = {
        "ok": True,
        "checked_at": _utc_now(),
        "python": {
            "executable": sys.executable,
            "version": sys.version.split()[0],
            "windowsapps_alias_warning": py_alias,
        },
        "config": {
            "path": str(cfg_path),
            "has_local_config": has_local_cfg,
            "cases_root": str(Path(cfg["cases_root"]).expanduser()),
            "default_privacy": cfg.get("default_privacy"),
            "allow_l2_external_workers": cfg.get("allow_l2_external_workers"),
            "auto_workers": cfg.get("auto_workers"),
        },
        "configured_workers": configured_workers,
        "available_domain_notes": _discover_domain_notes(cfg),
        "clis": cli_status,
        "harnesses": harnesses_info,
        "harness_mcps": mcp_summary,
        "harness_mcps_note": "Static local config/presence inspection only; live OAuth/network connectivity is not tested.",
        "recommendations": recommendations,
    }
    return _emit(report, 0)


def _render_brief_section(brief: dict[str, Any], target_repo: str = "", created_date: str = "") -> str:
    created = created_date or dt.datetime.now().strftime("%Y-%m-%d")
    privacy = brief["privacy_level"]
    scene = brief["scene"]
    repo_line = target_repo.strip() if target_repo.strip() else "(なし)"
    constraints = brief.get("known_constraints") or []
    constraints_str = " / ".join(constraints) if constraints else "(なし)"
    op_shift = brief.get("operational_constraint_to_shift") or "(未指定)"
    anomalies = [str(x).strip() for x in brief.get("observed_anomalies", []) if str(x).strip()]
    anomaly_line = f"- **[実測アノマリー（Round 2 入力）]**: {' / '.join(anomalies)}\n" if anomalies else ""
    return (
        "<!-- BRIEF_START -->\n"
        f"- **Created**: {created}\n"
        f"- **Privacy**: {privacy}\n"
        f"- **Scene**: {scene}\n"
        f"- **Target Repo**: {repo_line}\n"
        f"- **Target Env**: {brief['target_environment']}\n\n"
        "## 1. 依頼原文と問題定義（翻訳・要約せず原文を残す）\n\n"
        f"> Original: 「{brief['raw_request']}」\n\n"
        f"- **[達成したい結果（Goal）]**: {brief['goal']}\n"
        f"- **[指定された手段（疑える How）]**: {brief['specified_how']}\n"
        f"- **[既知の制約]**: {constraints_str}\n"
        f"- **[ずらす操作上の制約]**: {op_shift}\n"
        + anomaly_line
        + "\n### 実装語を抜いた問題定義（クリーンルーム用）\n"
        f"> {brief['clean_problem_statement']}\n"
        "<!-- BRIEF_END -->"
    )


def _append_case_log(case_dir: Path, block: str) -> None:
    case_md_path = case_dir / "case.md"
    if case_md_path.is_symlink() or not case_md_path.is_file():
        return
    try:
        existing = case_md_path.read_text(encoding="utf-8")
        sep = "\n" if existing.endswith("\n") else "\n\n"
        case_md_path.write_text(existing + sep + block.strip() + "\n", encoding="utf-8", newline="\n")
    except OSError as exc:
        _warn(f"Failed appending auto log to {case_md_path}: {exc}")


def _update_case_md_brief(case_md_path: Path, brief: dict[str, Any], new_target_repo: str = "") -> None:
    if case_md_path.is_symlink() or not case_md_path.is_file():
        return
    text = case_md_path.read_text(encoding="utf-8")
    start_tag, end_tag = "<!-- BRIEF_START -->", "<!-- BRIEF_END -->"
    s_idx = text.find(start_tag)
    e_idx = text.find(end_tag)
    if s_idx == -1 or e_idx == -1 or e_idx < s_idx:
        return
    old_block = text[s_idx:e_idx]
    m_date = re.search(r"^- \*\*Created\*\*:\s*(\S+)", old_block, re.MULTILINE)
    created_date = m_date.group(1) if m_date else ""
    repo_val = new_target_repo.strip()
    if not repo_val:
        m_repo = re.search(r"^- \*\*Target Repo\*\*:\s*(.+)$", old_block, re.MULTILINE)
        if m_repo:
            repo_val = m_repo.group(1).strip()
    new_block = _render_brief_section(brief, target_repo=repo_val, created_date=created_date)
    updated_text = text[:s_idx] + new_block + text[e_idx + len(end_tag):]
    case_md_path.write_text(updated_text, encoding="utf-8", newline="\n")


def _detect_blind_hygiene_warnings(
    brief: dict[str, Any], proposals: list[dict[str, str]] | None = None
) -> list[str]:
    """Non-destructively flag source filenames or code identifiers in clean-room fields."""
    warnings: list[str] = []

    def _scan_text(label: str, text: str) -> None:
        s = str(text or "").strip()
        if not s:
            return
        hits: list[str] = []
        for m in CODE_FILE_LEAK_RE.finditer(s):
            tok = m.group(1)
            if tok.lower() not in BENIGN_DOTTED_ENV_NAMES and tok not in hits:
                hits.append(tok)
        for m in SCOPED_IDENT_RE.finditer(s):
            tok = m.group(1)
            if tok not in hits:
                hits.append(tok)
        for m in SNAKE_OR_CALL_IDENT_RE.finditer(s):
            tok = m.group(1)
            # A platform name is a constraint. A source file such as
            # x86_64.cpp is still caught by the file check above.
            if tok == "x86_64":
                continue
            if tok not in hits:
                hits.append(tok)
        if hits:
            warnings.append(
                f"{label} contains implementation-like identifier(s) ({', '.join(hits[:5])}); "
                "rewrite in black-box I/O terms before running --blind."
            )

    # Only scan content that actually survives blind preparation. Generated
    # labels such as candidate_1_off_frame are not user-provided identifiers.
    for field in ("clean_problem_statement", "goal", "target_environment", "operational_constraint_to_shift"):
        _scan_text(field, brief.get(field) or "")
    for field in ("known_constraints", "observed_anomalies"):
        items = brief.get(field)
        if not isinstance(items, list):
            continue
        for idx, text in enumerate(items):
            _scan_text(f"{field}[{idx}]", text)
    for idx, proposal in enumerate(proposals or []):
        for field in ("mechanism_only", "shifted_constraint"):
            _scan_text(f"proposals[{idx}].{field}", proposal.get(field, ""))
    return warnings


def _blind_input_error(brief: dict[str, Any], proposals: list[dict[str, str]]) -> dict[str, Any] | None:
    warnings = _detect_blind_hygiene_warnings(brief, proposals)
    if not warnings:
        return None
    return {
        "ok": False,
        "error_code": "BLIND_INPUT_INVALID",
        "message": "Implementation identifiers detected in blind input.",
        "blind_hygiene_warnings": warnings,
        "next_step": "Rewrite flagged brief fields with init --update --case <dir>. "
                     "For flagged proposals, regenerate the source job in black-box terms.",
    }


def _is_verified_local_worker(raw_wcfg: dict[str, Any]) -> bool:
    """Return True only for loopback HTTP endpoints or CLI workers explicitly marked local_only=True."""
    wtype = raw_wcfg.get("type")
    if wtype == "openai_compatible_api":
        base_url = str(raw_wcfg.get("base_url") or "").strip()
        host = (urllib.parse.urlparse(base_url).hostname or "").lower()
        return host in LOOPBACK_HOSTS
    if wtype == "cli_exec":
        return raw_wcfg.get("local_only") is True
    return False


def _check_tier_privacy_gate(cfg: dict[str, Any], tier: str, case_privacy: str) -> str | None:
    """Return a fail-closed block reason if case_privacy exceeds global or per-worker privacy bounds."""
    workers = cfg.get("workers", {})
    wcfg = workers.get(tier) if isinstance(workers, dict) else None
    is_local_l3 = (
        isinstance(wcfg, dict)
        and str(wcfg.get("max_privacy") or "L2").strip() == "L3"
        and _is_verified_local_worker(wcfg)
    )
    if case_privacy == "L3" and not is_local_l3:
        return (
            f"Privacy level is L3 (strictly confidential). Worker tier '{tier}' is not a verified loopback/local L3 worker; "
            "external transmission is mechanically blocked."
        )
    if case_privacy == "L2" and cfg.get("allow_l2_external_workers") is not True and not is_local_l3:
        return (
            "Privacy level is L2, and 'allow_l2_external_workers' is not enabled in config.local.json. Blocking fail-closed."
        )
    if isinstance(wcfg, dict):
        w_max = str(wcfg.get("max_privacy") or "L2").strip()
        if w_max in PRIVACY_RANK and PRIVACY_RANK[w_max] < PRIVACY_RANK[case_privacy]:
            return (
                f"Worker tier '{tier}' has max_privacy='{w_max}', which blocks '{case_privacy}' case data. Blocking fail-closed."
            )
    return None


def _format_worker_summary(raw_wcfg: dict[str, Any]) -> str:
    base = str(raw_wcfg.get("model") or raw_wcfg.get("command") or raw_wcfg.get("type") or "ready")
    w_max = str(raw_wcfg.get("max_privacy") or "L2").strip()
    priv_tag = f"max_privacy={w_max}" if w_max != "L2" else ""
    raw_note = raw_wcfg.get("note")
    note = raw_note.strip() if isinstance(raw_note, str) and raw_note.strip() else ""
    extras = "; ".join(x for x in (priv_tag, note) if x)
    return f"{base} [{extras}]" if extras else base


def _inspect_worker_routing(
    cfg: dict[str, Any], privacy: str
) -> tuple[bool, dict[str, str], dict[str, str]]:
    """Return external/worker send permission, auto-allowed ready workers, and manual/ask-first ready workers."""
    workers_cfg = cfg.get("workers", {}) if isinstance(cfg.get("workers"), dict) else {}
    all_ready: dict[str, str] = {}
    for tier_name in sorted(str(k) for k in workers_cfg.keys()):
        raw_wcfg = workers_cfg.get(tier_name)
        if not isinstance(raw_wcfg, dict):
            continue
        _, _, werr = _validate_worker_config(cfg, tier_name)
        if werr is not None:
            continue
        if _check_tier_privacy_gate(cfg, tier_name, privacy) is not None:
            continue
        all_ready[tier_name] = _format_worker_summary(raw_wcfg)

    global_ext_ok = (privacy == "L1") or (
        privacy == "L2" and cfg.get("allow_l2_external_workers") is True
    )
    external_allowed = global_ext_ok or bool(all_ready)

    raw_auto = cfg.get("auto_workers")
    if isinstance(raw_auto, list):
        auto_set = {str(x).strip() for x in raw_auto if isinstance(x, str) and x.strip()}
        auto_ready = {k: v for k, v in all_ready.items() if k in auto_set}
        manual_or_ask = {k: v for k, v in all_ready.items() if k not in auto_set}
        return external_allowed, auto_ready, manual_or_ask
    return external_allowed, all_ready, {}


def _get_max_auto_consults(cfg: dict[str, Any]) -> int:
    raw = cfg.get("max_auto_consults_per_case")
    if raw is None:
        return DEFAULT_MAX_AUTO_CONSULTS
    return int(raw)


def _inspect_case_job_history(case_dir: Path) -> tuple[int, str | None]:
    """Safely count completed diverge jobs and return the most recent worker pair (diverge -> critic)."""
    jobs_dir = case_dir / "jobs"
    if not jobs_dir.is_dir() or jobs_dir.is_symlink():
        return 0, None
    ok_diverges: list[tuple[str, str]] = []
    critics_by_parent: dict[str, list[tuple[str, str]]] = {}
    try:
        entries = sorted(jobs_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return 0, None
    for entry in entries:
        if entry.is_symlink() or not entry.is_dir():
            continue
        meta_path = entry / "meta.json"
        if meta_path.is_symlink() or not meta_path.is_file():
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(meta, dict) or meta.get("ok") is not True or meta.get("status") != "completed":
            continue
        role = str(meta.get("role") or "")
        tier = str(meta.get("tier") or "").strip()
        jid = str(meta.get("job_id") or entry.name)
        if role == "diverge":
            ok_diverges.append((jid, tier))
        elif role == "critic":
            parent = str(meta.get("from_job") or "").strip()
            if parent:
                critics_by_parent.setdefault(parent, []).append((jid, tier))
    if not ok_diverges:
        return 0, None
    last_div_jid, last_div_tier = ok_diverges[-1]
    linked_critics = critics_by_parent.get(last_div_jid, [])
    if linked_critics:
        _, last_crit_tier = linked_critics[-1]
        pair = f"{last_div_tier} -> {last_crit_tier}" if last_div_tier and last_crit_tier else (last_div_tier or None)
    else:
        pair = last_div_tier or None
    return len(ok_diverges), pair


def _empty_checkpoint_state() -> dict[str, Any]:
    return {
        "version": 1,
        "seq": 0,
        "last_consult_seq": 0,
        "max_gap_without_consult": 0,
        "seen_keys": {},
        "walls": {},
    }


def _load_checkpoint_state(case_dir: Path) -> dict[str, Any]:
    state_path = case_dir / CHECKPOINT_STATE_FILE
    if state_path.is_symlink():
        raise ValueError(f"Symlink checkpoint state rejected: {state_path}")
    if not state_path.exists():
        return _empty_checkpoint_state()
    if not state_path.is_file():
        raise ValueError(f"Invalid checkpoint state path (not a regular file): {state_path}")
    raw = json.loads(state_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("walls"), dict):
        raise ValueError(f"Corrupt checkpoint_state.json at {state_path}: root/walls must be JSON objects.")
    seq = raw.get("seq", 0)
    last_cs = raw.get("last_consult_seq", 0)
    max_gap = raw.get("max_gap_without_consult", 0)
    seen = raw.get("seen_keys", {})
    if (
        isinstance(seq, bool) or not isinstance(seq, int) or seq < 0
        or isinstance(last_cs, bool) or not isinstance(last_cs, int) or last_cs < 0
        or isinstance(max_gap, bool) or not isinstance(max_gap, int) or max_gap < 0
        or not isinstance(seen, dict)
    ):
        raise ValueError(f"Corrupt checkpoint_state.json counters at {state_path}.")
    return {
        "version": 1,
        "seq": seq,
        "last_consult_seq": last_cs,
        "max_gap_without_consult": max_gap,
        "seen_keys": seen,
        "walls": raw["walls"],
    }


def _save_checkpoint_state(case_dir: Path, state: dict[str, Any]) -> None:
    state_path = case_dir / CHECKPOINT_STATE_FILE
    if state_path.is_symlink():
        raise ValueError(f"Symlink checkpoint state rejected: {state_path}")
    state_path.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def _reset_checkpoint_stall_after_consult(case_dir: Path) -> None:
    state_path = case_dir / CHECKPOINT_STATE_FILE
    if not state_path.exists():
        return
    try:
        state = _load_checkpoint_state(case_dir)
    except Exception as exc:
        _warn(f"Skipping checkpoint stall reset due to unreadable checkpoint_state.json: {exc}")
        return
    state["last_consult_seq"] = state["seq"]
    for wall_data in state["walls"].values():
        if isinstance(wall_data, dict):
            wall_data["stall_streak"] = 0
    try:
        _save_checkpoint_state(case_dir, state)
    except Exception as exc:
        _warn(f"Failed saving checkpoint stall reset: {exc}")


def _summarize_checkpoint_state(case_dir: Path) -> dict[str, Any] | None:
    state_path = case_dir / CHECKPOINT_STATE_FILE
    if not state_path.exists() or state_path.is_symlink():
        return None
    try:
        state = _load_checkpoint_state(case_dir)
    except Exception:
        return None
    div_rounds, last_pair = _inspect_case_job_history(case_dir)
    current_gap = max(0, int(state["seq"]) - int(state["last_consult_seq"]))
    max_gap = max(int(state["max_gap_without_consult"]), current_gap)
    return {
        "total_checkpoints": int(state["seq"]),
        "completed_diverge_rounds": div_rounds,
        "last_run_pair": last_pair,
        "max_checkpoints_without_consult": max_gap,
        "walls_tracked": sorted(str(k) for k in state["walls"].keys()),
    }


def _build_run_guidance(
    case_dir: Path,
    cfg: dict[str, Any],
    privacy: str,
    completed_rounds: int,
    last_run_pair: str | None,
) -> str:
    ext_ok, ready_w, ask_w = _inspect_worker_routing(cfg, privacy)
    max_consults = _get_max_auto_consults(cfg)
    cp_cmd = (
        f'python scripts/kit.py checkpoint --case "{case_dir}" '
        '--wall "<binding-wall>" --metric <value> --target <goal> --note "<tried-approach>"'
    )
    if completed_rounds >= max_consults:
        return (
            f"Test the single cheapest discriminating mechanism and record the binding-gate metric via `{cp_cmd}`. "
            f"Auto-consult budget reached ({completed_rounds}/{max_consults} diverge rounds); keep iterating locally while evidence progresses "
            f"without prematurely abandoning the task, or use manual `kit.py prompt` / ask the user if another cross-vendor consult is needed."
        )
    pair_hint = ""
    if len(ready_w) >= 2 and last_run_pair:
        pair_hint = f" Vary pairs/roles from last run ({last_run_pair}) using worker notes."
    ask_suffix = ""
    if ask_w:
        ask_hint = ", ".join(f"{k}={v}" for k, v in ask_w.items())
        ask_suffix = f" Never auto-run manual_or_ask_workers ({ask_hint})."
    if ext_ok and ready_w:
        workers_hint = ", ".join(f"{k}={v}" for k, v in ready_w.items())
        return (
            f"Test the single cheapest discriminating mechanism first and log each round's binding-gate metric via `{cp_cmd}` "
            "(or pass `--all-passed` when all gates pass). Keep iterating locally while the binding metric improves; "
            "if checkpoint returns `consult_auto` (2-round stagnation on the same wall) or a mechanism is rejected before trying a new one, "
            f'record eliminated approaches + measured metrics via `kit.py init --update --case "{case_dir}"` (zero code identifiers) and re-run '
            f"`kit.py run --case \"{case_dir}\" --role diverge --blind --with-critic` within user authorization using ONLY ready_workers ({workers_hint})."
            f"{pair_hint}{ask_suffix}"
        )
    return (
        f"Test the single cheapest discriminating mechanism first and log each round's binding-gate metric via `{cp_cmd}` "
        "(or pass `--all-passed` when all gates pass). Follow the action returned by `checkpoint`."
    )


def _build_init_guidance(
    case_dir: Path,
    brief: dict[str, Any],
    external_allowed: bool,
    ready_workers: dict[str, str],
    manual_or_ask_workers: dict[str, str],
    hygiene_warnings: list[str],
) -> str:
    privacy = str(brief.get("privacy_level") or "L2")
    raw_anom = brief.get("observed_anomalies")
    anomalies = [str(x).strip() for x in raw_anom if isinstance(x, str) and x.strip()] if isinstance(raw_anom, list) else []
    _, last_pair = _inspect_case_job_history(case_dir)
    pair_hint = f" Vary pairs/roles from last run ({last_pair}) per worker notes." if (last_pair and len(ready_workers) >= 2) else ""
    hygiene_prefix = (
        f'First rewrite identifiers flagged in blind_hygiene_warnings via `kit.py init --update --case "{case_dir}"`, then '
        if hygiene_warnings
        else ""
    )
    workers_hint = ", ".join(f"{k}={v}" for k, v in ready_workers.items())
    ask_hint = ", ".join(f"{k}={v}" for k, v in manual_or_ask_workers.items())
    ask_suffix = (
        f" Do NOT auto-run manual_or_ask_workers ({ask_hint}); offer the user a 1-line choice if cross-vendor or final blind-spot critique is warranted."
        if manual_or_ask_workers
        else ""
    )
    cp_hint = f'`python scripts/kit.py checkpoint --case "{case_dir}" --wall "<binding-wall>" --metric <val> --target <goal> --note "<approach>"`'
    if anomalies:
        if external_allowed and ready_workers:
            return (
                f"Round-2 anomalies recorded. Upon 2-round stagnation on the same wall (or before costly/subjective rewrites), STOP solo loops; "
                f"{hygiene_prefix}"
                f'run `python scripts/kit.py run --case "{case_dir}" --role diverge --blind --with-critic '
                f"--tier <auto-tier> --critic-tier <auto-critic-tier>` within user authorization using ONLY ready_workers "
                f"({workers_hint}).{pair_hint}{ask_suffix}"
            )
        if external_allowed and manual_or_ask_workers:
            return (
                f"Round-2 anomalies recorded. All ready workers require explicit user confirmation ({ask_hint}); "
                f"STOP solo loops, {hygiene_prefix}ask the user in 1 line before running `kit.py run`, or use an authorized clean-context subagent / "
                f'`python scripts/kit.py prompt --case "{case_dir}" --role diverge --blind`.'
            )
        return (
            f"Round-2 anomalies recorded (external workers unavailable or blocked for privacy={privacy}). "
            f"STOP solo in-context edit loops; {hygiene_prefix}only if authorized, delegate Round-2 divergence + critique to a "
            "clean-context subagent given only clean_problem_statement + observed_anomalies, "
            f'or run `python scripts/kit.py prompt --case "{case_dir}" --role diverge --blind`.'
        )
    if external_allowed and ready_workers:
        return (
            "If a fast objective benchmark (<=5 min/run) exists, test Baseline 0 first without mutating the target repo "
            f"(in Scene A, stop if all targets pass), log each round's binding-gate metric via {cp_hint}, and iterate locally while metrics clearly improve. "
            "Before costly/subjective rewrites—or if the same metric/wall stalls for 2 consecutive rounds—STOP solo loops, "
            "update clean_problem/anomalies (including eliminated approaches + measured metrics, zero file/function names), and run "
            f'`python scripts/kit.py run --case "{case_dir}" --role diverge --blind --with-critic '
            f"--tier <auto-tier> --critic-tier <auto-critic-tier>` within user authorization using ONLY ready_workers "
            f"({workers_hint}).{pair_hint}{ask_suffix}"
        )
    if external_allowed and manual_or_ask_workers:
        return (
            f"If a fast objective benchmark (<=5 min/run) exists, test Baseline 0, log binding metrics via {cp_hint}, and iterate while metrics clearly improve; "
            f"if stalled for 2 consecutive rounds (or before costly rewrites), ask the user in 1 line before running manual_or_ask_workers ({ask_hint}), "
            f'or use an authorized clean-context subagent / `python scripts/kit.py prompt --case "{case_dir}" --role diverge --blind`.'
        )
    return (
        f"If a fast objective benchmark (<=5 min/run) exists, test Baseline 0, log binding metrics via {cp_hint}, and iterate while metrics clearly improve; "
        "if stalled for 2 consecutive rounds (or before costly rewrites), avoid blind trial-and-error and use an authorized clean-context subagent "
        f'or `python scripts/kit.py prompt --case "{case_dir}" --role diverge --blind`.'
    )


def cmd_init(args: argparse.Namespace) -> int:
    if args.update and args.reuse_existing:
        return _err("INVALID_ARGS", "--update cannot be combined with --reuse-existing.", "Choose either --update or --reuse-existing.", 2)

    stdin_data: dict[str, Any] = {}
    if args.json_stdin:
        raw_stdin = sys.stdin.read()
        if not raw_stdin.strip():
            return _err("INVALID_STDIN_JSON", "Empty stdin when --json-stdin is set.", "Pipe a JSON object to stdin.", 2)
        try:
            parsed_stdin = json.loads(raw_stdin)
        except Exception as exc:
            return _err("INVALID_STDIN_JSON", f"Invalid JSON on stdin: {exc}", "Fix JSON syntax.", 2)
        if not isinstance(parsed_stdin, dict):
            return _err("INVALID_STDIN_JSON", "Stdin JSON root must be an object.", "Pass a JSON object.", 2)
        unknown = sorted(set(parsed_stdin.keys()) - ALLOWED_INIT_STDIN_KEYS)
        if unknown:
            return _err("UNKNOWN_FIELD", f"Unknown field(s) in stdin JSON: {', '.join(unknown)}", "Use documented init field names only.", 2)
        for k, v in parsed_stdin.items():
            if k in ("constraints", "known_constraints", "anomalies", "observed_anomalies"):
                if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                    return _err("INVALID_INPUT", f"Field '{k}' must be an array of strings.", "Pass string array.", 2)
            elif k in ("shift_constraint", "operational_constraint_to_shift"):
                if v is not None and not isinstance(v, str):
                    return _err("INVALID_INPUT", f"Field '{k}' must be string or null.", "Pass string or null.", 2)
            else:
                if not isinstance(v, str):
                    return _err("INVALID_INPUT", f"Field '{k}' must be a string.", "Pass string value.", 2)
        stdin_data = parsed_stdin

    def _pick_str(cli_val: str, *stdin_keys: str) -> str:
        if cli_val and cli_val.strip():
            return cli_val.strip()
        for sk in stdin_keys:
            sv = stdin_data.get(sk)
            if isinstance(sv, str) and sv.strip():
                return sv.strip()
        return ""

    slug = _pick_str(args.slug, "slug")
    if args.case is not None and (not args.case.strip() or not args.update or slug):
        return _err("INVALID_ARGS", "--case selects an existing case for --update only.",
                    "Use init --update --case <dir> without a slug.")
    if not args.case and not SLUG_RE.fullmatch(slug):
        return _err(
            "INVALID_SLUG",
            f"Invalid or missing slug '{slug}'. Use lowercase letters, digits, and single hyphens (2-48 chars).",
            "Example: --slug cam-jitter",
            2,
        )

    title_val = _pick_str(args.title, "title")
    raw_req_in = args.raw_request if args.raw_request.strip() else stdin_data.get("raw_request", "")
    if not raw_req_in.strip():
        raw_req_in = ""
    clean_prob_in = _pick_str(args.clean_problem, "clean_problem", "clean_problem_statement")
    goal_in = _pick_str(args.goal, "goal")
    spec_how_in = _pick_str(args.specified_how, "specified_how")
    target_env_in = _pick_str(args.target_env, "target_env", "target_environment")
    target_repo_in = _pick_str(args.target_repo, "target_repo")
    privacy_explicit = _pick_str(args.privacy, "privacy", "privacy_level")
    scene_explicit = _pick_str(args.scene, "scene")

    has_constraints_arg = bool(args.constraint) or ("constraints" in stdin_data) or ("known_constraints" in stdin_data)
    if args.constraint:
        constraints_in = [c.strip() for c in args.constraint if c and c.strip()]
    elif "constraints" in stdin_data:
        constraints_in = [c.strip() for c in stdin_data["constraints"] if c.strip()]
    elif "known_constraints" in stdin_data:
        constraints_in = [c.strip() for c in stdin_data["known_constraints"] if c.strip()]
    else:
        constraints_in = []

    has_shift_arg = bool(args.shift_constraint) or ("shift_constraint" in stdin_data) or ("operational_constraint_to_shift" in stdin_data)
    if args.shift_constraint and args.shift_constraint.strip():
        shift_in: str | None = args.shift_constraint.strip()
    elif "shift_constraint" in stdin_data:
        sv = stdin_data["shift_constraint"]
        shift_in = sv.strip() if isinstance(sv, str) and sv.strip() else None
    elif "operational_constraint_to_shift" in stdin_data:
        sv = stdin_data["operational_constraint_to_shift"]
        shift_in = sv.strip() if isinstance(sv, str) and sv.strip() else None
    else:
        shift_in = None

    has_anomalies_arg = bool(args.anomaly) or ("anomalies" in stdin_data) or ("observed_anomalies" in stdin_data)
    if args.anomaly:
        anomalies_in = [a.strip() for a in args.anomaly if a and a.strip()]
    elif "anomalies" in stdin_data:
        anomalies_in = [a.strip() for a in stdin_data["anomalies"] if a.strip()]
    elif "observed_anomalies" in stdin_data:
        anomalies_in = [a.strip() for a in stdin_data["observed_anomalies"] if a.strip()]
    else:
        anomalies_in = []

    try:
        cfg, _, _ = _resolve_config()
    except Exception as exc:
        return _err("CONFIG_ERROR", str(exc), "Fix config.local.json.", 2)

    privacy = privacy_explicit or str(cfg.get("default_privacy") or "L2").strip()
    if privacy not in VALID_PRIVACY:
        return _err("INVALID_PRIVACY", f"Invalid privacy '{privacy}'.", "Use L1, L2, or L3.", 2)

    scene = scene_explicit or "A"
    if scene not in VALID_SCENES:
        return _err("INVALID_SCENE", f"Invalid scene '{scene}'.", "Use A, B, C, or D.", 2)

    cases_root = Path(cfg["cases_root"]).expanduser().resolve()
    today = dt.datetime.now().strftime("%Y%m%d")
    case_id = f"{today}-{slug}"
    if args.update:
        # Never guess which day's measurements the caller wants to continue.
        if args.case:
            case_dir = Path(args.case).expanduser().absolute()
        else:
            matches = sorted(d for d in cases_root.glob("[0-9]" * 8 + "-" + slug) if d.is_dir())
            if len(matches) > 1:
                return _err("AMBIGUOUS_CASE", "Multiple cases match: " + ", ".join(d.name for d in matches),
                            "Pass init --update --case <dir> without a slug.")
            case_dir = matches[0] if matches else cases_root / case_id
        if (not case_dir.is_dir() or case_dir.is_symlink() or case_dir.resolve().parent != cases_root
                or not re.fullmatch(r"[0-9]{8}-[a-z0-9-]+", case_dir.name)
                or (case_dir / "brief.json").is_symlink()):
            return _err("MISSING_CASE", "No matching case directory under cases_root.",
                        "Pass an existing --case directory, or omit --update to create a case.")
        case_id = case_dir.name
    else:
        case_dir = cases_root / case_id
    if args.update or case_dir.exists():
        brief_path = case_dir / "brief.json"
        if args.update:
            try:
                existing = _validate_brief_and_gate(brief_path, cfg, require_external_send=False)
            except Exception as exc:
                return _err("BRIEF_INVALID", f"Existing brief.json is unreadable or invalid: {exc}", "Fix existing brief.json.", 2)
            if existing["case_id"] != case_id:
                return _err("CASE_MISMATCH", "Stored case_id differs from the directory name.",
                            "Select the original case directory.")
            updated = dict(existing)
            if privacy_explicit:
                updated["privacy_level"] = privacy_explicit
            if scene_explicit:
                updated["scene"] = scene_explicit
            if raw_req_in:
                updated["raw_request"] = raw_req_in
            if clean_prob_in:
                updated["clean_problem_statement"] = clean_prob_in
            if goal_in:
                updated["goal"] = goal_in
            if spec_how_in:
                updated["specified_how"] = spec_how_in
            if target_env_in:
                updated["target_environment"] = target_env_in
            if has_constraints_arg:
                updated["known_constraints"] = constraints_in
            if has_shift_arg:
                updated["operational_constraint_to_shift"] = shift_in
            if has_anomalies_arg:
                if anomalies_in:
                    updated["observed_anomalies"] = anomalies_in
                else:
                    updated.pop("observed_anomalies", None)
            brief_path.write_text(json.dumps(updated, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
            _update_case_md_brief(case_dir / "case.md", updated, new_target_repo=target_repo_in)
            ext_ok, ready_w, ask_w = _inspect_worker_routing(cfg, updated["privacy_level"])
            hyg_warn = _detect_blind_hygiene_warnings(updated)
            return _emit(
                {
                    "ok": True,
                    "updated": True,
                    "case_id": case_id,
                    "privacy_level": updated["privacy_level"],
                    "scene": updated["scene"],
                    "case_dir": str(case_dir),
                    "case_md": str(case_dir / "case.md"),
                    "brief_json": str(brief_path),
                    "external_workers_allowed": ext_ok,
                    "ready_workers": ready_w,
                    "manual_or_ask_workers": ask_w,
                    "blind_hygiene_warnings": hyg_warn,
                    "recommended_next_step": _build_init_guidance(case_dir, updated, ext_ok, ready_w, ask_w, hyg_warn),
                    "available_domain_notes": _discover_domain_notes(cfg),
                },
                0,
            )

        if args.reuse_existing and brief_path.is_file():
            try:
                existing = _validate_brief_and_gate(brief_path, cfg, require_external_send=False)
            except Exception as exc:
                return _err("BRIEF_INVALID", f"Existing brief.json is unreadable: {exc}", "Fix or remove existing case.", 2)
            mismatches: list[str] = []
            if privacy_explicit and existing.get("privacy_level") != privacy_explicit:
                mismatches.append(f"privacy_level (existing={existing.get('privacy_level')}, requested={privacy_explicit})")
            if scene_explicit and existing.get("scene") != scene_explicit:
                mismatches.append(f"scene (existing={existing.get('scene')}, requested={scene_explicit})")
            for arg_val, field in (
                (raw_req_in, "raw_request"),
                (goal_in, "goal"),
                (clean_prob_in, "clean_problem_statement"),
                (spec_how_in, "specified_how"),
            ):
                if arg_val and existing.get(field) != arg_val:
                    mismatches.append(f"{field} differs from saved brief.json")
            if mismatches:
                return _err(
                    "CASE_MISMATCH",
                    "Existing case fields conflict with explicit arguments: " + "; ".join(mismatches),
                    "Omit conflicting flags when reusing, pass --update, or use a new --slug.",
                    2,
                )
            ex_priv = str(existing.get("privacy_level") or privacy)
            ext_ok, ready_w, ask_w = _inspect_worker_routing(cfg, ex_priv)
            hyg_warn = _detect_blind_hygiene_warnings(existing) if isinstance(existing, dict) else []
            return _emit(
                {
                    "ok": True,
                    "reused": True,
                    "case_id": case_id,
                    "privacy_level": existing.get("privacy_level"),
                    "scene": existing.get("scene"),
                    "case_dir": str(case_dir),
                    "case_md": str(case_dir / "case.md"),
                    "brief_json": str(brief_path),
                    "external_workers_allowed": ext_ok,
                    "ready_workers": ready_w,
                    "manual_or_ask_workers": ask_w,
                    "blind_hygiene_warnings": hyg_warn,
                    "recommended_next_step": _build_init_guidance(case_dir, existing if isinstance(existing, dict) else {}, ext_ok, ready_w, ask_w, hyg_warn),
                    "available_domain_notes": _discover_domain_notes(cfg),
                },
                0,
            )
        return _err(
            "CASE_EXISTS",
            f"Case directory already exists: {case_dir}",
            "Pass --reuse-existing or --update, or choose a different --slug.",
            2,
        )

    if not title_val and not raw_req_in:
        return _err("MISSING_TITLE", "Creating a new case requires --title (or 'title'/'raw_request' in --json-stdin).", "Provide --title.", 2)

    resolved_title = title_val or raw_req_in.strip().splitlines()[0][:60]
    raw_req = raw_req_in or resolved_title
    clean_prob = clean_prob_in
    goal_val = goal_in
    if spec_how_in:
        spec_how = spec_how_in
    elif goal_val or clean_prob:
        spec_how = "（指定なし / None specified）"
    else:
        spec_how = ""
    target_env = target_env_in or "未指定（対象環境を要確認） / Unspecified everyday environment"

    (case_dir / "evidence").mkdir(parents=True, exist_ok=False)
    (case_dir / "jobs").mkdir(parents=True, exist_ok=False)

    brief_init: dict[str, Any] = {
        "case_id": case_id,
        "privacy_level": privacy,
        "scene": scene,
        "raw_request": raw_req,
        "clean_problem_statement": clean_prob
        or "TODO: Fill implementation-free inputs, outputs, budget, and observed failure.",
        "goal": goal_val or "TODO: Fill the end outcome that must hold.",
        "specified_how": spec_how or "TODO: Fill the method assumed in the initial phrasing.",
        "target_environment": target_env,
        "known_constraints": constraints_in,
        "operational_constraint_to_shift": shift_in,
    }
    if anomalies_in:
        brief_init["observed_anomalies"] = anomalies_in
    (case_dir / "brief.json").write_text(
        json.dumps(brief_init, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    tmpl = (ASSETS_DIR / "case.template.md").read_text(encoding="utf-8")
    case_md = tmpl.replace("<タイトル>", resolved_title, 1)
    s_idx, e_idx = case_md.find("<!-- BRIEF_START -->"), case_md.find("<!-- BRIEF_END -->")
    if s_idx != -1 and e_idx != -1 and e_idx >= s_idx:
        brief_block = _render_brief_section(brief_init, target_repo=target_repo_in)
        case_md = case_md[:s_idx] + brief_block + case_md[e_idx + len("<!-- BRIEF_END -->"):]
    (case_dir / "case.md").write_text(case_md, encoding="utf-8", newline="\n")

    ext_ok, ready_w, ask_w = _inspect_worker_routing(cfg, privacy)
    hyg_warn = _detect_blind_hygiene_warnings(brief_init)
    return _emit(
        {
            "ok": True,
            "reused": False,
            "case_id": case_id,
            "privacy_level": privacy,
            "scene": scene,
            "case_dir": str(case_dir),
            "case_md": str(case_dir / "case.md"),
            "brief_json": str(case_dir / "brief.json"),
            "external_workers_allowed": ext_ok,
            "ready_workers": ready_w,
            "manual_or_ask_workers": ask_w,
            "blind_hygiene_warnings": hyg_warn,
            "recommended_next_step": _build_init_guidance(case_dir, brief_init, ext_ok, ready_w, ask_w, hyg_warn),
            "available_domain_notes": _discover_domain_notes(cfg),
        },
        0,
    )


def cmd_prompt(args: argparse.Namespace) -> int:
    case_dir = Path(args.case).expanduser().resolve()
    brief_path = case_dir / "brief.json"
    if args.role == "critic" and not args.from_job:
        return _err("MISSING_FROM_JOB", "Role 'critic' requires --from-job <job-id>.", "Specify a completed prior job ID via --from-job.", 2)

    try:
        cfg, _, _ = _resolve_config()
        clean_brief = _validate_brief_and_gate(brief_path, cfg, require_external_send=False)
        stripped, source_blind = _extract_stripped_proposals(case_dir, args.from_job) if args.from_job else ([], False)
    except Exception as exc:
        return _err("BRIEF_INVALID", str(exc), "Complete required fields in brief.json (and check --from-job if set).", 2)

    todo_err = _assert_brief_complete(clean_brief)
    if todo_err:
        return _err(
            "BRIEF_INCOMPLETE",
            todo_err,
            "Fill clean_problem_statement, goal, and specified_how before generating a prompt.",
            2,
        )

    effective_blind = bool(args.blind) or source_blind
    if effective_blind:
        error = _blind_input_error(clean_brief, stripped)
        if error:
            return _emit(error, 2)
    worker_brief, resp_lang = _prepare_worker_brief(clean_brief, args.role, effective_blind)
    prompt_text = _build_worker_prompt(
        worker_brief,
        args.role,
        stripped,
        blind=effective_blind,
        response_language=resp_lang,
        manual_format=True,
    )
    privacy_note = ""
    if clean_brief["privacy_level"] == "L3":
        privacy_note = (
            "WARNING: This case is marked L3 (strictly confidential). "
            "Verify all secret details are abstracted before pasting into any external app."
        )
        _warn(privacy_note)
    elif clean_brief["privacy_level"] == "L2" and cfg.get("allow_l2_external_workers") is not True:
        privacy_note = (
            "WARNING: This case is marked L2 and 'allow_l2_external_workers' is not enabled in config.local.json. "
            "Verify your target app's data-training settings before pasting externally."
        )
        _warn(privacy_note)

    return _emit(
        {
            "ok": True,
            "role": args.role,
            "blind": effective_blind,
            "blind_inherited_from_job": source_blind,
            "from_job": args.from_job or None,
            "privacy_level": clean_brief["privacy_level"],
            "privacy_warning": privacy_note or None,
            "copy_paste_prompt": prompt_text,
        },
        0,
    )


def _validate_worker_result(parsed_result: Any, expected_role: str) -> None:
    if not isinstance(parsed_result, dict):
        raise ValueError("Worker output root must be a JSON object.")
    req_keys = (
        "role",
        "summary",
        "baseline_zero",
        "candidates",
        "adversarial_pair_test",
        "critic_findings",
        "open_unknowns",
    )
    for k in req_keys:
        if k not in parsed_result:
            raise ValueError(f"Worker output missing required key: {k}")
    if parsed_result["role"] != expected_role:
        raise ValueError(f"Worker output role '{parsed_result['role']}' != expected '{expected_role}'.")
    if not isinstance(parsed_result["summary"], str):
        raise ValueError("Worker output 'summary' must be string.")
    b0 = parsed_result["baseline_zero"]
    if b0 is not None:
        if not isinstance(b0, dict):
            raise ValueError("Worker output 'baseline_zero' must be object or null.")
        for bk in ("mechanism", "why_strong", "expected_break_point"):
            if not isinstance(b0.get(bk), str):
                raise ValueError(f"baseline_zero missing string '{bk}'.")
    if not isinstance(parsed_result["candidates"], list):
        raise ValueError("Worker output 'candidates' must be array.")
    for idx, cand in enumerate(parsed_result["candidates"]):
        if not isinstance(cand, dict):
            raise ValueError(f"candidates[{idx}] must be object.")
        if cand.get("kind") not in ("in_frame", "off_frame"):
            raise ValueError(f"candidates[{idx}] invalid kind '{cand.get('kind')}'.")
        for ck in ("shifted_premise_or_constraint", "mechanism", "distinct_prediction", "failure_condition"):
            if not isinstance(cand.get(ck), str) or not cand[ck].strip():
                raise ValueError(f"candidates[{idx}] missing non-empty string '{ck}'.")
    apt = parsed_result["adversarial_pair_test"]
    if not isinstance(apt, dict):
        raise ValueError("Worker output 'adversarial_pair_test' must be object.")
    for ak in ("ruler_sanity_check", "case_breaking_baseline_zero", "case_breaking_candidate", "cheapest_procedure"):
        if not isinstance(apt.get(ak), str):
            raise ValueError(f"adversarial_pair_test missing string '{ak}'.")
    if not isinstance(parsed_result["critic_findings"], list):
        raise ValueError("Worker output 'critic_findings' must be array.")
    for idx, cf in enumerate(parsed_result["critic_findings"]):
        if not isinstance(cf, dict):
            raise ValueError(f"critic_findings[{idx}] must be object.")
        for fk in ("failure_condition", "real_world_evidence_or_needs_measurement", "cheapest_verification"):
            if not isinstance(cf.get(fk), str) or not cf[fk].strip():
                raise ValueError(f"critic_findings[{idx}] missing non-empty string '{fk}'.")
    if not isinstance(parsed_result["open_unknowns"], list) or not all(isinstance(x, str) for x in parsed_result["open_unknowns"]):
        raise ValueError("Worker output 'open_unknowns' must be array of strings.")
    if expected_role == "diverge":
        if not isinstance(b0, dict) or not b0.get("mechanism", "").strip():
            raise ValueError("Role 'diverge' requires non-empty baseline_zero.")
        if len(parsed_result["candidates"]) < 1:
            raise ValueError("Role 'diverge' requires at least 1 candidate.")
    elif expected_role == "critic":
        if len(parsed_result["critic_findings"]) < 1:
            raise ValueError("Role 'critic' requires at least 1 critic_finding.")


def _extract_json_object(raw_text: str, envelope: str = "none") -> Any:
    """Parse a JSON object from raw worker output, optionally unwrapping known CLI envelopes, thinking blocks, or code fences."""
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("Empty worker output.")

    def _strip_thinking_blocks(s: str) -> str:
        if not re.search(r"</?(?:think|thought)\b[^>]*>", s, re.IGNORECASE):
            return s
        cleaned = re.sub(
            r"<(think|thought)\b[^>]*>[\s\S]*?</\1\s*>",
            "",
            s,
            flags=re.IGNORECASE,
        )
        # Handle chat templates that prefill <think> in prompt so output starts mid-thought and only emits </think>
        closing_matches = list(re.finditer(r"</(?:think|thought)\s*>", cleaned, re.IGNORECASE))
        if closing_matches:
            cleaned = cleaned[closing_matches[-1].end() :]
        # Fail closed on unclosed trailing <think>/<thought> (do not harvest partial JSON inside truncated thoughts)
        unclosed = re.search(r"<(?:think|thought)\b[^>]*>", cleaned, re.IGNORECASE)
        if unclosed:
            cleaned = cleaned[: unclosed.start()]
        return cleaned.strip()

    def _try_parse_str(s: str) -> Any | None:
        s_clean = s.strip()
        if not s_clean:
            return None
        # First attempt direct JSON parse so valid JSON strings containing literal "<think>" text are never altered.
        try:
            direct = json.loads(s_clean)
            if isinstance(direct, dict):
                return direct
        except Exception:
            pass
        s_clean = _strip_thinking_blocks(s_clean)
        if not s_clean:
            return None
        try:
            direct_after = json.loads(s_clean)
            if isinstance(direct_after, dict):
                return direct_after
        except Exception:
            pass
        for m in re.finditer(r"```(?:json)?\s*([\s\S]*?)```", s_clean, re.IGNORECASE):
            inner = m.group(1).strip()
            if inner:
                try:
                    fenced = json.loads(inner)
                    if isinstance(fenced, dict):
                        return fenced
                except Exception:
                    continue
        dec = json.JSONDecoder()
        idx = s_clean.find("{")
        while idx != -1:
            try:
                obj, _ = dec.raw_decode(s_clean, idx)
                if isinstance(obj, dict):
                    return obj
            except Exception:
                pass
            idx = s_clean.find("{", idx + 1)
        return None

    parsed = _try_parse_str(text)
    if envelope == "claude_json" and isinstance(parsed, dict):
        if isinstance(parsed.get("structured_output"), dict):
            return parsed["structured_output"]
        res_field = parsed.get("result")
        if isinstance(res_field, dict):
            return res_field
        if isinstance(res_field, str):
            unwrapped = _try_parse_str(res_field)
            if unwrapped is not None:
                return unwrapped
        raise ValueError("Claude JSON envelope did not contain a valid JSON object in 'structured_output' or 'result'.")
    if parsed is None:
        raise ValueError("Could not parse a valid JSON object from worker output.")
    return parsed


def _extract_observed_model(raw_text: str, envelope: str = "none") -> str | None:
    """Extract actual model ID from known CLI JSON envelopes when available."""
    if envelope != "claude_json":
        return None
    try:
        parsed = json.loads((raw_text or "").strip())
    except Exception:
        return None
    if not isinstance(parsed, dict):
        return None
    direct_model = parsed.get("model")
    if isinstance(direct_model, str) and direct_model.strip():
        return direct_model.strip()
    usage = parsed.get("modelUsage")
    if isinstance(usage, dict) and usage:
        names = sorted(str(k).strip() for k in usage.keys() if isinstance(k, str) and k.strip())
        if names:
            return ",".join(names)
    return None


def _validate_worker_config(
    cfg: dict[str, Any], tier: str
) -> tuple[dict[str, Any] | None, str | None, tuple[int, dict[str, Any]] | None]:
    if not tier or not TIER_RE.match(tier):
        return None, None, (
            2,
            {
                "ok": False,
                "error_code": "INVALID_TIER",
                "message": f"Invalid worker tier name '{tier}'. Use 1-32 lowercase letters, digits, '-' or '_'.",
                "next_step": "Specify a valid configured worker key under 'workers' in config.local.json.",
            },
        )
    workers = cfg.get("workers", {})
    wcfg = workers.get(tier)
    if not isinstance(wcfg, dict):
        avail = ", ".join(sorted(str(k) for k in workers.keys())) if isinstance(workers, dict) and workers else "(none)"
        return None, None, (
            2,
            {
                "ok": False,
                "error_code": "WORKER_MISSING",
                "message": f"Worker tier '{tier}' not defined in config.",
                "next_step": f"Check 'workers' in config.local.json (available: {avail}).",
            },
        )
    if "note" in wcfg and wcfg["note"] is not None and not isinstance(wcfg["note"], str):
        return None, None, (
            2,
            {
                "ok": False,
                "error_code": "INVALID_WORKER_CONFIG",
                "message": f"Worker '{tier}' field 'note' must be a string if provided.",
                "next_step": "Fix workers.<tier>.note in config.local.json.",
            },
        )
    if "local_only" in wcfg and wcfg["local_only"] is not None and not isinstance(wcfg["local_only"], bool):
        return None, None, (
            2,
            {
                "ok": False,
                "error_code": "INVALID_WORKER_CONFIG",
                "message": f"Worker '{tier}' field 'local_only' must be a boolean if provided.",
                "next_step": "Fix workers.<tier>.local_only in config.local.json.",
            },
        )
    raw_max_priv = wcfg.get("max_privacy")
    if raw_max_priv is not None:
        if not isinstance(raw_max_priv, str) or raw_max_priv.strip() not in VALID_PRIVACY:
            return None, None, (
                2,
                {
                    "ok": False,
                    "error_code": "INVALID_WORKER_CONFIG",
                    "message": f"Worker '{tier}' has invalid max_privacy '{raw_max_priv}' (must be L1, L2, or L3).",
                    "next_step": "Set max_privacy to 'L1', 'L2', or (for loopback/local_only workers only) 'L3'.",
                },
            )
        if raw_max_priv.strip() == "L3" and not _is_verified_local_worker(wcfg):
            return None, None, (
                2,
                {
                    "ok": False,
                    "error_code": "INVALID_WORKER_CONFIG",
                    "message": f"Worker '{tier}' sets max_privacy='L3', which is only permitted for loopback HTTP endpoints (127.0.0.1/localhost/::1) or local_only=true CLI workers.",
                    "next_step": "Use max_privacy='L2' or 'L1' for remote/cloud workers, or point base_url to localhost.",
                },
            )
    wtype = wcfg.get("type")
    if wtype not in VALID_WORKER_TYPES:
        return None, None, (
            2,
            {
                "ok": False,
                "error_code": "UNSUPPORTED_WORKER_TYPE",
                "message": f"Unsupported worker type '{wtype}'. Supported: {', '.join(sorted(VALID_WORKER_TYPES))}.",
                "next_step": "Use 'codex_exec', 'openai_compatible_api', 'cli_exec', or manual `kit.py prompt`.",
            },
        )

    if wtype == "codex_exec":
        cmd_bin = shutil.which(str(wcfg.get("command", "codex")))
        if not cmd_bin:
            return None, None, (
                4,
                {
                    "ok": False,
                    "error_code": "CLI_NOT_FOUND",
                    "message": f"Worker CLI '{wcfg.get('command', 'codex')}' not found on PATH.",
                    "next_step": "Work locally, switch to 'openai_compatible_api'/'cli_exec', or run `python scripts/kit.py prompt`.",
                },
            )
        return wcfg, cmd_bin, None

    if wtype == "cli_exec":
        cmd_name = str(wcfg.get("command", "")).strip()
        args_list = wcfg.get("args")
        if not cmd_name or not isinstance(args_list, list) or not all(isinstance(x, str) for x in args_list):
            return None, None, (
                2,
                {
                    "ok": False,
                    "error_code": "INVALID_WORKER_CONFIG",
                    "message": "cli_exec requires non-empty string 'command' and string array 'args'.",
                    "next_step": "Fix workers.<tier> in config.local.json.",
                },
            )
        pm = str(wcfg.get("prompt_mode", "stdin")).strip()
        om = str(wcfg.get("output_mode", "stdout")).strip()
        env_mode = str(wcfg.get("response_envelope", "none")).strip()
        if pm not in ("stdin", "file") or om not in ("stdout", "file") or env_mode not in ("none", "claude_json"):
            return None, None, (
                2,
                {
                    "ok": False,
                    "error_code": "INVALID_WORKER_CONFIG",
                    "message": f"Invalid cli_exec mode (prompt_mode={pm}, output_mode={om}, response_envelope={env_mode}).",
                    "next_step": "Use prompt_mode=stdin|file, output_mode=stdout|file, response_envelope=none|claude_json.",
                },
            )
        cmd_bin = shutil.which(cmd_name)
        if not cmd_bin:
            return None, None, (
                4,
                {
                    "ok": False,
                    "error_code": "CLI_NOT_FOUND",
                    "message": f"Worker CLI '{cmd_name}' not found on PATH.",
                    "next_step": "Install the CLI, set full path in 'command', or use `kit.py prompt`.",
                },
            )
        return wcfg, cmd_bin, None

    # wtype == "openai_compatible_api"
    if "api_key" in wcfg and str(wcfg.get("api_key", "")).strip():
        return None, None, (
            2,
            {
                "ok": False,
                "error_code": "PLAINTEXT_API_KEY_REJECTED",
                "message": "Plaintext 'api_key' in config is rejected for safety.",
                "next_step": "Set 'api_key_env' to an environment variable name (e.g., 'DEEPSEEK_API_KEY') instead.",
            },
        )
    base_url = str(wcfg.get("base_url", "")).strip()
    model_name = str(wcfg.get("model", "")).strip()
    if not (base_url.startswith("http://") or base_url.startswith("https://")) or not model_name:
        return None, None, (
            2,
            {
                "ok": False,
                "error_code": "INVALID_WORKER_CONFIG",
                "message": "openai_compatible_api requires 'base_url' (http:// or https://) and non-empty 'model'.",
                "next_step": "Fix workers.<tier> in config.local.json.",
            },
        )
    rf_mode = str(wcfg.get("response_format_mode", "auto")).strip()
    if rf_mode not in ("auto", "json_schema", "json_object", "none"):
        return None, None, (
            2,
            {
                "ok": False,
                "error_code": "INVALID_WORKER_CONFIG",
                "message": f"Invalid response_format_mode '{rf_mode}'.",
                "next_step": "Use auto, json_schema, json_object, or none.",
            },
        )
    extra_headers = wcfg.get("extra_headers")
    if extra_headers is not None:
        if not isinstance(extra_headers, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in extra_headers.items()
        ):
            return None, None, (
                2,
                {
                    "ok": False,
                    "error_code": "INVALID_WORKER_CONFIG",
                    "message": "'extra_headers' must be a string-to-string object.",
                    "next_step": "Fix extra_headers in config.local.json.",
                },
            )
        if any(k.lower() == "authorization" for k in extra_headers.keys()):
            return None, None, (
                2,
                {
                    "ok": False,
                    "error_code": "PLAINTEXT_API_KEY_REJECTED",
                    "message": "Do not pass 'Authorization' inside extra_headers.",
                    "next_step": "Use 'api_key_env' to reference an environment variable instead.",
                },
            )
    api_key_env = str(wcfg.get("api_key_env", "")).strip()
    if api_key_env and not os.environ.get(api_key_env, "").strip():
        return None, None, (
            4,
            {
                "ok": False,
                "error_code": "API_KEY_MISSING",
                "message": f"Environment variable '{api_key_env}' required by worker tier '{tier}' is not set or empty.",
                "next_step": f"Export {api_key_env} in your shell, or switch to a local CLI / `kit.py prompt`.",
            },
        )
    return wcfg, base_url, None


def _format_job_case_log(
    job_id: str,
    role: str,
    model: str,
    is_blind: bool,
    elapsed_sec: float,
    from_job: str,
    parsed_result: dict[str, Any],
    observed_model: str | None = None,
) -> str:
    model_label = (
        f"{model} (observed={observed_model})"
        if observed_model and observed_model != model
        else model
    )
    if role == "critic":
        lines = [
            f"### [Job] {job_id} (critic, from={from_job}, model={model_label}, blind={is_blind}, {elapsed_sec}s)",
            f"- **Verdict**: {parsed_result['summary']}",
        ]
        for idx, cf in enumerate(parsed_result.get("critic_findings", []), 1):
            if isinstance(cf, dict):
                lines.append(
                    f"- **Finding {idx}**: {cf.get('failure_condition', '')} ｜ 根拠/要測定: {cf.get('real_world_evidence_or_needs_measurement', '')} ｜ 最安検証: {cf.get('cheapest_verification', '')}"
                )
        apt = parsed_result.get("adversarial_pair_test", {})
        if isinstance(apt, dict) and apt.get("case_breaking_candidate"):
            lines.append(f"- **Candidate-Breaking Input**: {apt['case_breaking_candidate']}")
        return "\n".join(lines)

    lines = [
        f"### [Job] {job_id} ({role}, model={model_label}, blind={is_blind}, {elapsed_sec}s)",
        f"- **Summary**: {parsed_result['summary']}",
    ]
    b0 = parsed_result.get("baseline_zero")
    if isinstance(b0, dict) and b0.get("mechanism"):
        lines.append(f"- **Baseline 0**: {b0['mechanism']}")
    for c in parsed_result.get("candidates", []):
        if isinstance(c, dict) and c.get("mechanism"):
            lines.append(
                f"- **Candidate ({c.get('kind', '?')})**: {c['mechanism']} *(破壊条件: {c.get('failure_condition', '')})*"
            )
    return "\n".join(lines)


def _build_openai_endpoint(base_url: str, endpoint_path: str) -> str:
    b = base_url.rstrip("/")
    ep = "/" + endpoint_path.lstrip("/")
    if b.endswith(ep):
        return b
    return b + ep


def _run_openai_compatible_api(
    wcfg: dict[str, Any],
    prompt_base: str,
    prompt_with_format: str,
    schema_obj: dict[str, Any],
    timeout_sec: int,
) -> tuple[int, str, str, bool, str | None]:
    """Call an OpenAI-compatible /chat/completions endpoint using stdlib urllib only."""
    endpoint = _build_openai_endpoint(
        str(wcfg["base_url"]),
        str(wcfg.get("endpoint_path", "/chat/completions")),
    )
    model = str(wcfg["model"])
    rf_mode = str(wcfg.get("response_format_mode", "auto")).strip()
    api_key_env = str(wcfg.get("api_key_env", "")).strip()
    api_key = os.environ.get(api_key_env, "").strip() if api_key_env else ""

    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"uncanon-kit/{KIT_VERSION}",
    }
    if isinstance(wcfg.get("extra_headers"), dict):
        for k, v in wcfg["extra_headers"].items():
            headers[str(k)] = str(v)
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    if rf_mode == "auto":
        attempts = ["json_schema", "json_object", "none"]
    else:
        attempts = [rf_mode]

    last_err = ""
    for idx, mode in enumerate(attempts):
        user_content = prompt_base if mode == "json_schema" else prompt_with_format
        body: dict[str, Any] = {
            "model": model,
            "messages": [
                {
                    "role": "system",
                    "content": "Return a single valid JSON object matching the requested schema. No extra commentary.",
                },
                {"role": "user", "content": user_content},
            ],
        }
        if isinstance(wcfg.get("temperature"), (int, float)) and not isinstance(wcfg.get("temperature"), bool):
            body["temperature"] = wcfg["temperature"]
        if isinstance(wcfg.get("max_tokens"), int) and not isinstance(wcfg.get("max_tokens"), bool):
            body["max_tokens"] = wcfg["max_tokens"]
        if mode == "json_schema":
            schema_wire = {k: v for k, v in schema_obj.items() if k != "$schema"}
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "UncanonWorkerResult",
                    "strict": True,
                    "schema": schema_wire,
                },
            }
        elif mode == "json_object":
            body["response_format"] = {"type": "json_object"}

        req = urllib.request.Request(
            endpoint,
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        host = (urllib.parse.urlparse(endpoint).hostname or "").lower()
        opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if host in ("127.0.0.1", "localhost", "::1")
            else urllib.request.build_opener()
        )
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                resp_bytes = resp.read()
                resp_data = json.loads(resp_bytes.decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:500]
            except Exception:
                pass
            last_err = f"HTTP {exc.code} (mode={mode}): {err_body}"
            # Only fall back on 400/422 format rejection in auto mode
            if rf_mode == "auto" and exc.code in (400, 422) and idx + 1 < len(attempts):
                continue
            return int(exc.code) or 1, "", last_err, False, None
        except (TimeoutError, socket.timeout) as exc:
            return -9, "", f"API request timed out after {timeout_sec}s: {exc}", True, None
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, (TimeoutError, socket.timeout)):
                return -9, "", f"API request timed out after {timeout_sec}s: {reason}", True, None
            is_refused = isinstance(reason, ConnectionRefusedError) or (
                isinstance(reason, OSError)
                and (
                    getattr(reason, "errno", None) == errno.ECONNREFUSED
                    or getattr(reason, "winerror", None) == 10061
                )
            )
            if is_refused:
                return 1, "", f"Network error (connection_refused): {exc}", False, None
            return 1, "", f"Network error: {exc}", False, None
        except Exception as exc:
            return 1, "", f"API call failed: {exc}", False, None

        choices = resp_data.get("choices")
        if not isinstance(choices, list) or not choices:
            return 1, "", f"API response missing choices: {str(resp_data)[:400]}", False, None
        choice0 = choices[0] if isinstance(choices[0], dict) else {}
        msg = choice0.get("message", {}) if isinstance(choice0, dict) else {}
        finish_reason = str(choice0.get("finish_reason") or "").strip() if isinstance(choice0, dict) else ""
        content = msg.get("content", "") if isinstance(msg, dict) else ""
        if isinstance(content, list):
            parts = [str(p.get("text", "")) for p in content if isinstance(p, dict) and p.get("type") == "text"]
            content = "\n".join(parts)
        if not isinstance(content, str) or not content.strip():
            reasoning_raw = ""
            if isinstance(msg, dict):
                for rk in ("reasoning_content", "reasoning"):
                    rv = msg.get(rk)
                    if isinstance(rv, str) and rv.strip():
                        reasoning_raw = rv.strip()
                        break
            if reasoning_raw:
                return (
                    1,
                    "",
                    (
                        f"API response message content is empty (reasoning_only_output; "
                        f"finish_reason={finish_reason or 'unknown'}; mode={mode}; reasoning_chars={len(reasoning_raw)}). "
                        "Thinking output filled reasoning_content without final content."
                    ),
                    False,
                    None,
                )
            return 1, "", "API response message content is empty.", False, None
        resp_model_raw = resp_data.get("model")
        observed_model = resp_model_raw.strip() if isinstance(resp_model_raw, str) and resp_model_raw.strip() else None
        return 0, content, "", False, observed_model

    return 1, "", last_err or "API attempts exhausted.", False, None


def _classify_worker_failure(err_text: str, tier: str, model: str) -> tuple[str, str | None]:
    """Classify common model-drift, quota, and auth errors into actionable recovery hints."""
    low = (err_text or "").lower()
    if any(
        kw in low
        for kw in (
            "model_not_found",
            "does not exist",
            "unknown model",
            "invalid model",
            "model is deprecated",
            "has been deprecated",
            "not found for api version",
            "unsupported model",
        )
    ):
        return (
            "model_not_found_or_deprecated",
            f"Model '{model}' on tier '{tier}' appears unavailable or retired. Update workers.{tier}.model in config.local.json (or set \"model\": \"default\" to inherit your CLI default).",
        )
    if any(
        kw in low
        for kw in (
            "http 429",
            "status 429",
            "rate limit",
            "rate_limit",
            "insufficient_quota",
            "quota exceeded",
            "usage limit",
            "credit balance",
            "out of credits",
        )
    ):
        return (
            "quota_or_rate_limit",
            f"Worker tier '{tier}' hit a rate or quota limit. Re-run with another ready worker via `--tier` / `--critic-tier` (or use `kit.py prompt`).",
        )
    if any(
        kw in low
        for kw in (
            "http 401",
            "http 403",
            "unauthorized",
            "invalid_api_key",
            "invalid api key",
            "authentication failed",
            "not logged in",
            "please run `codex login`",
            "please login",
        )
    ):
        return (
            "auth_error",
            f"Authentication failed on worker tier '{tier}'. Re-authenticate the CLI or check its API key environment variable via `kit.py doctor`.",
        )
    if "reasoning_only_output" in low:
        return (
            "reasoning_content_only",
            f"Worker tier '{tier}' emitted only reasoning tokens with empty content (thinking model + json_schema clash or max_tokens exhausted). Set \"response_format_mode\": \"none\" and/or increase \"max_tokens\" / \"timeout_sec\" in config.local.json.",
        )
    if any(
        kw in low
        for kw in (
            "connection_refused",
            "connection refused",
            "winerror 10061",
            "actively refused",
            "errno 111",
        )
    ):
        return (
            "local_server_unreachable",
            f"Connection refused for worker tier '{tier}'. If using a local server (Ollama / LM Studio / llama-server / vLLM), make sure the server is running and listening on the configured base_url.",
        )
    return "execution_error", None


def _run_worker_once(
    case_dir: Path,
    cfg: dict[str, Any],
    clean_brief: dict[str, Any],
    role: str,
    tier: str,
    blind: bool,
    from_job: str = "",
) -> tuple[int, dict[str, Any]]:
    wcfg, cmd_or_url, cfg_err = _validate_worker_config(cfg, tier)
    if cfg_err is not None or wcfg is None or cmd_or_url is None:
        return cfg_err  # type: ignore[return-value]

    try:
        stripped, source_blind = _extract_stripped_proposals(case_dir, from_job) if from_job else ([], False)
    except Exception as exc:
        return 2, {"ok": False, "error_code": "BRIEF_INVALID", "message": str(exc), "next_step": "Fix --from-job ID before running."}

    is_blind = bool(blind) or source_blind
    if is_blind:
        error = _blind_input_error(clean_brief, stripped)
        if error:
            return 2, error
    worker_brief, resp_lang = _prepare_worker_brief(clean_brief, role, is_blind)
    blind_tag = "_blind" if is_blind else ""
    job_id = f"{_utc_stamp()}_{role}{blind_tag}_{tier}"
    job_dir = case_dir / "jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=False)

    (job_dir / "input_sent.json").write_text(
        json.dumps(worker_brief, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    if stripped:
        (job_dir / "proposals_under_test.json").write_text(
            json.dumps(stripped, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    schema_path = ASSETS_DIR / "result.schema.json"
    schema_obj = json.loads(schema_path.read_text(encoding="utf-8"))
    raw_out_path = job_dir / "result.json"
    meta_path = job_dir / "meta.json"

    wtype = str(wcfg["type"])
    model = str(wcfg.get("model") or wcfg.get("command") or wtype)
    effort = str(wcfg.get("reasoning_effort", "default"))
    timeout_sec = int(wcfg.get("timeout_sec", 180))

    prompt_base = _build_worker_prompt(
        worker_brief,
        role,
        stripped,
        blind=is_blind,
        response_language=resp_lang,
        manual_format=False,
    )
    prompt_with_format = _build_worker_prompt(
        worker_brief,
        role,
        stripped,
        blind=is_blind,
        response_language=resp_lang,
        manual_format=True,
    )

    started = _utc_now()
    t0 = dt.datetime.now(dt.timezone.utc)
    envelope_mode = "none"
    raw_result_text = ""
    observed_model: str | None = None
    clean_room_kind = "ephemeral_tempdir"

    if wtype == "codex_exec":
        effort = str(wcfg.get("reasoning_effort", "medium"))
        raw_model_cfg = str(wcfg.get("model") or "").strip()
        use_explicit_model = bool(raw_model_cfg) and raw_model_cfg.lower() != "default"
        if not use_explicit_model:
            model = "default"
        with tempfile.TemporaryDirectory(prefix="uncanon_cr_") as tmp_workdir:
            cli_args = [cmd_or_url, "exec"]
            if use_explicit_model:
                cli_args.extend(["-m", raw_model_cfg])
            cli_args.extend(
                [
                    "-s",
                    "read-only",
                    "--skip-git-repo-check",
                    "--ephemeral",
                    "-C",
                    tmp_workdir,
                    "-c",
                    f'model_reasoning_effort="{effort}"',
                    "--output-schema",
                    str(schema_path),
                    "-o",
                    str(raw_out_path),
                    "-",
                ]
            )
            rc, _, err_str, timed_out = _run_subprocess_tree_safe(cli_args, prompt_base, timeout_sec)
        if rc == 0 and raw_out_path.is_file():
            raw_result_text = raw_out_path.read_text(encoding="utf-8")
    elif wtype == "cli_exec":
        pm = str(wcfg.get("prompt_mode", "stdin")).strip()
        om = str(wcfg.get("output_mode", "stdout")).strip()
        envelope_mode = str(wcfg.get("response_envelope", "none")).strip()
        raw_args = list(wcfg["args"])
        uses_schema = any(("{schema_file}" in a or "{schema_json}" in a) for a in raw_args)
        include_fmt = wcfg.get("include_manual_format", not uses_schema)
        prompt_to_send = prompt_with_format if include_fmt else prompt_base
        schema_wire = {k: v for k, v in schema_obj.items() if k != "$schema"}
        schema_compact = json.dumps(schema_wire, ensure_ascii=False, separators=(",", ":"))
        with tempfile.TemporaryDirectory(prefix="uncanon_cr_") as tmp_workdir:
            pfile = Path(tmp_workdir) / "prompt.txt"
            ofile = Path(tmp_workdir) / "output.json"
            if pm == "file" or any("{prompt_file}" in a for a in raw_args):
                pfile.write_text(prompt_to_send, encoding="utf-8", newline="\n")
            repls = {
                "{model}": model,
                "{workdir}": tmp_workdir,
                "{prompt_file}": str(pfile),
                "{output_file}": str(ofile),
                "{schema_file}": str(schema_path),
                "{schema_json}": schema_compact,
            }
            cli_args = [cmd_or_url]
            for arg in raw_args:
                rendered = arg
                for rk, rv in repls.items():
                    if rk in rendered:
                        rendered = rendered.replace(rk, rv)
                cli_args.append(rendered)
            stdin_payload = prompt_to_send if pm == "stdin" else ""
            rc, out_str, err_str, timed_out = _run_subprocess_tree_safe(
                cli_args, stdin_payload, timeout_sec, cwd=tmp_workdir
            )
            if rc == 0 and not timed_out:
                if om == "file":
                    if ofile.is_file():
                        raw_result_text = ofile.read_text(encoding="utf-8")
                else:
                    raw_result_text = out_str
                if raw_result_text.strip():
                    raw_out_path.write_text(raw_result_text, encoding="utf-8", newline="\n")
                    observed_model = _extract_observed_model(raw_result_text, envelope=envelope_mode)
    else:
        clean_room_kind = "stateless_http_api"
        rc, out_str, err_str, timed_out, observed_model = _run_openai_compatible_api(
            wcfg, prompt_base, prompt_with_format, schema_obj, timeout_sec
        )
        if rc == 0 and not timed_out and out_str.strip():
            raw_result_text = out_str
            raw_out_path.write_text(raw_result_text, encoding="utf-8", newline="\n")

    elapsed_sec = round((dt.datetime.now(dt.timezone.utc) - t0).total_seconds(), 2)

    if timed_out:
        meta = {
            "ok": False,
            "status": "timeout",
            "job_id": job_id,
            "role": role,
            "worker_type": wtype,
            "blind": is_blind,
            "blind_inherited_from_job": source_blind,
            "from_job": from_job or None,
            "tier": tier,
            "model": model,
            "reasoning_effort": effort,
            "started_at": started,
            "elapsed_sec": elapsed_sec,
            "timeout_sec": timeout_sec,
        }
        meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")
        return 5, {
            "ok": False,
            "error_code": "WORKER_TIMEOUT",
            "message": f"Worker timed out after {timeout_sec}s; process tree terminated cleanly (recorded in {meta_path}).",
            "next_step": "Lower reasoning_effort, narrow the brief, or use `kit.py prompt`.",
        }

    stderr_tail = _redact_secrets((err_str or "")[-800:])
    if rc != 0 or not raw_result_text.strip():
        fail_cat, recovery_hint = _classify_worker_failure(err_str or "", tier, model)
        meta = {
            "ok": False,
            "status": "cli_error" if wtype != "openai_compatible_api" else "api_error",
            "failure_category": fail_cat,
            "returncode": rc,
            "job_id": job_id,
            "role": role,
            "worker_type": wtype,
            "blind": is_blind,
            "blind_inherited_from_job": source_blind,
            "from_job": from_job or None,
            "tier": tier,
            "model": model,
            "reasoning_effort": effort,
            "started_at": started,
            "elapsed_sec": elapsed_sec,
            "stderr_tail": stderr_tail,
        }
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        return 5, {
            "ok": False,
            "error_code": "WORKER_FAILED",
            "failure_category": fail_cat,
            "message": f"Worker ({wtype}) exited with code {rc}.",
            "next_step": recovery_hint or f"Inspect {meta_path} for diagnostics (rate limit, auth, or schema issue).",
        }

    try:
        parsed_result = _extract_json_object(raw_result_text, envelope=envelope_mode)
        _validate_worker_result(parsed_result, role)
        raw_out_path.write_text(
            json.dumps(parsed_result, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    except Exception as exc:
        meta = {
            "ok": False,
            "status": "invalid_output_json",
            "job_id": job_id,
            "role": role,
            "worker_type": wtype,
            "blind": is_blind,
            "blind_inherited_from_job": source_blind,
            "started_at": started,
            "elapsed_sec": elapsed_sec,
            "parse_error": str(exc),
        }
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        return 5, {
            "ok": False,
            "error_code": "INVALID_WORKER_OUTPUT",
            "message": f"Worker output failed validation: {exc}",
            "next_step": f"Inspect {raw_out_path}.",
        }

    meta = {
        "ok": True,
        "status": "completed",
        "job_id": job_id,
        "role": role,
        "worker_type": wtype,
        "blind": is_blind,
        "blind_inherited_from_job": source_blind,
        "from_job": from_job or None,
        "tier": tier,
        "model": model,
        "observed_model": observed_model,
        "reasoning_effort": effort,
        "clean_room": clean_room_kind,
        "isolated_tempdir": clean_room_kind == "ephemeral_tempdir",
        "started_at": started,
        "elapsed_sec": elapsed_sec,
    }
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    _append_case_log(
        case_dir,
        _format_job_case_log(
            job_id,
            role,
            model,
            is_blind,
            elapsed_sec,
            from_job,
            parsed_result,
            observed_model=observed_model,
        ),
    )

    return 0, {
        "ok": True,
        "job_id": job_id,
        "worker_type": wtype,
        "blind": is_blind,
        "blind_inherited_from_job": source_blind,
        "elapsed_sec": elapsed_sec,
        "model": model,
        "observed_model": observed_model,
        "result_path": str(raw_out_path),
        "result": parsed_result,
    }


def cmd_checkpoint(args: argparse.Namespace) -> int:
    case_dir = Path(args.case).expanduser().resolve()
    brief_path = case_dir / "brief.json"
    if case_dir.is_symlink() or not case_dir.is_dir():
        return _err("MISSING_CASE", f"Case directory not found or symlink rejected: {case_dir}", "Pass a valid --case directory from kit.py init.", 2)

    try:
        cfg, _, _ = _resolve_config()
    except Exception as exc:
        return _err("CONFIG_ERROR", str(exc), "Fix config.local.json.", 2)

    try:
        clean_brief = _validate_brief_and_gate(brief_path, cfg, require_external_send=False)
    except PermissionError as exc:
        return _err("PRIVACY_BLOCKED", str(exc), "Fix brief.json privacy_level.", 3)
    except Exception as exc:
        return _err("BRIEF_INVALID", str(exc), "Fix brief.json before running checkpoint.", 2)

    try:
        state = _load_checkpoint_state(case_dir)
    except Exception as exc:
        return _err("CHECKPOINT_STATE_INVALID", str(exc), "Remove or fix corrupt/symlink checkpoint_state.json.", 2)

    idem_key = (args.idempotency_key or "").strip()
    if idem_key and idem_key in state["seen_keys"]:
        cached = dict(state["seen_keys"][idem_key])
        cached["deduplicated"] = True
        return _emit(cached, 0)

    wall_raw = (args.wall or "").strip()
    if args.all_passed and not wall_raw:
        wall_raw = "all_gates"
    if not wall_raw or len(wall_raw) > 120 or any(ord(ch) < 32 for ch in wall_raw):
        return _err(
            "INVALID_WALL",
            "Field '--wall' must be a non-empty single-line string (<=120 chars).",
            "Pass e.g. --wall 'worst2-size-kb'.",
            2,
        )

    note = (args.note or "").strip()
    if len(note) > 300:
        note = note[:300]

    div_rounds, last_pair = _inspect_case_job_history(case_dir)
    max_consults = _get_max_auto_consults(cfg)
    privacy = str(clean_brief["privacy_level"])
    ext_ok, ready_w, ask_w = _inspect_worker_routing(cfg, privacy)

    if args.all_passed:
        state["seq"] += 1
        gap = max(0, state["seq"] - state["last_consult_seq"])
        state["max_gap_without_consult"] = max(state["max_gap_without_consult"], gap)
        payload: dict[str, Any] = {
            "ok": True,
            "deduplicated": False,
            "seq": state["seq"],
            "wall": wall_raw,
            "all_passed": True,
            "action": "done",
            "consult_due": False,
            "completed_diverge_rounds": div_rounds,
            "max_auto_consults_per_case": max_consults,
            "budget_exhausted": div_rounds >= max_consults,
            "last_run_pair": last_pair,
            "recommended_next_step": (
                f'All target gates passed. Save raw evidence logs in "{case_dir / "evidence"}", '
                f'update case.md verdict, and run `python scripts/kit.py freeze --case "{case_dir}"`.'
            ),
        }
        if idem_key:
            state["seen_keys"][idem_key] = payload
        try:
            _save_checkpoint_state(case_dir, state)
        except Exception as exc:
            return _err("CHECKPOINT_STATE_INVALID", str(exc), "Fix checkpoint_state.json permissions/symlink.", 2)
        return _emit(payload, 0)

    if args.metric is None or not math.isfinite(args.metric):
        return _err(
            "INVALID_METRIC",
            "A finite numeric '--metric <value>' is required unless '--all-passed' is set.",
            "Pass --metric <float> or --all-passed.",
            2,
        )
    metric = float(args.metric)

    target_in = args.target
    if target_in is not None and not math.isfinite(target_in):
        return _err("INVALID_TARGET", "'--target' must be a finite number.", "Pass a finite float for --target.", 2)

    min_delta = float(args.min_delta) if args.min_delta is not None else 0.0
    if not math.isfinite(min_delta) or min_delta < 0.0:
        return _err("INVALID_MIN_DELTA", "'--min-delta' must be a finite number >= 0.", "Pass --min-delta >= 0.", 2)

    prev_wall = state["walls"].get(wall_raw)
    if not isinstance(prev_wall, dict):
        prev_wall = None

    req_dir = (args.direction or "").strip().lower()
    if req_dir and req_dir not in VALID_DIRECTIONS:
        return _err("INVALID_DIRECTION", f"Invalid --direction '{req_dir}'.", "Use 'lower' or 'higher'.", 2)

    if prev_wall is not None:
        saved_dir = str(prev_wall.get("direction") or "lower")
        if req_dir and req_dir != saved_dir:
            return _err(
                "DIRECTION_MISMATCH",
                f"Wall '{wall_raw}' is already tracked with direction='{saved_dir}', cannot switch to '{req_dir}'.",
                "Keep the same direction for this wall or track a different --wall name.",
                2,
            )
        direction = saved_dir
        target = float(target_in) if target_in is not None else prev_wall.get("target")
        prev_best = float(prev_wall["best"]) if prev_wall.get("best") is not None else None
        prev_stall = int(prev_wall.get("stall_streak", 0))
        prev_runs = int(prev_wall.get("runs", 0))
        recent_notes = [str(x) for x in prev_wall.get("recent_notes", []) if isinstance(x, str) and x.strip()]
    else:
        direction = req_dir or "lower"
        target = float(target_in) if target_in is not None else None
        prev_best = None
        prev_stall = 0
        prev_runs = 0
        recent_notes = []

    if prev_best is None:
        improved = True
        new_best = metric
        delta_vs_best = 0.0
        stall_streak = 0
    else:
        # Compare the recorded decimal values, including equality at the
        # requested minimum. Never round a small improvement away for display.
        delta = Decimal(str(metric)) - Decimal(str(prev_best))
        delta_vs_best = float(delta)
        if not math.isfinite(delta_vs_best):
            return _err("INVALID_METRIC", "Delta exceeds the numeric range.", "Rescale this wall's units.", 2)
        gain = -delta if direction == "lower" else delta
        improved = gain > 0 and gain >= Decimal(str(min_delta))
        if improved:
            new_best = metric
            stall_streak = 0
        else:
            new_best = prev_best
            stall_streak = prev_stall + 1

    wall_target_met = False
    if target is not None:
        if direction == "lower":
            wall_target_met = metric <= target
        else:
            wall_target_met = metric >= target
        if wall_target_met:
            stall_streak = 0

    if note:
        if note in recent_notes:
            recent_notes.remove(note)
        recent_notes.append(note)
        recent_notes = recent_notes[-8:]

    state["seq"] += 1
    gap = max(0, state["seq"] - state["last_consult_seq"])
    state["max_gap_without_consult"] = max(state["max_gap_without_consult"], gap)
    best_at_seq = state["seq"] if improved else int(prev_wall.get("best_at_seq", state["seq"])) if prev_wall else state["seq"]

    state["walls"][wall_raw] = {
        "direction": direction,
        "target": target,
        "best": new_best,
        "best_at_seq": best_at_seq,
        "stall_streak": stall_streak,
        "runs": prev_runs + 1,
        "last_metric": metric,
        "last_seq": state["seq"],
        "recent_notes": recent_notes,
    }

    budget_exhausted = div_rounds >= max_consults
    pair_hint = f" Vary pairs/roles from last run ({last_pair}) per worker notes." if (last_pair and len(ready_w) >= 2) else ""
    workers_hint = ", ".join(f"{k}={v}" for k, v in ready_w.items())
    ask_hint = ", ".join(f"{k}={v}" for k, v in ask_w.items())
    ask_suffix = (
        f" Do NOT auto-run manual_or_ask_workers ({ask_hint}); offer the user a 1-line choice if warranted."
        if ask_w
        else ""
    )

    if wall_target_met:
        action = "continue_local"
        consult_due = False
        next_step = (
            f"Wall '{wall_raw}' met target ({metric} vs target {target}). "
            f'If other gates remain, track the next binding wall with `kit.py checkpoint --case "{case_dir}" --wall "<next-wall>" --metric <val>`; '
            f'if all gates pass, run `kit.py checkpoint --case "{case_dir}" --all-passed`.'
        )
    elif stall_streak >= 2:
        if budget_exhausted:
            action = "continue_local_budget_reached"
            consult_due = False
            next_step = (
                f"Binding wall '{wall_raw}' stalled for {stall_streak} consecutive rounds (best={new_best}), "
                f"and auto-consult budget is reached ({div_rounds}/{max_consults} diverge rounds). "
                "Do NOT prematurely abandon the task: continue evidence-backed local experiments if promising leads remain, "
                f'or use manual `kit.py prompt --case "{case_dir}" --role diverge --blind` / ask the user before running extra external calls.'
            )
        elif ext_ok and ready_w:
            action = "consult_auto"
            consult_due = True
            next_step = (
                f"Binding wall '{wall_raw}' stalled for {stall_streak} consecutive rounds (best={new_best}, latest={metric}). "
                "STOP solo guessing on this wall; update clean_problem + observed_anomalies (including eliminated approaches in eliminated_attempts + measured metrics, zero file/function names) "
                f'via `kit.py init --json-stdin --update --case "{case_dir}"`, then run `python scripts/kit.py run --case "{case_dir}" --role diverge --blind --with-critic '
                f"--tier <auto-tier> --critic-tier <auto-critic-tier>` within user authorization using ONLY ready_workers ({workers_hint}).{pair_hint}{ask_suffix}"
            )
        elif ext_ok and ask_w:
            action = "consult_ask_user"
            consult_due = True
            next_step = (
                f"Binding wall '{wall_raw}' stalled for {stall_streak} consecutive rounds (best={new_best}). "
                f"All ready workers require explicit confirmation ({ask_hint}); ask the user in 1 line before running `kit.py run`, "
                f'or use an authorized clean-context subagent / `python scripts/kit.py prompt --case "{case_dir}" --role diverge --blind`.'
            )
        else:
            action = "consult_manual_or_subagent"
            consult_due = True
            next_step = (
                f"Binding wall '{wall_raw}' stalled for {stall_streak} consecutive rounds (best={new_best}; external workers unavailable/blocked for privacy={privacy}). "
                "STOP solo guessing; only if authorized, delegate divergence + critique to a clean-context subagent with black-box anomalies + eliminated_attempts, "
                f'or run `python scripts/kit.py prompt --case "{case_dir}" --role diverge --blind`.'
            )
    else:
        action = "continue_local"
        consult_due = False
        target_part = f", target={target}" if target is not None else ""
        next_step = (
            f"Wall '{wall_raw}' progress logged (best={new_best}, latest={metric}{target_part}, stall_streak={stall_streak}/2). "
            f'Continue iterating locally and log the next comparable result via `python scripts/kit.py checkpoint --case "{case_dir}" --wall "{wall_raw}" --metric <val> --note "<approach>"`.'
        )

    payload = {
        "ok": True,
        "deduplicated": False,
        "seq": state["seq"],
        "wall": wall_raw,
        "direction": direction,
        "metric": metric,
        "target": target,
        "best_so_far": new_best,
        "delta_vs_best": delta_vs_best,
        "improved": improved,
        "wall_target_met": wall_target_met,
        "stall_streak": stall_streak,
        "runs_on_wall": prev_runs + 1,
        "action": action,
        "consult_due": consult_due,
        "completed_diverge_rounds": div_rounds,
        "max_auto_consults_per_case": max_consults,
        "budget_exhausted": budget_exhausted,
        "last_run_pair": last_pair,
        "eliminated_attempts": recent_notes,
        "external_workers_allowed": ext_ok,
        "ready_workers": ready_w,
        "manual_or_ask_workers": ask_w,
        "recommended_next_step": next_step,
    }
    if idem_key:
        state["seen_keys"][idem_key] = payload
    try:
        _save_checkpoint_state(case_dir, state)
    except Exception as exc:
        return _err("CHECKPOINT_STATE_INVALID", str(exc), "Fix checkpoint_state.json permissions/symlink.", 2)
    return _emit(payload, 0)


def cmd_run(args: argparse.Namespace) -> int:
    case_dir = Path(args.case).expanduser().resolve()
    brief_path = case_dir / "brief.json"
    if args.with_critic and (args.role != "diverge" or args.from_job):
        return _err("INVALID_ARGS", "--with-critic requires --role diverge and cannot be combined with --from-job.", "Run with --role diverge without --from-job.", 2)
    if args.role == "critic" and not args.from_job:
        return _err("MISSING_FROM_JOB", "Role 'critic' requires --from-job <job-id>.", "Specify a completed prior job ID via --from-job.", 2)

    try:
        cfg, _, _ = _resolve_config()
    except Exception as exc:
        return _err("CONFIG_ERROR", str(exc), "Fix config.local.json.", 2)

    try:
        clean_brief = _validate_brief_and_gate(brief_path, cfg, require_external_send=False)
        critic_tier = args.critic_tier or args.tier
        tiers_to_gate = [args.tier, critic_tier] if args.with_critic else [args.tier]
        for gt in tiers_to_gate:
            block_msg = _check_tier_privacy_gate(cfg, gt, clean_brief["privacy_level"])
            if block_msg is not None:
                raise PermissionError(block_msg)
        if args.from_job:
            _extract_stripped_proposals(case_dir, args.from_job)
    except PermissionError as exc:
        return _err(
            "PRIVACY_BLOCKED",
            str(exc),
            "Keep working locally in Solo mode (or use a verified localhost L3 worker), switch to a worker allowed for this privacy level, or abstract the problem into a new L1/L2 brief.",
            3,
        )
    except Exception as exc:
        return _err("BRIEF_INVALID", str(exc), "Fix brief.json fields (or --from-job ID) before running.", 2)

    todo_err = _assert_brief_complete(clean_brief)
    if todo_err:
        return _err(
            "BRIEF_INCOMPLETE",
            todo_err,
            "Fill clean_problem_statement, goal, and specified_how before invoking an external worker.",
            2,
        )

    _, _, cfg_err1 = _validate_worker_config(cfg, args.tier)
    if cfg_err1 is not None:
        return _emit(cfg_err1[1], cfg_err1[0])

    if args.with_critic:
        _, _, cfg_err2 = _validate_worker_config(cfg, critic_tier)
        if cfg_err2 is not None:
            return _emit(cfg_err2[1], cfg_err2[0])

    if _is_windowsapps_python():
        _warn("WindowsApps Python alias detected; use real Python executable if CLI auth fails.")

    rc1, p1 = _run_worker_once(case_dir, cfg, clean_brief, args.role, args.tier, bool(args.blind), args.from_job)
    if not args.with_critic or rc1 != 0 or not p1.get("ok"):
        if rc1 == 0 and p1.get("ok"):
            if args.role in ("diverge", "critic"):
                _reset_checkpoint_stall_after_consult(case_dir)
            div_rounds, last_pair = _inspect_case_job_history(case_dir)
            p1["completed_diverge_rounds"] = div_rounds
            p1["last_run_pair"] = last_pair
            p1["recommended_next_step"] = _build_run_guidance(
                case_dir, cfg, str(clean_brief["privacy_level"]), div_rounds, last_pair
            )
        return _emit(p1, rc1)

    div_jid = str(p1["job_id"])
    rc2, p2 = _run_worker_once(case_dir, cfg, clean_brief, "critic", critic_tier, False, div_jid)
    if rc2 != 0 or not p2.get("ok"):
        return _emit(
            {
                "ok": False,
                "error_code": p2.get("error_code", "CRITIC_FAILED"),
                "message": f"Stage 1 (diverge) succeeded ({div_jid}), but Stage 2 (critic) failed: {p2.get('message', '')}",
                "next_step": (p2["next_step"] if p2.get("error_code") == "BLIND_INPUT_INVALID"
                              else f"Retry critic directly with `--role critic --from-job {div_jid} --tier {critic_tier}`."),
                "diverge_job_id": div_jid,
                "diverge_result_path": p1["result_path"],
                "critic_error": p2,
            },
            rc2 if rc2 != 0 else 5,
        )

    _reset_checkpoint_stall_after_consult(case_dir)
    div_rounds, last_pair = _inspect_case_job_history(case_dir)
    return _emit(
        {
            "ok": True,
            "pipeline": "diverge_then_critic",
            "blind": p2["blind"],
            "diverge_job_id": div_jid,
            "critic_job_id": p2["job_id"],
            "total_elapsed_sec": round(float(p1["elapsed_sec"]) + float(p2["elapsed_sec"]), 2),
            "completed_diverge_rounds": div_rounds,
            "last_run_pair": last_pair,
            "recommended_next_step": _build_run_guidance(
                case_dir, cfg, str(clean_brief["privacy_level"]), div_rounds, last_pair
            ),
            "diverge": p1,
            "critic": p2,
        },
        0,
    )


def _hash_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _collect_evidence_files(ev_dir: Path) -> list[Path]:
    if ev_dir.is_symlink():
        raise ValueError(f"Symlink evidence directory rejected: {ev_dir}")
    collected: list[Path] = []
    for root, dirs, files in os.walk(ev_dir, followlinks=False):
        root_path = Path(root)
        for d in dirs:
            dp = root_path / d
            if dp.is_symlink():
                raise ValueError(f"Symlink directory rejected inside evidence: {dp}")
        for fn in files:
            fp = root_path / fn
            if fp.is_symlink():
                raise ValueError(f"Symlink file rejected inside evidence: {fp}")
            if fp.is_file():
                collected.append(fp)
    return sorted(collected)


def cmd_freeze(args: argparse.Namespace) -> int:
    case_dir = Path(args.case).expanduser().resolve()
    ev_dir = case_dir / "evidence"
    manifest_path = case_dir / "evidence_manifest.json"

    if not ev_dir.is_dir():
        return _err("MISSING_EVIDENCE_DIR", f"No evidence directory at {ev_dir}", "Place raw logs/captures in evidence/ first.", 2)

    try:
        files = _collect_evidence_files(ev_dir)
    except ValueError as exc:
        return _err("SYMLINK_REJECTED", str(exc), "Replace symlinks in evidence/ with real copies before freezing/checking.", 2)

    if args.check:
        if manifest_path.is_symlink():
            return _err("SYMLINK_REJECTED", f"Symlink manifest rejected: {manifest_path}", "Remove symlink manifest.", 2)
        if not manifest_path.is_file():
            return _err("MISSING_MANIFEST", f"No manifest found at {manifest_path}", "Run `kit.py freeze` without --check first.", 4)
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return _err("INVALID_MANIFEST", f"Manifest JSON parse error: {exc}", "Regenerate manifest with `kit.py freeze --force`.", 4)
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list) or not manifest["files"]:
            return _err("INVALID_MANIFEST", "Manifest missing non-empty 'files' list.", "Regenerate manifest with `kit.py freeze --force`.", 4)
        recorded: dict[str, dict[str, Any]] = {}
        for item in manifest["files"]:
            if not isinstance(item, dict):
                return _err("INVALID_MANIFEST", "Manifest entry must be an object.", "Regenerate manifest.", 4)
            rp = item.get("rel_path")
            sb = item.get("size_bytes")
            sh = item.get("sha256")
            if not isinstance(rp, str) or not rp or isinstance(sb, bool) or not isinstance(sb, int) or not isinstance(sh, str) or not sh:
                return _err("INVALID_MANIFEST", "Manifest entry missing valid rel_path/size_bytes/sha256.", "Regenerate manifest.", 4)
            recorded[rp] = item

        current_rels = set()
        mismatches: list[str] = []

        for f in files:
            rel = f.relative_to(ev_dir).as_posix()
            current_rels.add(rel)
            if rel not in recorded:
                mismatches.append(f"UNRECORDED_FILE: {rel}")
                continue
            actual_sha = _hash_file(f)
            actual_size = f.stat().st_size
            if actual_sha != recorded[rel]["sha256"] or actual_size != recorded[rel]["size_bytes"]:
                mismatches.append(f"MODIFIED: {rel}")

        for rel in sorted(set(recorded.keys()) - current_rels):
            mismatches.append(f"DELETED: {rel}")

        if mismatches:
            return _emit(
                {
                    "ok": False,
                    "error_code": "EVIDENCE_TAMPERED",
                    "mismatches": mismatches,
                },
                exit_code=4,
            )
        return _emit(
            {
                "ok": True,
                "verified_files": len(recorded),
                "frozen_at": manifest.get("frozen_at"),
            },
            0,
        )

    if not files:
        return _err("EMPTY_EVIDENCE", f"Evidence directory {ev_dir} has 0 files.", "Save raw logs/measurements in evidence/ before freezing.", 2)

    if manifest_path.exists() and not args.force:
        return _err(
            "MANIFEST_EXISTS",
            f"Evidence manifest already exists at {manifest_path}. Refusing to overwrite sealed evidence.",
            "Run `kit.py freeze --check` to verify integrity, or pass `--force` only when intentionally resealing.",
            2,
        )

    entries = []
    for f in files:
        entries.append(
            {
                "rel_path": f.relative_to(ev_dir).as_posix(),
                "size_bytes": f.stat().st_size,
                "sha256": _hash_file(f),
            }
        )

    manifest = {
        "case_dir": str(case_dir),
        "frozen_at": _utc_now(),
        "files": entries,
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    ev_lines = [f"### [Frozen Evidence] {manifest['frozen_at']} ({len(entries)} files)"]
    for ent in entries:
        ev_lines.append(f"- `{ent['rel_path']}` ({ent['size_bytes']} B, sha256=`{ent['sha256']}`)")
    _append_case_log(case_dir, "\n".join(ev_lines))

    freeze_payload: dict[str, Any] = {
        "ok": True,
        "frozen_files": len(entries),
        "manifest_path": str(manifest_path),
    }
    cp_sum = _summarize_checkpoint_state(case_dir)
    if cp_sum is not None:
        freeze_payload["checkpoint_summary"] = cp_sum
    return _emit(freeze_payload, 0)


def build_parser() -> argparse.ArgumentParser:
    epilog = (
        "Exit codes:\n"
        "  0 = success\n"
        "  2 = invalid input / incomplete brief / case mismatch\n"
        "  3 = privacy gate blocked external send (L3 / unapproved L2)\n"
        "  4 = missing CLI or evidence tamper/manifest failure\n"
        "  5 = external worker timeout / error / schema mismatch"
    )
    p = argparse.ArgumentParser(
        prog="kit.py",
        description="uncanon helper CLI (pure Python stdlib, fail-closed)",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = p.add_subparsers(dest="subcommand", required=True)

    sp_doc = sub.add_parser("doctor", help="Read-only environment & harness sync check")
    sp_doc.set_defaults(func=cmd_doctor)

    sp_init = sub.add_parser("init", help="Create, reuse, or update a case in the central cases/ store")
    sp_init.add_argument("--case", help="Exact case directory under cases_root for --update, instead of --slug")
    sp_init.add_argument("--slug", default="", help="Short lowercase hyphenated slug")
    sp_init.add_argument("--title", default="", help="Case title (required on initial creation unless raw_request set)")
    sp_init.add_argument("--json-stdin", action="store_true", help="Read brief fields from a UTF-8 JSON object on stdin")
    sp_init.add_argument("--update", action="store_true", help="Update an existing case by path or unique slug across dates; never create")
    sp_init.add_argument("--raw-request", default="", help="Exact user prompt")
    sp_init.add_argument("--clean-problem", default="", help="Implementation-free black-box problem statement")
    sp_init.add_argument("--goal", default="", help="End outcome that must hold")
    sp_init.add_argument("--specified-how", default="", help="Method assumed in the initial phrasing")
    sp_init.add_argument("--target-env", default="", help="Everyday target environment")
    sp_init.add_argument("--constraint", action="append", default=[], help="Known constraint (repeatable)")
    sp_init.add_argument("--anomaly", action="append", default=[], help="Implementation-free real-test anomaly for Round-2 (repeatable; no filenames/function names)")
    sp_init.add_argument("--shift-constraint", default="", help="Operational constraint to shift for off-frame lane")
    sp_init.add_argument("--privacy", default="", help="L1, L2 (default), or L3")
    sp_init.add_argument("--scene", default="", help="A (default), B, C, or D")
    sp_init.add_argument("--target-repo", default="", help="Optional source repo path")
    sp_init.add_argument("--reuse-existing", action="store_true", help="Idempotently return existing case if matching")
    sp_init.set_defaults(func=cmd_init)

    sp_cp = sub.add_parser("checkpoint", help="Record binding-gate progress and mechanically trigger continue_local / consult_auto / done")
    sp_cp.add_argument("--case", required=True, help="Path to case directory")
    sp_cp.add_argument("--wall", default="", help="Binding-gate / structural wall identifier (keep identical across tried methods)")
    sp_cp.add_argument("--metric", type=float, default=None, help="Comparable numeric measurement on this wall")
    sp_cp.add_argument("--target", type=float, default=None, help="Optional target threshold on this wall (persisted per wall)")
    sp_cp.add_argument("--direction", default="", help="Improvement direction: lower (default) or higher")
    sp_cp.add_argument("--min-delta", type=float, default=0.0, help="Positive gain over best_so_far must reach this minimum (default: 0.0)")
    sp_cp.add_argument("--note", default="", help="Short black-box description of the approach tried in this round")
    sp_cp.add_argument("--all-passed", action="store_true", help="Mark all target gates passed (returns action='done')")
    sp_cp.add_argument("--idempotency-key", default="", help="Optional key to avoid double-counting retried submissions")
    sp_cp.set_defaults(func=cmd_checkpoint)

    sp_prompt = sub.add_parser("prompt", help="Output a neutral copy-paste prompt block for manual AI use")
    sp_prompt.add_argument("--case", required=True, help="Path to case directory")
    sp_prompt.add_argument("--role", choices=sorted(VALID_ROLES), default="diverge")
    sp_prompt.add_argument("--blind", action="store_true", help="Hide raw_request, specified_how and case_id; block detected code identifiers")
    sp_prompt.add_argument("--from-job", default="", help="Completed prior job ID (required for critic; inherits --blind)")
    sp_prompt.set_defaults(func=cmd_prompt)

    sp_run = sub.add_parser("run", help="Run isolated clean-room worker(s) and auto-log results to case.md")
    sp_run.add_argument("--case", required=True, help="Path to case directory")
    sp_run.add_argument("--role", choices=sorted(VALID_ROLES), default="diverge")
    sp_run.add_argument("--tier", default="fast", help="Worker key under 'workers' in config (default: fast; any configured name)")
    sp_run.add_argument("--blind", action="store_true", help="Hide raw_request, specified_how and case_id; block detected code identifiers")
    sp_run.add_argument("--from-job", default="", help="Completed prior job ID (required for critic; inherits --blind)")
    sp_run.add_argument("--with-critic", action="store_true", help="Run Stage 1 diverge then automatically run stripped Stage 2 critic")
    sp_run.add_argument("--critic-tier", default="", help="Optional worker key override for Stage 2 critic (defaults to --tier)")
    sp_run.set_defaults(func=cmd_run)

    sp_freeze = sub.add_parser("freeze", help="Freeze or verify SHA-256 hashes of raw evidence (rejects symlinks)")
    sp_freeze.add_argument("--case", required=True, help="Path to case directory")
    sp_freeze.add_argument("--check", action="store_true", help="Verify existing evidence_manifest.json")
    sp_freeze.add_argument("--force", action="store_true", help="Explicitly overwrite an existing evidence_manifest.json")
    sp_freeze.set_defaults(func=cmd_freeze)

    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            reconf(encoding="utf-8", errors="replace")
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    # Older argparse treats a negative exponent-form value as another option.
    if argv[:1] == ["checkpoint"]:
        for i in range(len(argv) - 2, 0, -1):
            if argv[i] in ("--metric", "--target", "--min-delta") and re.fullmatch(
                r"-(?:\d+\.?\d*|\.\d+)[eE][+-]?\d+", argv[i + 1]
            ):
                argv[i:i + 2] = [f"{argv[i]}={argv[i + 1]}"]
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
