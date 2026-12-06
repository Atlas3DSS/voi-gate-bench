#!/usr/bin/env python3
"""Pure-stdlib Value-of-Information (VOI) verification-gate replay engine.

Computes measured gate runtime/cost C_g, base defect rate p, standalone recall
TPR_g, false-positive rate FPR_g, false-discovery rate FDR_g, marginal
conditional lift TPR(g2 | g1=pass), incremental lift DeltaTPR(g2 | g1),
alert-fatigue sensitivity, and exact break-even escaped-bug cost L_esc*
directly from two real unedited datasets (or a user-provided CSV).

Core equation:
    DeltaCost(g) = C_g + (1 - p) * FPR_g * C_fp - p * TPR_eff(g, alpha) * L_esc
    TPR_eff(g, alpha) = TPR_g / (1 + alpha * FDR_g)
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import csv
import hashlib
import json
import math
import os
import re
import stat
from datetime import datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "voi-gate-bench-replay-v1"
SCHEMA_SEMVER = "1.0.0"
FATIGUE_SWEEP_ALPHAS = (0.0, 0.5, 1.0, 2.0, 4.0)

DEFAULT_DATASET_A_ASSUMPTIONS = {
    "cost_unit": "minutes",
    "escaped_defect_cost_L_esc": 120.0,
    "false_alarm_cost_C_fp": 15.0,
    "alert_fatigue_alpha": 0.0,
    "primary_gate": "build (ubuntu-py310-xdist)",
    "gate_cost_source": "measured_wall_clock_minutes_from_raw_github_actions_timestamps",
}

DEFAULT_DATASET_B_ASSUMPTIONS = {
    "cost_unit": "minutes",
    "escaped_defect_cost_L_esc": 240.0,
    "false_alarm_cost_C_fp": 15.0,
    "alert_fatigue_alpha": 0.0,
    "primary_gate": "disjoint_blocker_audit",
    "gate_cost_source": "user_assumption_unmeasured_in_raw_ledger",
    "assumed_gate_costs_minutes": {
        "builder_unit_tests": 0.5,
        "builder_shipped_verifier": 1.0,
        "disjoint_blocker_audit": 15.0,
        "strict_zero_caveat_stop_gate": 5.0,
    },
}

CSV_TEMPLATE = (
    "run_id,gate,cost_minutes,flagged,true_defect\n"
    "run-001,fast_lint,0.5,1,1\n"
    "run-001,slow_matrix,8.0,1,1\n"
    "run-001,flaky_e2e,4.0,1,1\n"
    "run-002,fast_lint,0.5,0,0\n"
    "run-002,slow_matrix,8.0,0,0\n"
    "run-002,flaky_e2e,4.0,1,0\n"
    "run-003,fast_lint,0.5,0,1\n"
    "run-003,slow_matrix,8.0,0,1\n"
    "run-003,flaky_e2e,4.0,0,1\n"
    "run-004,fast_lint,0.5,0,0\n"
    "run-004,slow_matrix,8.0,0,0\n"
    "run-004,flaky_e2e,4.0,0,0\n"
)


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key rejected: {key!r}")
        obj[key] = val
    return obj


def strict_json_loads(text: str) -> Any:
    """Parse JSON strictly: disallow NaN/Infinity and duplicate object keys."""
    return json.loads(
        text,
        parse_constant=_reject_non_finite_constant,
        object_pairs_hook=_reject_duplicate_keys,
    )


def strict_finite_number(value: Any, name: str, *, min_value: float | None = None) -> float:
    """Validate a finite numeric scalar (rejects booleans, strings, NaN, Inf)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number, got {type(value).__name__}")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite, got {value!r}")
    if min_value is not None and num < min_value:
        raise ValueError(f"{name} must be >= {min_value}, got {num}")
    return num


def strict_int(value: Any, name: str, *, min_value: int | None = None) -> int:
    """Validate a strict integer (rejects booleans, floats, strings)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    if min_value is not None and value < min_value:
        raise ValueError(f"{name} must be >= {min_value}, got {value}")
    return value


def safe_regular_file(path: Path, root_dir: Path | None = None) -> Path:
    """Verify path is a regular single-link file with zero symlink ancestors."""
    if not isinstance(path, Path):
        path = Path(path)
    raw_parts = path.parts
    if ".." in raw_parts:
        raise ValueError(f"Parent traversal rejected: {path}")
    if root_dir is not None:
        root_abs = Path(os.path.abspath(str(root_dir)))
        cur_check = Path("/")
        for part in root_abs.parts[1:]:
            cur_check = cur_check / part
            st = os.lstat(cur_check)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Symlink ancestor in root rejected: {cur_check}")
        target_abs = Path(os.path.abspath(str(path)))
        try:
            rel = target_abs.relative_to(root_abs)
        except ValueError as exc:
            raise ValueError(f"Path escapes root_dir: {path}") from exc
        walk = root_abs
        for part in rel.parts:
            walk = walk / part
            st = os.lstat(walk)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Symlink component rejected: {walk}")
        final_st = os.lstat(target_abs)
    else:
        target_abs = Path(os.path.abspath(str(path)))
        walk = Path("/")
        for part in target_abs.parts[1:]:
            walk = walk / part
            st = os.lstat(walk)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Symlink component rejected: {walk}")
        final_st = os.lstat(target_abs)
    if not stat.S_ISREG(final_st.st_mode):
        raise ValueError(f"Non-regular file rejected: {path}")
    if final_st.st_nlink != 1:
        raise ValueError(f"Hardlinked file rejected (st_nlink={final_st.st_nlink}): {path}")
    return target_abs


def sha256_file(path: Path, root_dir: Path | None = None) -> tuple[str, int]:
    """Compute SHA-256 hex digest and byte length of a verified regular file."""
    checked = safe_regular_file(path, root_dir=root_dir)
    h = hashlib.sha256()
    total = 0
    with open(checked, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def load_strict_json_file(path: Path, root_dir: Path | None = None) -> Any:
    """Read UTF-8 JSON from a safe regular file with strict parsing."""
    checked = safe_regular_file(path, root_dir=root_dir)
    text = checked.read_text(encoding="utf-8")
    return strict_json_loads(text)


def load_strict_jsonl_file(path: Path, root_dir: Path | None = None) -> list[dict[str, Any]]:
    """Read UTF-8 JSONL from a safe regular file with strict parsing per line."""
    checked = safe_regular_file(path, root_dir=root_dir)
    rows: list[dict[str, Any]] = []
    with open(checked, "r", encoding="utf-8") as fh:
        for idx, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            item = strict_json_loads(line)
            if not isinstance(item, dict):
                raise ValueError(f"{path}:{idx}: expected JSON object")
            rows.append(item)
    return rows


def round6(value: float | None) -> float | None:
    if value is None:
        return None
    return round(float(value), 6)


def parse_iso_utc(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def compute_voi_metrics(
    *,
    cost_c_g: float,
    base_rate_p: float,
    tpr: float,
    fpr: float,
    fdr: float,
    l_esc: float,
    c_fp: float,
    alpha: float,
) -> dict[str, Any]:
    """Evaluate exact VOI equation, break-even L_esc*, and alert-fatigue sweep."""
    c_g = strict_finite_number(cost_c_g, "cost_c_g", min_value=0.0)
    p = strict_finite_number(base_rate_p, "base_rate_p", min_value=0.0)
    tpr_v = strict_finite_number(tpr, "tpr", min_value=0.0)
    fpr_v = strict_finite_number(fpr, "fpr", min_value=0.0)
    fdr_v = strict_finite_number(fdr, "fdr", min_value=0.0)
    l_v = strict_finite_number(l_esc, "l_esc", min_value=0.0)
    cfp_v = strict_finite_number(c_fp, "c_fp", min_value=0.0)
    a_v = strict_finite_number(alpha, "alpha", min_value=0.0)

    if p > 1.0 or tpr_v > 1.0 or fpr_v > 1.0 or fdr_v > 1.0:
        raise ValueError("Probabilities p, tpr, fpr, fdr must be <= 1.0")

    # Bayes-consistent False Discovery Rate: FDR = (1-p)*FPR / (p*TPR + (1-p)*FPR)
    # Algebraically identical to FP / (TP + FP) on single-cohort matrices and
    # dimensionally consistent when p, TPR, and FPR come from coupled ledgers.
    alert_rate = p * tpr_v + (1.0 - p) * fpr_v
    fdr_bayes = ((1.0 - p) * fpr_v) / alert_rate if alert_rate > 0.0 else 0.0
    if abs(fdr_v - fdr_bayes) > 1e-5:
        raise ValueError(f"fdr ({fdr_v}) inconsistent with Bayes FDR ({fdr_bayes})")

    tpr_eff = tpr_v / (1.0 + a_v * fdr_v)
    fp_term = (1.0 - p) * fpr_v * cfp_v
    avoided_loss = p * tpr_eff * l_v
    delta_cost = c_g + fp_term - avoided_loss
    denom = p * tpr_eff
    breakeven = (c_g + fp_term) / denom if denom > 0.0 else None

    sweep: list[dict[str, Any]] = []
    for a_step in FATIGUE_SWEEP_ALPHAS:
        t_eff = tpr_v / (1.0 + a_step * fdr_v)
        dc = c_g + fp_term - p * t_eff * l_v
        be = (c_g + fp_term) / (p * t_eff) if (p * t_eff) > 0.0 else None
        sweep.append(
            {
                "alpha": a_step,
                "tpr_eff": round6(t_eff),
                "delta_cost": round6(dc),
                "breakeven_L_esc": round6(be),
            }
        )

    return {
        "tpr_eff": round6(tpr_eff),
        "false_alarm_cost_term": round6(fp_term),
        "expected_avoided_loss": round6(avoided_loss),
        "delta_cost": round6(delta_cost),
        "breakeven_L_esc": round6(breakeven),
        "alert_fatigue_sweep": sweep,
    }


def classify_regime(
    *,
    delta_cost: float,
    catches: int,
    marginal_catches: int | None,
    fpr: float,
    is_primary: bool,
) -> tuple[str, str]:
    """Return (regime_code, reason_tag) strictly from measured+evaluated VOI."""
    effective_catches = catches if is_primary else (marginal_catches if marginal_catches is not None else catches)
    if delta_cost < 0.0 and effective_catches > 0:
        return "regime_1_clear_win", "net_cost_reduction"
    if not is_primary and marginal_catches == 0 and fpr > 0.0:
        return "regime_2_net_drag", "redundant_and_noisy_fpr"
    if not is_primary and marginal_catches == 0:
        return "regime_2_net_drag", "redundant_zero_marginal_lift"
    if effective_catches == 0 and fpr > 0.0:
        return "regime_2_net_drag", "zero_catches_and_false_alarms"
    if effective_catches == 0:
        return "regime_2_net_drag", "zero_observed_catches"
    if fpr >= 0.10:
        return "regime_2_net_drag", "high_fpr_overhead"
    return "regime_2_net_drag", "below_breakeven_threshold"


def _evaluate_run_matrix(
    *,
    dataset_id: str,
    title: str,
    runs: list[dict[str, Any]],
    gate_names: list[str],
    gate_durations_minutes: dict[str, list[float]],
    primary_gate: str,
    l_esc: float,
    c_fp: float,
    alpha: float,
    cost_source: str,
    source_files: list[dict[str, Any]],
    provenance_summary: dict[str, Any],
    escape_note: str,
) -> dict[str, Any]:
    """Shared deterministic evaluator for per-run binary matrices (Dataset A & CSV)."""
    n_runs = len(runs)
    if n_runs == 0:
        raise ValueError(f"{dataset_id}: zero runs available")
    n_defect = sum(1 for r in runs if r["defect"])
    n_clean = n_runs - n_defect
    base_rate_p = n_defect / n_runs

    if primary_gate not in gate_names:
        primary_gate = gate_names[0]

    # Primary gate outcomes per run
    primary_flags = {r["run_id"]: (primary_gate in r["failed_gates"]) for r in runs}
    primary_missed_defects = [r for r in runs if r["defect"] and not primary_flags[r["run_id"]]]
    primary_passed_clean = [r for r in runs if (not r["defect"]) and not primary_flags[r["run_id"]]]

    measured_gates: list[dict[str, Any]] = []
    evaluated_gates: list[dict[str, Any]] = []

    for g in gate_names:
        durs = gate_durations_minutes.get(g, [])
        if not durs:
            raise ValueError(f"{dataset_id}: gate {g!r} has zero duration observations")
        mean_min = sum(durs) / len(durs)
        sorted_durs = sorted(durs)
        mid = len(sorted_durs) // 2
        median_min = (
            sorted_durs[mid]
            if len(sorted_durs) % 2 == 1
            else 0.5 * (sorted_durs[mid - 1] + sorted_durs[mid])
        )

        tp = fp = fn = tn = 0
        marg_tp = marg_fp = 0
        for r in runs:
            flagged = g in r["failed_gates"]
            defect = r["defect"]
            p_flagged = primary_flags[r["run_id"]]
            if defect and flagged:
                tp += 1
                if not p_flagged:
                    marg_tp += 1
            elif defect and not flagged:
                fn += 1
            elif (not defect) and flagged:
                fp += 1
                if not p_flagged:
                    marg_fp += 1
            else:
                tn += 1

        tpr = tp / n_defect if n_defect > 0 else 0.0
        fpr = fp / n_clean if n_clean > 0 else 0.0
        alert_rate = base_rate_p * tpr + (1.0 - base_rate_p) * fpr
        fdr = ((1.0 - base_rate_p) * fpr) / alert_rate if alert_rate > 0.0 else 0.0

        is_primary = g == primary_gate
        if is_primary:
            cond_tpr_given_g1_pass = None
            delta_tpr = tpr
            delta_fpr = fpr
            effective_marg_tp: int | None = None
        else:
            cond_tpr_given_g1_pass = (
                marg_tp / len(primary_missed_defects) if len(primary_missed_defects) > 0 else None
            )
            delta_tpr = marg_tp / n_defect if n_defect > 0 else 0.0
            delta_fpr = marg_fp / n_clean if n_clean > 0 else 0.0
            effective_marg_tp = marg_tp

        measured_gates.append(
            {
                "gate": g,
                "n_runs_observed": len(durs),
                "mean_cost_minutes": round6(mean_min),
                "median_cost_minutes": round6(median_min),
                "mean_duration_seconds": round6(mean_min * 60.0),
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "tn": tn,
                "tpr": round6(tpr),
                "fpr": round6(fpr),
                "fdr": round6(fdr),
                "is_default_primary": is_primary,
                "marginal_new_tp_after_primary": effective_marg_tp,
                "marginal_new_fp_after_primary": None if is_primary else marg_fp,
                "conditional_tpr_given_primary_pass": round6(cond_tpr_given_g1_pass),
                "incremental_delta_tpr_after_primary": round6(delta_tpr),
                "incremental_delta_fpr_after_primary": round6(delta_fpr),
                "cost_source": cost_source,
            }
        )

        standalone_voi = compute_voi_metrics(
            cost_c_g=mean_min,
            base_rate_p=base_rate_p,
            tpr=tpr,
            fpr=fpr,
            fdr=fdr,
            l_esc=l_esc,
            c_fp=c_fp,
            alpha=alpha,
        )
        marginal_voi = (
            standalone_voi
            if is_primary
            else compute_voi_metrics(
                cost_c_g=mean_min,
                base_rate_p=base_rate_p,
                tpr=delta_tpr,
                fpr=delta_fpr,
                fdr=(
                    ((1.0 - base_rate_p) * delta_fpr)
                    / (base_rate_p * delta_tpr + (1.0 - base_rate_p) * delta_fpr)
                    if (base_rate_p * delta_tpr + (1.0 - base_rate_p) * delta_fpr) > 0.0
                    else 0.0
                ),
                l_esc=l_esc,
                c_fp=c_fp,
                alpha=alpha,
            )
        )
        decision_delta = marginal_voi["delta_cost"]
        regime, reason = classify_regime(
            delta_cost=float(decision_delta),
            catches=tp,
            marginal_catches=effective_marg_tp,
            fpr=fpr,
            is_primary=is_primary,
        )
        evaluated_gates.append(
            {
                "gate": g,
                "role": "primary_gate_g1" if is_primary else "candidate_gate_g2_after_g1",
                "standalone": standalone_voi,
                "marginal_after_primary": marginal_voi,
                "regime": regime,
                "regime_reason": reason,
            }
        )

    # Regime 3 real escape examples (concrete defects that slipped past passing gates)
    escape_examples: list[dict[str, Any]] = []
    for r in runs:
        if not r["defect"]:
            continue
        passed_gates = [g for g in gate_names if g not in r["failed_gates"]]
        if len(passed_gates) > 0:
            entry: dict[str, Any] = {
                "run_id": r["run_id"],
                "n_gates_passed_despite_defect": len(passed_gates),
                "n_gates_flagged": len(r["failed_gates"]),
                "flagged_by": sorted(r["failed_gates"]),
                "slipped_past_primary_gate": primary_gate not in r["failed_gates"],
            }
            if "head_branch" in r:
                entry["head_branch"] = r["head_branch"]
            if "head_sha" in r:
                entry["head_sha"] = r["head_sha"]
            if "check_html_url" in r:
                entry["evidence_url"] = r["check_html_url"]
            escape_examples.append(entry)
    escape_examples.sort(
        key=lambda x: (not x["slipped_past_primary_gate"], -x["n_gates_passed_despite_defect"], x["run_id"])
    )

    # Real false-alarm examples (gates that failed on clean runs)
    false_alarm_examples: list[dict[str, Any]] = []
    for r in runs:
        if r["defect"]:
            continue
        for g in sorted(r["failed_gates"]):
            fa_entry: dict[str, Any] = {
                "run_id": r["run_id"],
                "gate": g,
            }
            if "head_branch" in r:
                fa_entry["head_branch"] = r["head_branch"]
            if "job_urls" in r and g in r["job_urls"]:
                fa_entry["evidence_url"] = r["job_urls"][g]
            false_alarm_examples.append(fa_entry)

    regime1 = [e["gate"] for e in evaluated_gates if e["regime"] == "regime_1_clear_win"]
    regime2 = [e["gate"] for e in evaluated_gates if e["regime"] == "regime_2_net_drag"]

    compact_runs = [
        {
            "run_id": r["run_id"],
            "defect": r["defect"],
            "failed_gates": sorted(r["failed_gates"]),
            **({"head_branch": r["head_branch"]} if "head_branch" in r else {}),
            **({"head_sha": r["head_sha"]} if "head_sha" in r else {}),
            **({"evidence_url": r["check_html_url"]} if "check_html_url" in r else {}),
        }
        for r in runs
    ]

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_SEMVER,
        "dataset_id": dataset_id,
        "title": title,
        "certifies_zero_unknowns": False,
        "measured_facts": {
            "source_files": source_files,
            "provenance": provenance_summary,
            "n_runs": n_runs,
            "n_defective_runs": n_defect,
            "n_clean_runs": n_clean,
            "base_defect_rate_p": round6(base_rate_p),
            "n_gates": len(gate_names),
            "primary_gate_missed_defects": len(primary_missed_defects),
            "primary_gate_passed_clean_runs": len(primary_passed_clean),
            "gates": measured_gates,
            "regime_3_missed_escapes": {
                "certifies_zero_unknowns": False,
                "note": escape_note,
                "n_defective_runs_missed_by_primary": len(primary_missed_defects),
                "n_gates_missing_all_defects": sum(1 for g in measured_gates if g["tp"] == 0),
                "examples": escape_examples,
            },
            "false_alarm_examples": false_alarm_examples,
            "per_run_outcomes": compact_runs,
        },
        "default_assumptions": {
            "cost_unit": "minutes",
            "escaped_defect_cost_L_esc": l_esc,
            "false_alarm_cost_C_fp": c_fp,
            "alert_fatigue_alpha": alpha,
            "primary_gate": primary_gate,
            "gate_cost_source": cost_source,
        },
        "evaluated_at_defaults": {
            "regime_counts": {
                "regime_1_clear_win": len(regime1),
                "regime_2_net_drag": len(regime2),
                "regime_3_missed_escapes_examples": len(escape_examples),
            },
            "regime_1_clear_win_gates": regime1,
            "regime_2_net_drag_gates": regime2,
            "gates": evaluated_gates,
        },
    }


def replay_dataset_a(
    repo_root: Path,
    *,
    l_esc: float = DEFAULT_DATASET_A_ASSUMPTIONS["escaped_defect_cost_L_esc"],
    c_fp: float = DEFAULT_DATASET_A_ASSUMPTIONS["false_alarm_cost_C_fp"],
    alpha: float = DEFAULT_DATASET_A_ASSUMPTIONS["alert_fatigue_alpha"],
    primary_gate: str = DEFAULT_DATASET_A_ASSUMPTIONS["primary_gate"],
) -> dict[str, Any]:
    """Replay Dataset A directly from raw unedited pytest-dev/pytest GitHub Actions JSON."""
    da_dir = repo_root / "data" / "dataset_a_pytest_ci"
    raw_path = da_dir / "pytest_workflow_22158026_jobs_raw.json"
    prov_path = da_dir / "PROVENANCE.json"

    raw_sha, raw_bytes = sha256_file(raw_path, root_dir=repo_root)
    prov_sha, prov_bytes = sha256_file(prov_path, root_dir=repo_root)
    raw_jobs = load_strict_json_file(raw_path, root_dir=repo_root)
    prov = load_strict_json_file(prov_path, root_dir=repo_root)

    if not isinstance(raw_jobs, dict) or not raw_jobs:
        raise ValueError("Dataset A raw JSON must be a non-empty object keyed by run_id")

    runs: list[dict[str, Any]] = []
    gate_durations: dict[str, list[float]] = {}

    for rid in sorted(raw_jobs.keys(), key=lambda s: int(s)):
        payload = raw_jobs[rid]
        jobs = payload.get("jobs")
        if not isinstance(jobs, list) or not jobs:
            raise ValueError(f"Run {rid}: missing jobs array")
        by_name: dict[str, dict[str, Any]] = {}
        for j in jobs:
            by_name[str(j["name"])] = j
        if "check" not in by_name:
            raise ValueError(f"Run {rid}: missing summary 'check' job")
        check_job = by_name["check"]
        check_concl = str(check_job.get("conclusion") or "")
        if check_concl not in ("success", "failure"):
            raise ValueError(f"Run {rid}: unexpected check conclusion {check_concl!r}")
        defect = check_concl == "failure"

        failed_gates: set[str] = set()
        job_urls: dict[str, str] = {}
        for name, j in by_name.items():
            if name == "check":
                continue
            started = j.get("started_at")
            completed = j.get("completed_at")
            if not started or not completed:
                raise ValueError(f"Run {rid} job {name!r}: missing timestamps")
            dur_s = max(0.0, parse_iso_utc(str(completed)) - parse_iso_utc(str(started)))
            gate_durations.setdefault(name, []).append(dur_s / 60.0)
            if j.get("conclusion") == "failure":
                failed_gates.add(name)
            if j.get("html_url"):
                job_urls[name] = str(j["html_url"])

        runs.append(
            {
                "run_id": str(rid),
                "defect": defect,
                "failed_gates": failed_gates,
                "head_branch": str(check_job.get("head_branch") or ""),
                "head_sha": str(check_job.get("head_sha") or ""),
                "check_html_url": str(check_job.get("html_url") or ""),
                "job_urls": job_urls,
            }
        )

    gate_names = sorted(gate_durations.keys())
    return _evaluate_run_matrix(
        dataset_id="dataset_a_pytest_ci",
        title="Dataset A: pytest-dev/pytest GitHub Actions CI Matrix (84 Contiguous Completed Runs)",
        runs=runs,
        gate_names=gate_names,
        gate_durations_minutes=gate_durations,
        primary_gate=primary_gate,
        l_esc=l_esc,
        c_fp=c_fp,
        alpha=alpha,
        cost_source=DEFAULT_DATASET_A_ASSUMPTIONS["gate_cost_source"],
        source_files=[
            {
                "path": "data/dataset_a_pytest_ci/pytest_workflow_22158026_jobs_raw.json",
                "sha256": raw_sha,
                "bytes": raw_bytes,
            },
            {
                "path": "data/dataset_a_pytest_ci/PROVENANCE.json",
                "sha256": prov_sha,
                "bytes": prov_bytes,
            },
        ],
        provenance_summary={
            "source_repository": prov["source_repository"],
            "source_runs_endpoint": prov["source_runs_endpoint"],
            "retrieved_at_utc": prov["retrieved_at_utc"],
            "observed_job_timestamp_span_utc": prov["observed_job_timestamp_span_utc"],
            "excluded_cancelled_runs": prov["excluded_cancelled_runs"],
        },
        escape_note=(
            "Passing 'check' only proves no matrix job in workflow 22158026 failed; it never certifies "
            "zero post-merge bugs. Even within the observed CI matrix, run 46527359845 slipped past "
            "build (ubuntu-py310-xdist) and 29 other CPython jobs (caught only by build (ubuntu-pypy3-xdist)), "
            "while run 46914930360 slipped past 30 of 31 matrix jobs."
        ),
    )


def classify_ledger_status(status: str) -> str:
    """Deterministic taxonomy over all 398 unedited ledger.json status strings."""
    s = str(status or "").strip().upper()
    if re.search(r"\bPASS(?:ED)?\s+WITH\s+CAVEATS?\b", s):
        return "pass_with_caveats"
    if (
        re.match(r"^(?:AUDITED\s+)?(?:CLEAN\s+)?PASS\b", s)
        or s.startswith("LIVE ON GITHUB (PASS")
        or s.startswith("SHIPPED LIVE")
        or s.startswith("PASSED AFTER FIX")
    ):
        if (
            "FALSIFIED" in s
            and "0 " not in s
            and "NO " not in s
            and "CLAIM" not in s
            and "FLOOR" not in s
            and "NULL" not in s
        ):
            return "partial"
        return "pass_clean"
    if re.match(
        r"^(?:AUDITED\s+)?(?:FAIL|FAILED|REJECTED|STOPPED|INVALID|FALSIFIED|HOLD|CONDITIONAL HOLD|TIMEOUT|UNFINISHED|CHANGES REQUESTED)\b",
        s,
    ):
        return "fail_or_stop"
    if "PARTIAL" in s or "MIXED" in s:
        return "partial"
    if any(k in s for k in ("FAIL", "REJECT", "STOP", "INVALID", "HOLD", "FALSIF", "TIMEOUT")):
        return "fail_or_stop"
    if "PASS" in s:
        return "pass_clean"
    return "prelaunch_or_diagnostic"


def is_blocker_severity(severity: Any) -> bool:
    s = str(severity or "").strip().upper()
    return s.startswith("BLOCKER") or s == "PUBLIC_SHARE_HOLD"


def replay_dataset_b(
    repo_root: Path,
    *,
    l_esc: float = DEFAULT_DATASET_B_ASSUMPTIONS["escaped_defect_cost_L_esc"],
    c_fp: float = DEFAULT_DATASET_B_ASSUMPTIONS["false_alarm_cost_C_fp"],
    alpha: float = DEFAULT_DATASET_B_ASSUMPTIONS["alert_fatigue_alpha"],
    assumed_gate_costs: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Replay Dataset B directly from unedited FAILURE_SHAPES_LOG.jsonl and ledger.json."""
    db_dir = repo_root / "data" / "dataset_b_audit_ledger"
    fsl_path = db_dir / "FAILURE_SHAPES_LOG.jsonl"
    led_path = db_dir / "ledger.json"
    prov_path = db_dir / "PROVENANCE.json"

    fsl_sha, fsl_bytes = sha256_file(fsl_path, root_dir=repo_root)
    led_sha, led_bytes = sha256_file(led_path, root_dir=repo_root)
    prov_sha, prov_bytes = sha256_file(prov_path, root_dir=repo_root)

    fsl_rows = load_strict_jsonl_file(fsl_path, root_dir=repo_root)
    led_rows = load_strict_json_file(led_path, root_dir=repo_root)
    prov = load_strict_json_file(prov_path, root_dir=repo_root)

    if not isinstance(led_rows, list) or not led_rows:
        raise ValueError("Dataset B ledger.json must be a non-empty list")

    costs = dict(DEFAULT_DATASET_B_ASSUMPTIONS["assumed_gate_costs_minutes"])
    if assumed_gate_costs is not None:
        for k, v in assumed_gate_costs.items():
            costs[k] = strict_finite_number(v, f"assumed_gate_costs[{k}]", min_value=0.0)

    # 1. Exact ledger.json status distribution (all 398 unedited rows)
    bucket_counts = {
        "pass_clean": 0,
        "pass_with_caveats": 0,
        "fail_or_stop": 0,
        "partial": 0,
        "prelaunch_or_diagnostic": 0,
    }
    invalid_review_rows: list[dict[str, Any]] = []
    checker_defect_rows: list[dict[str, Any]] = []
    r1_miss_rows: list[dict[str, Any]] = []

    for row in led_rows:
        if not isinstance(row, dict):
            raise ValueError("Dataset B ledger.json row must be an object")
        bucket = classify_ledger_status(str(row.get("status") or ""))
        bucket_counts[bucket] += 1
        st_lower = str(row.get("status") or "").lower()
        what_lower = str(row.get("what") or "").lower()
        if "invalid review" in st_lower or "reviewer archive-selection defect" in st_lower:
            invalid_review_rows.append(
                {
                    "date": str(row.get("date") or ""),
                    "run": str(row.get("run") or ""),
                    "status": str(row.get("status") or ""),
                    "what": str(row.get("what") or "")[:220],
                }
            )
        if "prototype checker defect" in st_lower or "false acceptance" in st_lower or "false-acceptance" in st_lower:
            checker_defect_rows.append(
                {
                    "date": str(row.get("date") or ""),
                    "run": str(row.get("run") or ""),
                    "status": str(row.get("status") or ""),
                    "what": str(row.get("what") or "")[:220],
                }
            )
        if ("r1" in what_lower and "r2" in what_lower) or "rule-4" in what_lower:
            if len(r1_miss_rows) < 6:
                r1_miss_rows.append(
                    {
                        "date": str(row.get("date") or ""),
                        "run": str(row.get("run") or ""),
                        "status": str(row.get("status") or ""),
                        "what": str(row.get("what") or "")[:220],
                    }
                )

    n_ledger = len(led_rows)
    n_passing_runs = bucket_counts["pass_clean"] + bucket_counts["pass_with_caveats"]
    n_fail_runs = bucket_counts["fail_or_stop"]
    base_rate_p = n_fail_runs / n_ledger

    # 2. Exact FAILURE_SHAPES_LOG.jsonl survival counts (all 226 unedited rows)
    n_fsl_total = len(fsl_rows)
    n_blockers = 0
    n_non_blockers = 0
    n_errata = 0
    n_unconfirmed_static = 0
    all_caught_unit = 0
    all_caught_verifier_only = 0
    all_survived_both = 0
    blk_caught_unit = 0
    blk_caught_verifier_only = 0
    blk_survived_both = 0

    category_counts: dict[str, int] = {}
    escape_examples: list[dict[str, Any]] = []
    errata_examples: list[dict[str, Any]] = []

    for row in fsl_rows:
        cat = str(row.get("category_shape") or "UNKNOWN")
        category_counts[cat] = category_counts.get(cat, 0) + 1
        rec_type = str(row.get("record_type") or "")
        if rec_type == "ERRATA_CORRECTION":
            n_errata += 1
            errata_examples.append(
                {
                    "event_id": str(row.get("event_id") or ""),
                    "severity": str(row.get("severity") or ""),
                    "mechanism": str(row.get("exact_mechanism") or "")[:220],
                }
            )
        if row.get("unconfirmed_static") is True:
            n_unconfirmed_static += 1

        blk = is_blocker_severity(row.get("severity"))
        if blk:
            n_blockers += 1
        else:
            n_non_blockers += 1

        surv_u = row.get("survived_unit_tests") is True
        surv_v = row.get("survived_shipped_verifier") is True

        if not surv_u:
            all_caught_unit += 1
            if blk:
                blk_caught_unit += 1
        elif not surv_v:
            all_caught_verifier_only += 1
            if blk:
                blk_caught_verifier_only += 1
        else:
            all_survived_both += 1
            if blk:
                blk_survived_both += 1
                if len(escape_examples) < 8:
                    escape_examples.append(
                        {
                            "event_id": str(row.get("event_id") or ""),
                            "category_shape": cat,
                            "severity": str(row.get("severity") or ""),
                            "caught_by": str(row.get("caught_by") or ""),
                            "survived_unit_tests": True,
                            "survived_shipped_verifier": True,
                            "mechanism": str(row.get("exact_mechanism") or "")[:220],
                        }
                    )

    # 3. Four sequential audit-pipeline gates directly measured from raw counts:
    #    G1: builder_unit_tests (caught blk_caught_unit / n_blockers)
    #    G2: builder_shipped_verifier (after G1: catches blk_caught_verifier_only / (n_blockers - blk_caught_unit))
    #    G3: disjoint_blocker_audit (after G1+G2: catches blk_survived_both / blk_survived_both;
    #        FP conservatively counts BOTH invalid_review_rows AND errata_correction rows over n_passing_runs)
    #    G4: strict_zero_caveat_stop_gate (after G3: 0 marginal blocker lift;
    #        FP = pass_with_caveats / n_passing_runs = 115 / 280 = 41.07% false-alarm stops on passing runs!)
    disjoint_fp = len(invalid_review_rows) + n_errata
    strict_caveat_fp = bucket_counts["pass_with_caveats"]

    gate_specs = [
        {
            "gate": "builder_unit_tests",
            "stage_description": "Builder-authored unit test suite (measured via survived_unit_tests=false on 115 logged blockers).",
            "tp": blk_caught_unit,
            "fn": n_blockers - blk_caught_unit,
            "fp": 0,
            "tn": n_passing_runs,
            "prior_remaining_blockers": n_blockers,
            "marginal_new_tp": blk_caught_unit,
            "marginal_new_fp": 0,
            "is_primary": False,
            "role": "stage_1_baseline",
        },
        {
            "gate": "builder_shipped_verifier",
            "stage_description": "Builder-shipped verifier added after unit tests (measured via survived_shipped_verifier=false).",
            "tp": blk_caught_unit + blk_caught_verifier_only,
            "fn": blk_survived_both,
            "fp": 0,
            "tn": n_passing_runs,
            "prior_remaining_blockers": n_blockers - blk_caught_unit,
            "marginal_new_tp": blk_caught_verifier_only,
            "marginal_new_fp": 0,
            "is_primary": False,
            "role": "stage_2_after_unit_tests",
        },
        {
            "gate": "disjoint_blocker_audit",
            "stage_description": "Disjoint independent blocker audit after unit tests + shipped verifier (FP counts invalid review + 4 errata rows).",
            "tp": blk_survived_both,
            "fn": n_blockers - blk_survived_both,
            "fp": disjoint_fp,
            "tn": max(0, n_passing_runs - disjoint_fp),
            "prior_remaining_blockers": blk_survived_both,
            "marginal_new_tp": blk_survived_both,
            "marginal_new_fp": disjoint_fp,
            "is_primary": True,
            "role": "stage_3_after_builder_gates",
        },
        {
            "gate": "strict_zero_caveat_stop_gate",
            "stage_description": "Strict policy blocking merges on any non-blocking caveat (FP = 115 PASS WITH CAVEATS out of 280 passing ledger runs; 0 marginal blocker lift after disjoint_blocker_audit).",
            "tp": blk_survived_both,
            "fn": n_blockers - blk_survived_both,
            "fp": strict_caveat_fp,
            "tn": n_passing_runs - strict_caveat_fp,
            "prior_remaining_blockers": 0,
            "marginal_new_tp": 0,
            "marginal_new_fp": strict_caveat_fp,
            "is_primary": False,
            "role": "stage_4_after_disjoint_blocker_audit",
        },
    ]

    measured_gates: list[dict[str, Any]] = []
    evaluated_gates: list[dict[str, Any]] = []

    for spec in gate_specs:
        g = spec["gate"]
        tp = spec["tp"]
        fp = spec["fp"]
        fn = spec["fn"]
        tn = spec["tn"]
        marg_tp = spec["marginal_new_tp"]
        marg_fp = spec["marginal_new_fp"]
        prior_rem = spec["prior_remaining_blockers"]

        tpr = tp / n_blockers if n_blockers > 0 else 0.0
        fpr = fp / n_passing_runs if n_passing_runs > 0 else 0.0
        alert_rate = base_rate_p * tpr + (1.0 - base_rate_p) * fpr
        fdr = ((1.0 - base_rate_p) * fpr) / alert_rate if alert_rate > 0.0 else 0.0
        cond_tpr = marg_tp / prior_rem if prior_rem > 0 else 0.0
        delta_tpr = marg_tp / n_blockers if n_blockers > 0 else 0.0
        delta_fpr = marg_fp / n_passing_runs if n_passing_runs > 0 else 0.0
        marg_alert_rate = base_rate_p * delta_tpr + (1.0 - base_rate_p) * delta_fpr
        marg_fdr = ((1.0 - base_rate_p) * delta_fpr) / marg_alert_rate if marg_alert_rate > 0.0 else 0.0
        assumed_c = float(costs[g])

        gate_measured_obj: dict[str, Any] = {
            "gate": g,
            "stage_description": spec["stage_description"],
            "assumed_cost_minutes": round6(assumed_c),
            "cost_source": DEFAULT_DATASET_B_ASSUMPTIONS["gate_cost_source"],
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "tpr": round6(tpr),
            "fpr": round6(fpr),
            "fdr": round6(fdr),
            "marginal_new_tp": marg_tp,
            "marginal_new_fp": marg_fp,
            "conditional_tpr_given_prior_pass": round6(cond_tpr),
            "incremental_delta_tpr": round6(delta_tpr),
            "incremental_delta_fpr": round6(delta_fpr),
            "marginal_fdr": round6(marg_fdr),
        }
        if g == "disjoint_blocker_audit":
            gate_measured_obj["fp_components"] = {
                "ledger_invalid_reviews": len(invalid_review_rows),
                "failure_shapes_errata_corrections": n_errata,
            }
        measured_gates.append(gate_measured_obj)

        standalone_voi = compute_voi_metrics(
            cost_c_g=assumed_c,
            base_rate_p=base_rate_p,
            tpr=tpr,
            fpr=fpr,
            fdr=fdr,
            l_esc=l_esc,
            c_fp=c_fp,
            alpha=alpha,
        )
        marginal_voi = compute_voi_metrics(
            cost_c_g=assumed_c,
            base_rate_p=base_rate_p,
            tpr=delta_tpr,
            fpr=delta_fpr,
            fdr=marg_fdr,
            l_esc=l_esc,
            c_fp=c_fp,
            alpha=alpha,
        )

        # Evaluate each sequential stage on its incremental/marginal VOI
        is_stage1 = g == "builder_unit_tests"
        regime, reason = classify_regime(
            delta_cost=float(marginal_voi["delta_cost"]),
            catches=tp,
            marginal_catches=marg_tp,
            fpr=fpr,
            is_primary=is_stage1,
        )
        # Flag severe blind-spot gates explicitly when >90% of blockers escape
        escape_rate = fn / n_blockers if n_blockers > 0 else 0.0
        evaluated_gates.append(
            {
                "gate": g,
                "role": spec["role"],
                "standalone": standalone_voi,
                "marginal_after_prior_stage": marginal_voi,
                "blocker_escape_rate": round6(escape_rate),
                "regime": regime,
                "regime_reason": reason,
            }
        )

    regime1 = [e["gate"] for e in evaluated_gates if e["regime"] == "regime_1_clear_win"]
    regime2 = [e["gate"] for e in evaluated_gates if e["regime"] == "regime_2_net_drag"]

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_SEMVER,
        "dataset_id": "dataset_b_audit_ledger",
        "title": "Dataset B: Full Unedited Multi-Agent Audit Ledger (226 Failure Shapes + 398 Ledger Runs)",
        "certifies_zero_unknowns": False,
        "measured_facts": {
            "source_files": [
                {
                    "path": "data/dataset_b_audit_ledger/FAILURE_SHAPES_LOG.jsonl",
                    "sha256": fsl_sha,
                    "bytes": fsl_bytes,
                },
                {
                    "path": "data/dataset_b_audit_ledger/ledger.json",
                    "sha256": led_sha,
                    "bytes": led_bytes,
                },
                {
                    "path": "data/dataset_b_audit_ledger/PROVENANCE.json",
                    "sha256": prov_sha,
                    "bytes": prov_bytes,
                },
            ],
            "provenance": {
                "upstream_github_repository": prov["upstream_github_repository"],
                "upstream_github_commit_sha": prov["upstream_github_commit_sha"],
                "upstream_hf_dataset": prov["upstream_hf_dataset"],
                "upstream_hf_revision_sha": prov["upstream_hf_revision_sha"],
                "cost_measurement_disclosure": prov["cost_measurement_disclosure"],
            },
            "ledger_total_rows": n_ledger,
            "ledger_status_buckets": bucket_counts,
            "passing_runs_denominator": n_passing_runs,
            "base_defect_rate_p": round6(base_rate_p),
            "failure_shapes_total_rows": n_fsl_total,
            "failure_shapes_blockers": n_blockers,
            "failure_shapes_non_blockers": n_non_blockers,
            "failure_shapes_errata_rows": n_errata,
            "failure_shapes_unconfirmed_static": n_unconfirmed_static,
            "all_severities_survival": {
                "caught_by_unit_tests": all_caught_unit,
                "caught_by_shipped_verifier_only": all_caught_verifier_only,
                "survived_both_builder_gates": all_survived_both,
                "survival_rate_unit_tests": round6((n_fsl_total - all_caught_unit) / n_fsl_total),
                "survival_rate_both_builder_gates": round6(all_survived_both / n_fsl_total),
            },
            "blocker_survival": {
                "caught_by_unit_tests": blk_caught_unit,
                "caught_by_shipped_verifier_only": blk_caught_verifier_only,
                "survived_both_builder_gates": blk_survived_both,
                "survival_rate_unit_tests": round6((n_blockers - blk_caught_unit) / n_blockers),
                "survival_rate_both_builder_gates": round6(blk_survived_both / n_blockers),
            },
            "category_shape_counts": dict(sorted(category_counts.items())),
            "gates": measured_gates,
            "regime_3_missed_escapes": {
                "certifies_zero_unknowns": False,
                "note": (
                    "224/226 (99.12%) logged failure shapes survived builder unit tests and 222/226 (98.23%) "
                    "survived both unit tests and builder-shipped verifiers (111/115 = 96.52% of blockers). "
                    "Even disjoint audits do not certify zero unknowns: the unedited ledger records multi-round "
                    "R1->R2/R3 misses, 1 invalid-review archive defect, 3 prelaunch checker false-acceptance "
                    "bugs, 4 errata corrections, and 1 unconfirmed static finding."
                ),
                "blocker_escape_examples": escape_examples,
                "r1_to_r2_multiround_examples": r1_miss_rows,
                "checker_false_acceptance_examples": checker_defect_rows,
            },
            "false_alarm_and_errata_examples": {
                "invalid_review_rows": invalid_review_rows,
                "errata_correction_rows": errata_examples,
                "strict_caveat_stop_count": strict_caveat_fp,
                "strict_caveat_fpr_on_passing_runs": round6(strict_caveat_fp / n_passing_runs),
            },
        },
        "default_assumptions": {
            "cost_unit": "minutes",
            "escaped_defect_cost_L_esc": l_esc,
            "false_alarm_cost_C_fp": c_fp,
            "alert_fatigue_alpha": alpha,
            "primary_gate": DEFAULT_DATASET_B_ASSUMPTIONS["primary_gate"],
            "gate_cost_source": DEFAULT_DATASET_B_ASSUMPTIONS["gate_cost_source"],
            "assumed_gate_costs_minutes": costs,
        },
        "evaluated_at_defaults": {
            "regime_counts": {
                "regime_1_clear_win": len(regime1),
                "regime_2_net_drag": len(regime2),
                "regime_3_missed_escapes_examples": len(escape_examples),
            },
            "regime_1_clear_win_gates": regime1,
            "regime_2_net_drag_gates": regime2,
            "gates": evaluated_gates,
        },
    }


def _parse_bool_cell(raw: str, col: str, row_num: int) -> bool:
    norm = raw.strip().lower()
    if norm in ("1", "true", "yes", "fail", "failed"):
        return True
    if norm in ("0", "false", "no", "pass", "passed"):
        return False
    raise ValueError(f"CSV row {row_num} column {col!r}: invalid boolean value {raw!r}")


def replay_custom_csv(
    csv_path: Path,
    *,
    l_esc: float = 120.0,
    c_fp: float = 15.0,
    alpha: float = 0.0,
    primary_gate: str | None = None,
) -> dict[str, Any]:
    """Replay a user-supplied CSV with columns: run_id,gate,cost_minutes,flagged,true_defect."""
    checked = safe_regular_file(csv_path)
    csv_sha, csv_bytes = sha256_file(checked)
    required = ("run_id", "gate", "cost_minutes", "flagged", "true_defect")

    runs_map: dict[str, dict[str, Any]] = {}
    gate_durations: dict[str, list[float]] = {}
    gate_set: set[str] = set()

    with open(checked, "r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            raise ValueError("CSV file is empty")
        header = [h.strip() for h in reader.fieldnames]
        missing = [c for c in required if c not in header]
        if missing:
            raise ValueError(f"CSV missing required columns: {missing}")

        for idx, row in enumerate(reader, start=2):
            rid = str(row.get("run_id") or "").strip()
            gate = str(row.get("gate") or "").strip()
            if not rid or not gate:
                raise ValueError(f"CSV row {idx}: run_id and gate must be non-empty")
            raw_cost = str(row.get("cost_minutes") or "").strip()
            try:
                cost_val = float(raw_cost)
            except ValueError as exc:
                raise ValueError(f"CSV row {idx}: non-numeric cost_minutes {raw_cost!r}") from exc
            cost_val = strict_finite_number(cost_val, f"row {idx} cost_minutes", min_value=0.0)
            flagged = _parse_bool_cell(str(row.get("flagged") or ""), "flagged", idx)
            defect = _parse_bool_cell(str(row.get("true_defect") or ""), "true_defect", idx)

            if rid not in runs_map:
                runs_map[rid] = {"run_id": rid, "defect": defect, "failed_gates": set()}
            elif runs_map[rid]["defect"] != defect:
                raise ValueError(f"CSV row {idx}: conflicting true_defect label for run_id={rid!r}")
            if flagged:
                runs_map[rid]["failed_gates"].add(gate)
            gate_durations.setdefault(gate, []).append(cost_val)
            gate_set.add(gate)

    if not runs_map:
        raise ValueError("CSV contained zero data rows")

    gate_names = sorted(gate_set)
    runs = [runs_map[k] for k in sorted(runs_map.keys())]
    chosen_primary = primary_gate if primary_gate in gate_set else gate_names[0]

    return _evaluate_run_matrix(
        dataset_id="custom_csv",
        title=f"Custom CSV Replay ({checked.name})",
        runs=runs,
        gate_names=gate_names,
        gate_durations_minutes=gate_durations,
        primary_gate=chosen_primary,
        l_esc=l_esc,
        c_fp=c_fp,
        alpha=alpha,
        cost_source="user_provided_csv_cost_minutes",
        source_files=[{"path": checked.name, "sha256": csv_sha, "bytes": csv_bytes}],
        provenance_summary={"input_file": checked.name, "schema": ",".join(required)},
        escape_note=(
            "Observed runs where true_defect=1 and one or more gates passed (flagged=0). "
            "Passing all observed checks still never certifies zero unseen defects."
        ),
    )


def build_full_replay(repo_root: Path) -> dict[str, Any]:
    """Compute complete deterministic replay bundle across Dataset A and Dataset B."""
    dataset_a = replay_dataset_a(repo_root)
    dataset_b = replay_dataset_b(repo_root)
    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_SEMVER,
        "certifies_zero_unknowns": False,
        "equation": {
            "delta_cost": "DeltaCost(g) = C_g + (1 - p) * FPR_g * C_fp - p * TPR_eff(g, alpha) * L_esc",
            "effective_tpr": "TPR_eff(g, alpha) = TPR_g / (1 + alpha * FDR_g)",
            "breakeven_L_esc": "L_esc*(g, alpha) = (C_g + (1 - p) * FPR_g * C_fp) / (p * TPR_eff(g, alpha))",
            "marginal_delta_cost": "DeltaCost(g2 | g1) = C_g2 + (1 - p) * DeltaFPR(g2 | g1) * C_fp - p * DeltaTPR_eff(g2 | g1, alpha) * L_esc",
        },
        "datasets": {
            "dataset_a_pytest_ci": dataset_a,
            "dataset_b_audit_ledger": dataset_b,
        },
    }


def write_deterministic_json(payload: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
    out_path.write_text(text, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Replay verification-gate VOI tradeoffs from raw unedited datasets or a custom CSV."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to voi-gate-bench repository root.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output JSON path (defaults to <repo-root>/results/voi_replay_summary.json when not in --csv mode).",
    )
    parser.add_argument("--csv", type=Path, default=None, help="Optional user CSV file to replay.")
    parser.add_argument("--l-esc", type=float, default=120.0, help="Escaped-bug cost L_esc (CSV mode).")
    parser.add_argument("--c-fp", type=float, default=15.0, help="False-alarm cost C_fp (CSV mode).")
    parser.add_argument("--alpha", type=float, default=0.0, help="Alert-fatigue decay alpha (CSV mode).")
    parser.add_argument("--primary-gate", type=str, default=None, help="Primary gate g1 (CSV mode).")
    parser.add_argument(
        "--print-csv-template",
        action="store_true",
        help="Print the expected CSV schema template to stdout and exit.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON output (default output format; explicit Agent endpoint flag).",
    )
    parser.add_argument("--stdout-only", action="store_true", help="Print compact summary without writing output file.")
    args = parser.parse_args(argv)

    if args.print_csv_template:
        sys.stdout.write(CSV_TEMPLATE)
        return 0

    try:
        if args.csv is not None:
            result = replay_custom_csv(
                args.csv,
                l_esc=args.l_esc,
                c_fp=args.c_fp,
                alpha=args.alpha,
                primary_gate=args.primary_gate,
            )
            if args.output is not None and not args.stdout_only:
                write_deterministic_json(result, args.output)
            sys.stdout.write(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n")
            return 0

        repo_root = args.repo_root.resolve()
        payload = build_full_replay(repo_root)
        out_path = args.output if args.output is not None else (repo_root / "results" / "voi_replay_summary.json")
        if not args.stdout_only:
            write_deterministic_json(payload, out_path)
    except (ValueError, OSError) as exc:
        err_obj = {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_SEMVER,
            "certifies_zero_unknowns": False,
            "ok": False,
            "error": str(exc),
        }
        sys.stdout.write(json.dumps(err_obj, indent=2, sort_keys=True, allow_nan=False) + "\n")
        return 1

    da = payload["datasets"]["dataset_a_pytest_ci"]
    db = payload["datasets"]["dataset_b_audit_ledger"]
    summary = {
        "schema": payload["schema"],
        "schema_version": payload["schema_version"],
        "certifies_zero_unknowns": payload["certifies_zero_unknowns"],
        "ok": True,
        "dataset_a": {
            "n_runs": da["measured_facts"]["n_runs"],
            "n_defective_runs": da["measured_facts"]["n_defective_runs"],
            "base_defect_rate_p": da["measured_facts"]["base_defect_rate_p"],
            "regime_counts": da["evaluated_at_defaults"]["regime_counts"],
        },
        "dataset_b": {
            "ledger_total_rows": db["measured_facts"]["ledger_total_rows"],
            "failure_shapes_total_rows": db["measured_facts"]["failure_shapes_total_rows"],
            "base_defect_rate_p": db["measured_facts"]["base_defect_rate_p"],
            "regime_counts": db["evaluated_at_defaults"]["regime_counts"],
        },
    }
    sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
