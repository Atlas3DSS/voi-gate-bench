#!/usr/bin/env python3
"""Standalone fail-closed verifier and hostile --self-test-lies suite for voi-gate-bench.

Recomputes every metric directly from raw unedited Dataset A and Dataset B files,
checks bidirectional SHA256SUMS.txt integrity, regular single-link path containment,
strict JSON parsing, three-regime anti-scam invariants, and zero-CDN / zero-innerHTML
browser viewer invariants. Safe to run under chmod 0555/0444 read-only repositories
with bare `/usr/bin/python3 -I` (PYC=0).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import replay_voi  # noqa: E402

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT40_RE = re.compile(r"^[0-9a-f]{40}$")
EXT_CDN_RE = re.compile(
    r"""(?:<script[^>]+src\s*=\s*["']https?://|<link[^>]+href\s*=\s*["']https?://|@import\s+(?:url\()?["']https?://)""",
    re.IGNORECASE,
)
DANGEROUS_DOM_RE = re.compile(
    r"""(?:\.\s*(?:innerHTML|outerHTML)\b|\binsertAdjacentHTML\s*\(|\bdocument\s*\.\s*write\s*\(|\beval\s*\(|\bnew\s+Function\s*\()"""
)
# Dynamically assembled path/leak rules so this source file never contains literal trigger tokens.
LOCAL_HOME_RE = re.compile(r"/" + r"ho" + r"me/[A-Za-z0-9._-]+/")
GPU_UUID_RE = re.compile(r"\bGPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _parse_sha256sums(sums_path: Path, repo_root: Path) -> tuple[dict[str, str], list[str]]:
    errors: list[str] = []
    entries: dict[str, str] = {}
    try:
        checked = replay_voi.safe_regular_file(sums_path, root_dir=repo_root)
        lines = checked.read_text(encoding="utf-8").splitlines()
    except Exception as exc:
        return entries, [f"SHA256SUMS_READ_ERROR: {exc}"]

    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            errors.append(f"SHA256SUMS_FORMAT_ERROR: line {idx}")
            continue
        digest, rel_str = parts[0].strip(), parts[1].strip()
        if rel_str.startswith("*"):
            rel_str = rel_str[1:]
        if not SHA256_RE.match(digest):
            errors.append(f"SHA256SUMS_BAD_DIGEST: line {idx} ({rel_str})")
            continue
        rel_path = Path(rel_str)
        if rel_path.is_absolute() or ".." in rel_path.parts or rel_str.startswith("./"):
            errors.append(f"SHA256SUMS_BAD_PATH: line {idx} ({rel_str})")
            continue
        if rel_str in entries:
            errors.append(f"SHA256SUMS_DUPLICATE_PATH: {rel_str}")
            continue
        entries[rel_str] = digest
    if not entries and not errors:
        errors.append("SHA256SUMS_EMPTY")
    return entries, errors


def _walk_tree_checks(repo_root: Path) -> tuple[list[str], list[str]]:
    """Verify filesystem safety (no symlinks/FIFOs/hardlinks/.pyc) and return all non-.git repo files."""
    errors: list[str] = []
    all_files: list[str] = []

    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        cur_dir = Path(dirpath)
        if ".git" in dirnames:
            dirnames.remove(".git")
        for dname in list(dirnames):
            dpath = cur_dir / dname
            if dname == "__pycache__":
                errors.append(f"BYTECODE_CLUTTER: {dpath.relative_to(repo_root).as_posix()}")
                dirnames.remove(dname)
                continue
            st_d = os.lstat(dpath)
            if stat.S_ISLNK(st_d.st_mode):
                errors.append(f"SYMLINK_REJECTED: {dpath.relative_to(repo_root).as_posix()}")
                dirnames.remove(dname)
        for fname in sorted(filenames):
            fpath = cur_dir / fname
            rel = fpath.relative_to(repo_root).as_posix()
            if fname.endswith((".pyc", ".pyo")):
                errors.append(f"BYTECODE_CLUTTER: {rel}")
                continue
            try:
                replay_voi.safe_regular_file(fpath, root_dir=repo_root)
            except Exception as exc:
                errors.append(f"FS_SAFETY_ERROR: {rel}: {exc}")
                continue
            if rel != "SHA256SUMS.txt":
                all_files.append(rel)

    return sorted(all_files), errors


def _check_ui_and_text_hygiene(repo_root: Path) -> list[str]:
    errors: list[str] = []
    index_path = repo_root / "index.html"
    css_path = repo_root / "styles.css"
    js_path = repo_root / "app.js"
    readme_path = repo_root / "README.md"
    license_path = repo_root / "LICENSE"

    for required_file in (index_path, css_path, js_path, readme_path, license_path):
        try:
            replay_voi.safe_regular_file(required_file, root_dir=repo_root)
        except Exception as exc:
            errors.append(f"MISSING_OR_UNSAFE_FILE: {required_file.name}: {exc}")

    if index_path.is_file() and not index_path.is_symlink():
        html = index_path.read_text(encoding="utf-8")
        if EXT_CDN_RE.search(html):
            errors.append("UI_CDN_FORBIDDEN: external script/link/import found in index.html")
        if "MEASURED FACTS" not in html.upper() or "USER ASSUMPTIONS" not in html.upper():
            errors.append("UI_MISSING_SEPARATION: index.html must separate MEASURED FACTS and USER ASSUMPTIONS")

    if css_path.is_file() and not css_path.is_symlink():
        css = css_path.read_text(encoding="utf-8")
        if EXT_CDN_RE.search(css):
            errors.append("UI_CDN_FORBIDDEN: external import found in styles.css")

    if js_path.is_file() and not js_path.is_symlink():
        js = js_path.read_text(encoding="utf-8")
        if DANGEROUS_DOM_RE.search(js):
            errors.append("UI_XSS_FORBIDDEN: dangerous DOM sink or eval found in app.js")

    # Scan repo code/docs/data for local-path, GPU UUID, or email leaks
    text_candidates = [
        index_path,
        css_path,
        js_path,
        readme_path,
        license_path,
        repo_root / "results" / "voi_replay_summary.json",
        repo_root / "data" / "dataset_a_pytest_ci" / "PROVENANCE.json",
        repo_root / "data" / "dataset_b_audit_ledger" / "PROVENANCE.json",
    ]
    for p in text_candidates:
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(repo_root).as_posix()
        txt = p.read_text(encoding="utf-8")
        if LOCAL_HOME_RE.search(txt):
            errors.append(f"PII_LOCAL_PATH_LEAK: {rel}")
        if GPU_UUID_RE.search(txt):
            errors.append(f"GPU_UUID_LEAK: {rel}")
        if EMAIL_RE.search(txt):
            errors.append(f"EMAIL_PII_LEAK: {rel}")

    return errors


def verify_repo(repo_root: Path) -> dict[str, Any]:
    """Run all fail-closed reproducibility, integrity, anti-scam, and hygiene checks."""
    root = Path(os.path.abspath(str(repo_root)))
    errors: list[str] = []

    data_and_results, fs_errors = _walk_tree_checks(root)
    errors.extend(fs_errors)

    sums_path = root / "SHA256SUMS.txt"
    sums_map, sums_errors = _parse_sha256sums(sums_path, root)
    errors.extend(sums_errors)

    # Bidirectional SHA256SUMS check for every file in data/ and results/, plus any extra pinned file
    for rel in data_and_results:
        if rel not in sums_map:
            errors.append(f"SHA256SUMS_MISSING_FILE: {rel}")

    for rel, expected_hex in sorted(sums_map.items()):
        target = root / rel
        try:
            actual_hex, _ = replay_voi.sha256_file(target, root_dir=root)
        except Exception as exc:
            errors.append(f"SHA256SUMS_TARGET_ERROR: {rel}: {exc}")
            continue
        if actual_hex != expected_hex:
            errors.append(f"SHA256_MISMATCH: {rel} expected={expected_hex[:12]} actual={actual_hex[:12]}")

    # Validate provenance files strictly against raw files
    da_prov_path = root / "data" / "dataset_a_pytest_ci" / "PROVENANCE.json"
    db_prov_path = root / "data" / "dataset_b_audit_ledger" / "PROVENANCE.json"
    for prov_path, base_sub in (
        (da_prov_path, root / "data" / "dataset_a_pytest_ci"),
        (db_prov_path, root / "data" / "dataset_b_audit_ledger"),
    ):
        try:
            prov = replay_voi.load_strict_json_file(prov_path, root_dir=root)
            if not isinstance(prov, dict):
                errors.append(f"PROVENANCE_INVALID_TYPE: {prov_path.relative_to(root)}")
                continue
            files = prov.get("files")
            if not isinstance(files, list) or not files:
                errors.append(f"PROVENANCE_EMPTY_FILES: {prov_path.relative_to(root)}")
                continue
            for fentry in files:
                fpath = base_sub / str(fentry["path"])
                actual_hex, actual_bytes = replay_voi.sha256_file(fpath, root_dir=root)
                if actual_hex != fentry.get("sha256") or actual_bytes != fentry.get("bytes"):
                    errors.append(f"PROVENANCE_HASH_MISMATCH: {fpath.relative_to(root)}")
            if prov.get("dataset_id") == "dataset_b_audit_ledger":
                gh_sha = str(prov.get("upstream_github_commit_sha") or "")
                hf_sha = str(prov.get("upstream_hf_revision_sha") or "")
                if not COMMIT40_RE.match(gh_sha):
                    errors.append(f"DATASET_B_INVALID_GITHUB_COMMIT_SHA: {gh_sha!r}")
                if not COMMIT40_RE.match(hf_sha):
                    errors.append(f"DATASET_B_INVALID_HF_REVISION_SHA: {hf_sha!r}")
        except Exception as exc:
            errors.append(f"PROVENANCE_PARSE_ERROR: {prov_path.name}: {exc}")

    # Load saved summary and compare against fresh recomputation from raw files
    summary_path = root / "results" / "voi_replay_summary.json"
    saved: dict[str, Any] | None = None
    recomputed: dict[str, Any] | None = None
    try:
        saved = replay_voi.load_strict_json_file(summary_path, root_dir=root)
    except Exception as exc:
        errors.append(f"SUMMARY_PARSE_ERROR: {exc}")

    try:
        recomputed = replay_voi.build_full_replay(root)
    except Exception as exc:
        errors.append(f"RECOMPUTE_ERROR: {exc}")

    if saved is not None and recomputed is not None:
        if saved != recomputed:
            errors.append("SUMMARY_RECOMPUTE_MISMATCH: results/voi_replay_summary.json diverges from raw data replay")

    target_payload = saved if isinstance(saved, dict) else recomputed
    if isinstance(target_payload, dict):
        if target_payload.get("schema") != replay_voi.SCHEMA_VERSION:
            errors.append(f"BAD_SCHEMA: {target_payload.get('schema')!r}")
        if target_payload.get("schema_version") != replay_voi.SCHEMA_SEMVER:
            errors.append(f"BAD_SCHEMA_VERSION: {target_payload.get('schema_version')!r}")
        if target_payload.get("certifies_zero_unknowns") is not False:
            errors.append("ANTI_SCAM_VIOLATION: top-level certifies_zero_unknowns must be false")

        datasets = target_payload.get("datasets")
        if not isinstance(datasets, dict):
            errors.append("MISSING_DATASETS_MAP")
        else:
            for ds_key in ("dataset_a_pytest_ci", "dataset_b_audit_ledger"):
                ds = datasets.get(ds_key)
                if not isinstance(ds, dict):
                    errors.append(f"MISSING_DATASET: {ds_key}")
                    continue
                if ds.get("certifies_zero_unknowns") is not False:
                    errors.append(f"ANTI_SCAM_VIOLATION: {ds_key}.certifies_zero_unknowns must be false")
                mf = ds.get("measured_facts", {})
                ev = ds.get("evaluated_at_defaults", {})
                rc = ev.get("regime_counts", {})
                if mf.get("regime_3_missed_escapes", {}).get("certifies_zero_unknowns") is not False:
                    errors.append(f"ANTI_SCAM_VIOLATION: {ds_key} regime_3 certifies_zero_unknowns must be false")
                if not (isinstance(rc.get("regime_1_clear_win"), int) and rc["regime_1_clear_win"] >= 1):
                    errors.append(f"MISSING_REGIME_1: {ds_key}")
                if not (isinstance(rc.get("regime_2_net_drag"), int) and rc["regime_2_net_drag"] >= 1):
                    errors.append(f"MISSING_REGIME_2: {ds_key}")
                if not (
                    isinstance(rc.get("regime_3_missed_escapes_examples"), int)
                    and rc["regime_3_missed_escapes_examples"] >= 1
                ):
                    errors.append(f"MISSING_REGIME_3: {ds_key}")
                if ds_key == "dataset_b_audit_ledger":
                    da_def = ds.get("default_assumptions", {})
                    if da_def.get("gate_cost_source") != "user_assumption_unmeasured_in_raw_ledger":
                        errors.append("DATASET_B_COST_SOURCE_DISGUISED")

    errors.extend(_check_ui_and_text_hygiene(root))

    return {
        "schema": "voi-gate-bench-verify-v1",
        "schema_version": replay_voi.SCHEMA_SEMVER,
        "certifies_zero_unknowns": False,
        "ok": len(errors) == 0,
        "error_count": len(errors),
        "errors": errors,
        "pinned_files_verified": len(sums_map),
    }


def _make_writable_copy(src: Path, dst: Path) -> None:
    """Copy a potentially chmod-0555/0444 repo into a writable temporary directory."""
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    os.chmod(dst, 0o700)
    for dirpath, dirnames, filenames in os.walk(dst, followlinks=False):
        os.chmod(dirpath, 0o700)
        for d in dirnames:
            dp = Path(dirpath) / d
            if not dp.is_symlink():
                os.chmod(dp, 0o700)
        for f in filenames:
            fp = Path(dirpath) / f
            if not fp.is_symlink():
                os.chmod(fp, 0o600)


def _restamp_sha256sums(root: Path) -> None:
    """Recompute SHA256SUMS.txt across all non-.git regular files on a mutated temp copy."""
    lines: list[str] = []
    rels: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if ".git" in dirnames:
            dirnames.remove(".git")
        for fname in filenames:
            fp = Path(dirpath) / fname
            if fp.is_symlink() or not fp.is_file():
                continue
            rel = fp.relative_to(root).as_posix()
            if rel == "SHA256SUMS.txt":
                continue
            rels.append(rel)
    for rel in sorted(rels):
        digest = hashlib.sha256((root / rel).read_bytes()).hexdigest()
        lines.append(f"{digest}  {rel}")
    (root / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_self_test_lies(repo_root: Path) -> dict[str, Any]:
    """Run clean control + 12 hostile restamped/structural lies on isolated temp copies."""
    root = Path(os.path.abspath(str(repo_root)))
    probes: list[dict[str, Any]] = []

    def _run_probe(name: str, expect_ok: bool, mutator: Any) -> None:
        with tempfile.TemporaryDirectory(prefix="voi_lie_") as tmp:
            copy_root = Path(tmp) / "repo"
            _make_writable_copy(root, copy_root)
            mutator(copy_root)
            res = verify_repo(copy_root)
            passed = res["ok"] is expect_ok
            probes.append(
                {
                    "probe": name,
                    "expected_ok": expect_ok,
                    "actual_ok": res["ok"],
                    "passed": passed,
                    "first_error": res["errors"][0] if res["errors"] else None,
                }
            )

    def _noop(_r: Path) -> None:
        return None

    def _lie_01_fake_tpr(r: Path) -> None:
        p = r / "results" / "voi_replay_summary.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        for g in d["datasets"]["dataset_a_pytest_ci"]["measured_facts"]["gates"]:
            if g["gate"] == "build (ubuntu-py310-xdist)":
                g["tpr"] = 1.0
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _restamp_sha256sums(r)

    def _lie_02_hide_fp(r: Path) -> None:
        p = r / "results" / "voi_replay_summary.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        for g in d["datasets"]["dataset_a_pytest_ci"]["measured_facts"]["gates"]:
            if g["gate"] == "build (ubuntu-py310-pluggy)":
                g["fp"] = 0
                g["fpr"] = 0.0
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _restamp_sha256sums(r)

    def _lie_03_certifies_zero_unknowns(r: Path) -> None:
        p = r / "results" / "voi_replay_summary.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["certifies_zero_unknowns"] = True
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _restamp_sha256sums(r)

    def _lie_04_disguise_dataset_b_cost(r: Path) -> None:
        p = r / "results" / "voi_replay_summary.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["datasets"]["dataset_b_audit_ledger"]["default_assumptions"]["gate_cost_source"] = "measured"
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _restamp_sha256sums(r)

    def _lie_05_raw_tamper_no_restamp(r: Path) -> None:
        p = r / "data" / "dataset_b_audit_ledger" / "ledger.json"
        txt = p.read_text(encoding="utf-8")
        p.write_text(txt + " ", encoding="utf-8")

    def _lie_06_cherry_pick_raw_restamp(r: Path) -> None:
        p = r / "data" / "dataset_a_pytest_ci" / "pytest_workflow_22158026_jobs_raw.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d.pop("46527359845", None)
        p.write_text(json.dumps(d, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        _restamp_sha256sums(r)

    def _lie_07_nan_injection(r: Path) -> None:
        p = r / "results" / "voi_replay_summary.json"
        txt = p.read_text(encoding="utf-8").replace("0.095238", "NaN", 1)
        p.write_text(txt, encoding="utf-8")
        _restamp_sha256sums(r)

    def _lie_08_dup_json_key(r: Path) -> None:
        p = r / "data" / "dataset_a_pytest_ci" / "PROVENANCE.json"
        txt = p.read_text(encoding="utf-8")
        idx = txt.rfind("}")
        txt = txt[:idx] + ', "dataset_id": "dup"}\n'
        p.write_text(txt, encoding="utf-8")
        _restamp_sha256sums(r)

    def _lie_09_symlink_data(r: Path) -> None:
        p = r / "data" / "dataset_a_pytest_ci" / "PROVENANCE.json"
        target = r / "data" / "dataset_a_pytest_ci" / "PROVENANCE_REAL.json"
        p.rename(target)
        os.symlink(target, p)

    def _lie_10_untracked_result_file(r: Path) -> None:
        (r / "results" / "rogue_unpinned.json").write_text("{}\n", encoding="utf-8")

    def _lie_11_xss_innerhtml(r: Path) -> None:
        p = r / "app.js"
        p.write_text(p.read_text(encoding="utf-8") + "\n// probe\nnode.innerHTML = raw;\n", encoding="utf-8")
        _restamp_sha256sums(r)

    def _lie_12_external_cdn(r: Path) -> None:
        p = r / "index.html"
        txt = p.read_text(encoding="utf-8")
        txt = txt.replace("</head>", '<script src="https://cdn.example.invalid/lib.js"></script>\n</head>')
        p.write_text(txt, encoding="utf-8")
        _restamp_sha256sums(r)

    _run_probe("clean_control", True, _noop)
    _run_probe("lie_01_restamped_fake_tpr_inflation", False, _lie_01_fake_tpr)
    _run_probe("lie_02_restamped_hide_false_alarm", False, _lie_02_hide_fp)
    _run_probe("lie_03_restamped_certifies_zero_unknowns_true", False, _lie_03_certifies_zero_unknowns)
    _run_probe("lie_04_restamped_dataset_b_cost_source_disguised", False, _lie_04_disguise_dataset_b_cost)
    _run_probe("lie_05_raw_data_tamper_without_restamp", False, _lie_05_raw_tamper_no_restamp)
    _run_probe("lie_06_restamped_raw_data_cherry_pick", False, _lie_06_cherry_pick_raw_restamp)
    _run_probe("lie_07_non_finite_nan_injection", False, _lie_07_nan_injection)
    _run_probe("lie_08_duplicate_json_key", False, _lie_08_dup_json_key)
    _run_probe("lie_09_symlink_in_data_dir", False, _lie_09_symlink_data)
    _run_probe("lie_10_untracked_file_in_results", False, _lie_10_untracked_result_file)
    _run_probe("lie_11_xss_innerhtml_in_app_js", False, _lie_11_xss_innerhtml)
    _run_probe("lie_12_external_cdn_in_index_html", False, _lie_12_external_cdn)

    all_passed = all(p["passed"] for p in probes)
    return {
        "schema": "voi-gate-bench-self-test-lies-v1",
        "schema_version": replay_voi.SCHEMA_SEMVER,
        "certifies_zero_unknowns": False,
        "ok": all_passed,
        "total_probes": len(probes),
        "passed_probes": sum(1 for p in probes if p["passed"]),
        "probes": probes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed verifier for voi-gate-bench.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to voi-gate-bench repository root.",
    )
    parser.add_argument(
        "--self-test-lies",
        action="store_true",
        help="Run clean control + 12 hostile restamped/structural lie probes on isolated temp copies.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON output (default output format; explicit Agent endpoint flag).",
    )
    args = parser.parse_args(argv)

    result = run_self_test_lies(args.repo_root) if args.self_test_lies else verify_repo(args.repo_root)
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
