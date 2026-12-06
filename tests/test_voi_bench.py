#!/usr/bin/env python3
"""Zero-mock unit and adversarial integration tests for voi-gate-bench."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import replay_voi  # noqa: E402
import verify_voi_bench  # noqa: E402


class TestVoiMathAndValidation(unittest.TestCase):
    def test_strict_parsers_and_scalars(self) -> None:
        self.assertEqual(replay_voi.strict_finite_number(3, "x", min_value=0.0), 3.0)
        self.assertEqual(replay_voi.strict_int(5, "k", min_value=1), 5)
        for bad in (True, False, "3", None, float("nan"), float("inf"), -1.0):
            with self.assertRaises(ValueError):
                replay_voi.strict_finite_number(bad, "x", min_value=0.0)
        for bad_i in (True, 1.5, "1", -2):
            with self.assertRaises(ValueError):
                replay_voi.strict_int(bad_i, "k", min_value=0)

        with self.assertRaises(ValueError):
            replay_voi.strict_json_loads('{"a": NaN}')
        with self.assertRaises(ValueError):
            replay_voi.strict_json_loads('{"a": 1, "a": 2}')
        self.assertEqual(replay_voi.strict_json_loads('{"a": 1}'), {"a": 1})

    def test_voi_equation_alert_fatigue_and_regimes(self) -> None:
        # Clean gate (FPR=0 => FDR=0 => invariant to alpha)
        res_clean = replay_voi.compute_voi_metrics(
            cost_c_g=2.0,
            base_rate_p=0.1,
            tpr=0.8,
            fpr=0.0,
            fdr=0.0,
            l_esc=100.0,
            c_fp=15.0,
            alpha=3.0,
        )
        self.assertAlmostEqual(res_clean["tpr_eff"], 0.8, places=6)
        self.assertAlmostEqual(res_clean["delta_cost"], -6.0, places=6)
        self.assertAlmostEqual(res_clean["breakeven_L_esc"], 25.0, places=6)

        # Noisy gate (FPR=0.2 => FDR > 0 => TPR_eff drops with alpha)
        p, tpr, fpr = 0.1, 0.8, 0.2
        fdr = ((1.0 - p) * fpr) / (p * tpr + (1.0 - p) * fpr)
        res_noisy_0 = replay_voi.compute_voi_metrics(
            cost_c_g=2.0, base_rate_p=p, tpr=tpr, fpr=fpr, fdr=fdr, l_esc=100.0, c_fp=15.0, alpha=0.0
        )
        res_noisy_2 = replay_voi.compute_voi_metrics(
            cost_c_g=2.0, base_rate_p=p, tpr=tpr, fpr=fpr, fdr=fdr, l_esc=100.0, c_fp=15.0, alpha=2.0
        )
        self.assertLess(res_noisy_2["tpr_eff"], res_noisy_0["tpr_eff"])
        self.assertGreater(res_noisy_2["breakeven_L_esc"], res_noisy_0["breakeven_L_esc"])

        # Zero TPR => breakeven None
        res_zero = replay_voi.compute_voi_metrics(
            cost_c_g=1.0, base_rate_p=0.1, tpr=0.0, fpr=0.0, fdr=0.0, l_esc=100.0, c_fp=15.0, alpha=0.0
        )
        self.assertIsNone(res_zero["breakeven_L_esc"])

        # Out-of-bounds probability or inconsistent FDR rejected
        with self.assertRaises(ValueError):
            replay_voi.compute_voi_metrics(
                cost_c_g=1.0, base_rate_p=1.2, tpr=0.5, fpr=0.0, fdr=0.0, l_esc=10.0, c_fp=1.0, alpha=0.0
            )
        with self.assertRaises(ValueError):
            replay_voi.compute_voi_metrics(
                cost_c_g=1.0, base_rate_p=0.1, tpr=0.5, fpr=0.1, fdr=0.0, l_esc=10.0, c_fp=1.0, alpha=0.0
            )

        # Cover all classify_regime branches
        self.assertEqual(
            replay_voi.classify_regime(delta_cost=-1.0, catches=3, marginal_catches=None, fpr=0.0, is_primary=True),
            ("regime_1_clear_win", "net_cost_reduction"),
        )
        self.assertEqual(
            replay_voi.classify_regime(delta_cost=1.0, catches=3, marginal_catches=0, fpr=0.05, is_primary=False),
            ("regime_2_net_drag", "redundant_and_noisy_fpr"),
        )
        self.assertEqual(
            replay_voi.classify_regime(delta_cost=1.0, catches=3, marginal_catches=0, fpr=0.0, is_primary=False),
            ("regime_2_net_drag", "redundant_zero_marginal_lift"),
        )
        self.assertEqual(
            replay_voi.classify_regime(delta_cost=1.0, catches=0, marginal_catches=None, fpr=0.05, is_primary=True),
            ("regime_2_net_drag", "zero_catches_and_false_alarms"),
        )
        self.assertEqual(
            replay_voi.classify_regime(delta_cost=1.0, catches=0, marginal_catches=None, fpr=0.0, is_primary=True),
            ("regime_2_net_drag", "zero_observed_catches"),
        )
        self.assertEqual(
            replay_voi.classify_regime(delta_cost=1.0, catches=2, marginal_catches=1, fpr=0.2, is_primary=False),
            ("regime_2_net_drag", "high_fpr_overhead"),
        )
        self.assertEqual(
            replay_voi.classify_regime(delta_cost=1.0, catches=2, marginal_catches=1, fpr=0.0, is_primary=False),
            ("regime_2_net_drag", "below_breakeven_threshold"),
        )

    def test_classify_ledger_status_branches(self) -> None:
        self.assertEqual(replay_voi.classify_ledger_status("PASS WITH CAVEATS"), "pass_with_caveats")
        self.assertEqual(replay_voi.classify_ledger_status("Audited PASS (0 blockers)"), "pass_clean")
        self.assertEqual(replay_voi.classify_ledger_status("Audited PASS — H_B5 FALSIFIED"), "partial")
        self.assertEqual(replay_voi.classify_ledger_status("FAIL"), "fail_or_stop")
        self.assertEqual(replay_voi.classify_ledger_status("Partial-Mixed"), "partial")
        self.assertEqual(replay_voi.classify_ledger_status("Something REJECTED later"), "fail_or_stop")
        self.assertEqual(replay_voi.classify_ledger_status("Custom verified PASS"), "pass_clean")
        self.assertEqual(replay_voi.classify_ledger_status("Diagnostic"), "prelaunch_or_diagnostic")

    def test_safe_regular_file_and_jsonl_errors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="voi_fs_") as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            good = root / "ok.jsonl"
            good.write_text('{"a": 1}\n\n{"b": 2}\n', encoding="utf-8")
            self.assertEqual(replay_voi.safe_regular_file(str(good), root_dir=root), good.resolve())
            self.assertEqual(replay_voi.safe_regular_file(good, root_dir=None), good.resolve())
            self.assertEqual(len(replay_voi.load_strict_jsonl_file(good, root_dir=root)), 2)

            bad_jsonl = root / "bad.jsonl"
            bad_jsonl.write_text("[1, 2]\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                replay_voi.load_strict_jsonl_file(bad_jsonl, root_dir=root)

            # Parent traversal
            with self.assertRaises(ValueError):
                replay_voi.safe_regular_file(root / ".." / "root" / "ok.jsonl", root_dir=root)

            # Root escape
            outside = Path(tmp) / "outside.txt"
            outside.write_text("x", encoding="utf-8")
            with self.assertRaises(ValueError):
                replay_voi.safe_regular_file(outside, root_dir=root)

            # Symlink component with and without root_dir
            sym = root / "sym.txt"
            os.symlink(good, sym)
            with self.assertRaises(ValueError):
                replay_voi.safe_regular_file(sym, root_dir=root)
            with self.assertRaises(ValueError):
                replay_voi.safe_regular_file(sym, root_dir=None)

            # Symlink ancestor in root_dir
            sym_root = Path(tmp) / "sym_root"
            os.symlink(root, sym_root)
            with self.assertRaises(ValueError):
                replay_voi.safe_regular_file(sym_root / "ok.jsonl", root_dir=sym_root)

            # FIFO rejected
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                replay_voi.safe_regular_file(fifo, root_dir=root)

            # Hardlink rejected
            hl = root / "hardlink.jsonl"
            os.link(good, hl)
            with self.assertRaises(ValueError):
                replay_voi.safe_regular_file(hl, root_dir=root)


class TestReplayAndCli(unittest.TestCase):
    def test_full_replay_and_cli_modes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = replay_voi.main(["--print-csv-template"])
        self.assertEqual(rc, 0)
        self.assertIn("run_id,gate,cost_minutes,flagged,true_defect", buf.getvalue())

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = replay_voi.main(["--repo-root", str(REPO_ROOT), "--stdout-only", "--json"])
        self.assertEqual(rc2, 0)
        summary = json.loads(buf2.getvalue())
        self.assertEqual(summary["schema_version"], replay_voi.SCHEMA_SEMVER)
        self.assertFalse(summary["certifies_zero_unknowns"])
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["dataset_a"]["n_runs"], 84)
        self.assertEqual(summary["dataset_b"]["ledger_total_rows"], 398)
        self.assertEqual(summary["dataset_b"]["failure_shapes_total_rows"], 226)

        # Agent exit-code contract on replay_voi.py: 1 on FAIL, 2 on USAGE
        err_buf = io.StringIO()
        with redirect_stdout(err_buf):
            rc_fail = replay_voi.main(["--csv", str(REPO_ROOT / "nonexistent_file.csv"), "--json"])
        self.assertEqual(rc_fail, 1)
        err_payload = json.loads(err_buf.getvalue())
        self.assertFalse(err_payload["ok"])
        self.assertEqual(err_payload["schema_version"], replay_voi.SCHEMA_SEMVER)
        self.assertFalse(err_payload["certifies_zero_unknowns"])

        with self.assertRaises(SystemExit) as cm_usage:
            with io.StringIO() as devnull:
                old_err = sys.stderr
                sys.stderr = devnull
                try:
                    replay_voi.main(["--unknown-usage-flag"])
                finally:
                    sys.stderr = old_err
        self.assertEqual(cm_usage.exception.code, 2)

        with tempfile.TemporaryDirectory(prefix="voi_cli_") as tmp:
            out_json = Path(tmp) / "replay.json"
            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc3 = replay_voi.main(["--repo-root", str(REPO_ROOT), "--output", str(out_json)])
            self.assertEqual(rc3, 0)
            self.assertTrue(out_json.is_file())

            # Custom CSV CLI + output + error cases
            csv_path = Path(tmp) / "custom.csv"
            csv_path.write_text(replay_voi.CSV_TEMPLATE, encoding="utf-8")
            csv_out = Path(tmp) / "custom_out.json"
            buf4 = io.StringIO()
            with redirect_stdout(buf4):
                rc4 = replay_voi.main(
                    [
                        "--csv",
                        str(csv_path),
                        "--l-esc",
                        "120",
                        "--c-fp",
                        "15",
                        "--alpha",
                        "0.5",
                        "--primary-gate",
                        "fast_lint",
                        "--output",
                        str(csv_out),
                    ]
                )
            self.assertEqual(rc4, 0)
            parsed = json.loads(csv_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed["dataset_id"], "custom_csv")
            self.assertFalse(parsed["certifies_zero_unknowns"])
            self.assertEqual(parsed["measured_facts"]["n_runs"], 4)

            # Dataset B custom assumed_gate_costs override
            db_alt = replay_voi.replay_dataset_b(
                REPO_ROOT, assumed_gate_costs={"disjoint_blocker_audit": 20.0}
            )
            self.assertEqual(
                db_alt["default_assumptions"]["assumed_gate_costs_minutes"]["disjoint_blocker_audit"],
                20.0,
            )

            # Malformed CSV error paths
            bad_cases = [
                "",
                "run_id,gate\nr1,g1\n",
                "run_id,gate,cost_minutes,flagged,true_defect\n,g1,1.0,1,1\n",
                "run_id,gate,cost_minutes,flagged,true_defect\nr1,g1,abc,1,1\n",
                "run_id,gate,cost_minutes,flagged,true_defect\nr1,g1,1.0,maybe,1\n",
                "run_id,gate,cost_minutes,flagged,true_defect\nr1,g1,1.0,1,1\nr1,g2,1.0,0,0\n",
                "run_id,gate,cost_minutes,flagged,true_defect\n",
            ]
            for idx, content in enumerate(bad_cases):
                bp = Path(tmp) / f"bad_{idx}.csv"
                bp.write_text(content, encoding="utf-8")
                with self.assertRaises(ValueError):
                    replay_voi.replay_custom_csv(bp)

    def test_dataset_a_and_b_malformed_raw_errors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="voi_bad_raw_") as tmp:
            copy_root = Path(tmp) / "repo"
            verify_voi_bench._make_writable_copy(REPO_ROOT, copy_root)

            # Missing check job in Dataset A
            da_path = copy_root / "data" / "dataset_a_pytest_ci" / "pytest_workflow_22158026_jobs_raw.json"
            da_path.write_text('{"1": {"jobs": [{"name": "only_job", "conclusion": "success"}]}}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                replay_voi.replay_dataset_a(copy_root)

            # Empty jobs array
            da_path.write_text('{"1": {"jobs": []}}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                replay_voi.replay_dataset_a(copy_root)

            # Unexpected check conclusion
            da_path.write_text(
                '{"1": {"jobs": [{"name": "check", "conclusion": "cancelled"}]}}\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                replay_voi.replay_dataset_a(copy_root)

            # Missing timestamps on matrix job
            da_path.write_text(
                '{"1": {"jobs": [{"name": "check", "conclusion": "success"}, {"name": "g1", "conclusion": "success"}]}}\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                replay_voi.replay_dataset_a(copy_root)

            # Non-dict root
            da_path.write_text("[]\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                replay_voi.replay_dataset_a(copy_root)

            # Dataset B invalid ledger root and row type
            led_path = copy_root / "data" / "dataset_b_audit_ledger" / "ledger.json"
            led_path.write_text("{}\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                replay_voi.replay_dataset_b(copy_root)
            led_path.write_text("[123]\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                replay_voi.replay_dataset_b(copy_root)

            # Empty run matrix / missing gate durations
            with self.assertRaises(ValueError):
                replay_voi._evaluate_run_matrix(
                    dataset_id="x",
                    title="t",
                    runs=[],
                    gate_names=["g1"],
                    gate_durations_minutes={"g1": [1.0]},
                    primary_gate="g1",
                    l_esc=10.0,
                    c_fp=1.0,
                    alpha=0.0,
                    cost_source="c",
                    source_files=[],
                    provenance_summary={},
                    escape_note="n",
                )
            with self.assertRaises(ValueError):
                replay_voi._evaluate_run_matrix(
                    dataset_id="x",
                    title="t",
                    runs=[{"run_id": "1", "defect": False, "failed_gates": set()}],
                    gate_names=["g1"],
                    gate_durations_minutes={},
                    primary_gate="missing_gate",
                    l_esc=10.0,
                    c_fp=1.0,
                    alpha=0.0,
                    cost_source="c",
                    source_files=[],
                    provenance_summary={},
                    escape_note="n",
                )


class TestVerifierAndReadOnlySelfTestLies(unittest.TestCase):
    def test_verify_repo_and_self_test_lies_on_readonly_copy(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = verify_voi_bench.main(["--repo-root", str(REPO_ROOT), "--json"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["ok"], out["errors"])
        self.assertEqual(out["schema_version"], replay_voi.SCHEMA_SEMVER)
        self.assertFalse(out["certifies_zero_unknowns"])

        # Agent exit-code contract on verify_voi_bench.py: 1 on FAIL, 2 on USAGE
        with tempfile.TemporaryDirectory(prefix="voi_rc_") as tmp_rc:
            bad_root = Path(tmp_rc) / "bad"
            bad_root.mkdir()
            fail_buf = io.StringIO()
            with redirect_stdout(fail_buf):
                rc_fail = verify_voi_bench.main(["--repo-root", str(bad_root), "--json"])
            self.assertEqual(rc_fail, 1)
            fail_obj = json.loads(fail_buf.getvalue())
            self.assertFalse(fail_obj["ok"])
            self.assertEqual(fail_obj["schema_version"], replay_voi.SCHEMA_SEMVER)
            self.assertFalse(fail_obj["certifies_zero_unknowns"])

        with self.assertRaises(SystemExit) as cm_vusage:
            with io.StringIO() as devnull:
                old_err = sys.stderr
                sys.stderr = devnull
                try:
                    verify_voi_bench.main(["--unknown-usage-flag"])
                finally:
                    sys.stderr = old_err
        self.assertEqual(cm_vusage.exception.code, 2)

        # Copy repo, chmod 0555/0444 strictly read-only, and run --self-test-lies against it
        with tempfile.TemporaryDirectory(prefix="voi_ro_") as tmp:
            ro_root = Path(tmp) / "ro_repo"
            verify_voi_bench._make_writable_copy(REPO_ROOT, ro_root)
            for dirpath, dirnames, filenames in os.walk(ro_root, topdown=False):
                for f in filenames:
                    os.chmod(Path(dirpath) / f, 0o444)
                os.chmod(dirpath, 0o555)
            try:
                buf_lies = io.StringIO()
                with redirect_stdout(buf_lies):
                    rc_lies = verify_voi_bench.main(["--repo-root", str(ro_root), "--self-test-lies", "--json"])
                self.assertEqual(rc_lies, 0)
                lies = json.loads(buf_lies.getvalue())
                self.assertTrue(lies["ok"])
                self.assertEqual(lies["schema_version"], replay_voi.SCHEMA_SEMVER)
                self.assertFalse(lies["certifies_zero_unknowns"])
                self.assertEqual(lies["passed_probes"], 13)
            finally:
                for dirpath, dirnames, filenames in os.walk(ro_root):
                    os.chmod(dirpath, 0o700)
                    for f in filenames:
                        os.chmod(Path(dirpath) / f, 0o600)

    def test_verifier_edge_error_branches(self) -> None:
        with tempfile.TemporaryDirectory(prefix="voi_edge_") as tmp:
            # 1. Malformed SHA256SUMS lines, duplicates, bad digest, bad path, missing target, empty file
            c1 = Path(tmp) / "c1"
            verify_voi_bench._make_writable_copy(REPO_ROOT, c1)
            (c1 / "SHA256SUMS.txt").write_text(
                "\n"
                "only_one_token\n"
                "badhex  README.md\n"
                + ("a" * 64) + "  ../escape.txt\n"
                + ("a" * 64) + "  *README.md\n"
                + ("a" * 64) + "  README.md\n"
                + ("a" * 64) + "  nonexistent.txt\n",
                encoding="utf-8",
            )
            r1 = verify_voi_bench.verify_repo(c1)
            self.assertFalse(r1["ok"])
            joined1 = "\n".join(r1["errors"])
            self.assertIn("SHA256SUMS_FORMAT_ERROR", joined1)
            self.assertIn("SHA256SUMS_BAD_DIGEST", joined1)
            self.assertIn("SHA256SUMS_BAD_PATH", joined1)
            self.assertIn("SHA256SUMS_DUPLICATE_PATH", joined1)
            self.assertIn("SHA256SUMS_TARGET_ERROR", joined1)

            # Empty SHA256SUMS
            (c1 / "SHA256SUMS.txt").write_text("\n", encoding="utf-8")
            self.assertIn("SHA256SUMS_EMPTY", "\n".join(verify_voi_bench.verify_repo(c1)["errors"]))

            # Missing SHA256SUMS
            (c1 / "SHA256SUMS.txt").unlink()
            self.assertIn("SHA256SUMS_READ_ERROR", "\n".join(verify_voi_bench.verify_repo(c1)["errors"]))

            # 2. Bytecode clutter, symlink dir, CSS CDN, UI separation missing, PII/UUID/email leaks
            c2 = Path(tmp) / "c2"
            verify_voi_bench._make_writable_copy(REPO_ROOT, c2)
            (c2 / "scripts" / "__pycache__").mkdir()
            (c2 / "scripts" / "junk.pyc").write_bytes(b"0")
            os.symlink(c2 / "scripts", c2 / "symdir")
            (c2 / "styles.css").write_text('@import "https://cdn.example.invalid/a.css";\n', encoding="utf-8")
            (c2 / "index.html").write_text("<html><body>plain</body></html>\n", encoding="utf-8")
            leak_home = "/" + "ho" + "me/alice/secret.txt"
            leak_uuid = "G" + "PU-12345678-1234-1234-1234-1234567890ab"
            leak_email = "alice" + "@" + "example.invalid"
            (c2 / "README.md").write_text(f"{leak_home}\n{leak_uuid}\n{leak_email}\n", encoding="utf-8")
            (c2 / "LICENSE").unlink()
            r2 = verify_voi_bench.verify_repo(c2)
            self.assertFalse(r2["ok"])
            joined2 = "\n".join(r2["errors"])
            self.assertIn("BYTECODE_CLUTTER", joined2)
            self.assertIn("SYMLINK_REJECTED", joined2)
            self.assertIn("UI_CDN_FORBIDDEN", joined2)
            self.assertIn("UI_MISSING_SEPARATION", joined2)
            self.assertIn("PII_LOCAL_PATH_LEAK", joined2)
            self.assertIn("GPU_UUID_LEAK", joined2)
            self.assertIn("EMAIL_PII_LEAK", joined2)
            self.assertIn("MISSING_OR_UNSAFE_FILE", joined2)

            # 3. Provenance schema/commit errors & summary anti-scam field errors
            c3 = Path(tmp) / "c3"
            verify_voi_bench._make_writable_copy(REPO_ROOT, c3)
            (c3 / "data" / "dataset_a_pytest_ci" / "PROVENANCE.json").write_text("[]\n", encoding="utf-8")
            db_prov = c3 / "data" / "dataset_b_audit_ledger" / "PROVENANCE.json"
            p_obj = json.loads(db_prov.read_text(encoding="utf-8"))
            p_obj["upstream_github_commit_sha"] = "PENDING"
            p_obj["upstream_hf_revision_sha"] = "SHORT"
            db_prov.write_text(json.dumps(p_obj) + "\n", encoding="utf-8")
            sum_p = c3 / "results" / "voi_replay_summary.json"
            s_obj = json.loads(sum_p.read_text(encoding="utf-8"))
            s_obj["schema"] = "wrong"
            s_obj["schema_version"] = "0.0.0"
            s_obj["datasets"]["dataset_a_pytest_ci"]["certifies_zero_unknowns"] = True
            s_obj["datasets"]["dataset_a_pytest_ci"]["measured_facts"]["regime_3_missed_escapes"][
                "certifies_zero_unknowns"
            ] = True
            s_obj["datasets"]["dataset_a_pytest_ci"]["evaluated_at_defaults"]["regime_counts"] = {
                "regime_1_clear_win": 0,
                "regime_2_net_drag": 0,
                "regime_3_missed_escapes_examples": 0,
            }
            s_obj["datasets"].pop("dataset_b_audit_ledger")
            sum_p.write_text(json.dumps(s_obj) + "\n", encoding="utf-8")
            r3 = verify_voi_bench.verify_repo(c3)
            self.assertFalse(r3["ok"])
            joined3 = "\n".join(r3["errors"])
            self.assertIn("PROVENANCE_INVALID_TYPE", joined3)
            self.assertIn("DATASET_B_INVALID_GITHUB_COMMIT_SHA", joined3)
            self.assertIn("DATASET_B_INVALID_HF_REVISION_SHA", joined3)
            self.assertIn("BAD_SCHEMA", joined3)
            self.assertIn("BAD_SCHEMA_VERSION", joined3)
            self.assertIn("MISSING_REGIME_1", joined3)
            self.assertIn("MISSING_REGIME_2", joined3)
            self.assertIn("MISSING_REGIME_3", joined3)
            self.assertIn("MISSING_DATASET", joined3)

            # Empty provenance files list & missing datasets map
            (c3 / "data" / "dataset_a_pytest_ci" / "PROVENANCE.json").write_text('{"files": []}\n', encoding="utf-8")
            sum_p.write_text('{"schema": "voi-gate-bench-replay-v1", "certifies_zero_unknowns": false}\n', encoding="utf-8")
            r4 = verify_voi_bench.verify_repo(c3)
            joined4 = "\n".join(r4["errors"])
            self.assertIn("PROVENANCE_EMPTY_FILES", joined4)
            self.assertIn("MISSING_DATASETS_MAP", joined4)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
