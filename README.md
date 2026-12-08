# voi-gate-bench

**[Human (Browser UI)](#interactive-browser-viewer) · [Centaur (CLI & Audit Workflow)](#one-command-reproduction--1s-bare-python-stdlib) · [Agent (JSON Contract)](#three-endpoint-contract)**

Zero-dependency, MIT-licensed benchmark and client-side browser replay tool measuring when a verification gate lowers total expected cost, adds net drag, or misses unseen defects.

## Three-Endpoint Contract

| Endpoint | Entry Point | Contract & Guarantees |
|---|---|---|
| **Human** | `index.html` (`styles.css`, `app.js`) | Zero-CDN, zero-tracker interactive browser viewer with hard visual separation between locked `MEASURED FACTS` (SHA-256 pinned) and `USER ASSUMPTIONS` ($L_{\mathrm{esc}}$, $C_{\mathrm{fp}}$, $\alpha$, primary gate $g_1$, assumed Dataset B $C_g$), plus client-side `Load Your Own CSV` using pure `textContent` / `createElement` (`0` `innerHTML`). |
| **Centaur** | `/usr/bin/python3 -I scripts/replay_voi.py` & `scripts/verify_voi_bench.py` | 1-line `<1s` bare-stdlib replay from raw datasets or `--csv`, bidirectional `SHA256SUMS.txt` verification, and `--self-test-lies` (`13` clean/hostile restamped probes safe on `chmod 0555/0444` read-only copies, `PYC=0`). |
| **Agent** | `results/voi_replay_summary.json` & `--json` CLI flag | Versioned deterministic JSON (`schema_version: "1.0.0"`, `certifies_zero_unknowns: false`) emitted by both `scripts/replay_voi.py --json` and `scripts/verify_voi_bench.py --json` with explicit exit codes: `0` = `PASS`, `1` = `FAIL`, `2` = `USAGE`. |

## Core Equation

For a verification gate $g$ with execution cost $C_g$, base defect rate $p$, standalone recall $\mathrm{TPR}_g$, false-positive rate $\mathrm{FPR}_g$, Bayes false-discovery rate $\mathrm{FDR}_g = \frac{(1 - p)\,\mathrm{FPR}_g}{p\,\mathrm{TPR}_g + (1 - p)\,\mathrm{FPR}_g}$, escaped-defect cost $L_{\mathrm{esc}}$, false-alarm triage cost $C_{\mathrm{fp}}$, and alert-fatigue decay $\alpha \ge 0$:

$$\mathrm{TPR}_{\mathrm{eff}}(g, \alpha) = \frac{\mathrm{TPR}_g}{1 + \alpha \cdot \mathrm{FDR}_g}$$

$$\Delta\text{Cost}(g) = C_g + (1 - p)\,\mathrm{FPR}_g\,C_{\mathrm{fp}} - p\,\mathrm{TPR}_{\mathrm{eff}}(g, \alpha)\,L_{\mathrm{esc}}$$

$$L_{\mathrm{esc}}^*(g, \alpha) = \frac{C_g + (1 - p)\,\mathrm{FPR}_g\,C_{\mathrm{fp}}}{p\,\mathrm{TPR}_{\mathrm{eff}}(g, \alpha)}$$

When evaluating candidate gate $g_2$ added after an active gate $g_1$, double-counting correlated catches inflates apparent value. Marginal cost uses incremental lifts $\Delta\mathrm{TPR}(g_2 \mid g_1) = \mathrm{TPR}(g_1 \cup g_2) - \mathrm{TPR}(g_1)$ and $\Delta\mathrm{FPR}(g_2 \mid g_1) = \mathrm{FPR}(g_1 \cup g_2) - \mathrm{FPR}(g_1)$:

$$\Delta\text{Cost}(g_2 \mid g_1) = C_{g_2} + (1 - p)\,\Delta\mathrm{FPR}(g_2 \mid g_1)\,C_{\mathrm{fp}} - p\,\Delta\mathrm{TPR}_{\mathrm{eff}}(g_2 \mid g_1, \alpha)\,L_{\mathrm{esc}}$$

## Two Real Unedited Datasets

All raw inputs are committed verbatim with SHA-256 pins in `SHA256SUMS.txt` and per-dataset `PROVENANCE.json`.

| Dataset | Source | Scope & Selection Rule | Raw SHA-256 |
|---|---|---|---|
| **Dataset A** (`data/dataset_a_pytest_ci/`) | `pytest-dev/pytest` GitHub Actions workflow `22158026` (`.github/workflows/test.yml`), retrieved `2026-12-06T20:19:40Z` | All 84 contiguous non-cancelled completed runs from page 1 (`per_page=100&status=completed&page=1`; 16 cancelled run IDs logged in `PROVENANCE.json`). Raw `/runs/{id}/jobs` payloads. | `18ddbd9ac79857a52285343ea1ab65426ec80002afc392b10ee3ed4517833dd6` |
| **Dataset B** (`data/dataset_b_audit_ledger/`) | Full unedited multi-agent audit ledger (`FAILURE_SHAPES_LOG.jsonl`, 226 rows; `ledger.json`, 398 rows) pinned to GitHub commit `a2829198d7e3f356f29a56a1fef43809e6d37761` (`Atlas3DSS/chemistry-coprocessor`) and HF dataset `Atlas3D/verified-ledger-ratchet2-raw-traces` @ `042bda11bf6bbc284cb830596d495dcd0ad25bcf` | Zero rows dropped or edited: includes every false alarm, caveat, reviewer archive-selection defect, errata row, and R1/R2 miss. Gate runtimes $C_g$ are not recorded in the raw ledger and are isolated as explicit user assumptions. | `9279806f7ee310f28d09cf20dfda989dd5f9cf31b60a8c037a7eccc9eb192517` (`FAILURE_SHAPES_LOG.jsonl`), `8a57e1839621be50fd8e6a2d9ec1884ffff5061153b4f66240e896326e99a86a` (`ledger.json`) |

## Three Regimes Side-by-Side (Default Replay)

### Dataset A: `pytest-dev/pytest` CI Matrix (`N = 84`, `p = 8/84 = 9.52%`, defaults `L_esc = 120 min`, `C_fp = 15 min`, `alpha = 0`)

- **Regime 1 — Clear Win ($\Delta\text{Cost} < 0$):**
  - `build (ubuntu-py310-xdist)`: measured mean runtime `2.10 min` (`125.8 s`), `TPR = 7/8 (87.5%)`, `FPR = 0/76 (0.0%)`, $\Delta\text{Cost} = -7.90\text{ min/run}$, exact break-even $L_{\mathrm{esc}}^* = 25.2\text{ min}$.
- **Regime 2 — Net Drag ($\Delta\text{Cost} \ge 0$):**
  - **Redundant correlated legs ($\mathrm{TPR}(g_2 \mid g_1=\text{pass}) = 0.0\%$):** `build (ubuntu-py310-lsof-numpy-pexpect)` (`9.58 min`, standalone `TPR = 62.5%`), `build (windows-py314)` (`9.89 min`, standalone `TPR = 37.5%`), and `build (ubuntu-py312)` (`7.82 min`, standalone `TPR = 62.5%`) each catch zero defects missed by `build (ubuntu-py310-xdist)`, giving infinite marginal break-even ($L_{\mathrm{esc}}^* = \infty$).
  - **Redundant + noisy gate (`FPR > 0`):** `build (ubuntu-py310-pluggy)` (`2.11 min`, `FP = 1/76`, `FPR = 1.32%` on clean run `47587768017`, `0.0%` marginal lift after `ubuntu-py310-xdist`, marginal $\Delta\text{Cost} = +2.29\text{ min/run}$).
  - **Threshold-dependent orthogonal gate:** `build (ubuntu-pypy3-xdist)` (`5.47 min`, conditional marginal lift `1/1 = 100.0%` of the defect missed by `ubuntu-py310-xdist`, incremental $\Delta\mathrm{TPR} = 1/8 = 12.5\%$) has marginal break-even $L_{\mathrm{esc}}^* = 459.5\text{ min}$: net drag (`+4.04 min`) at `L_esc = 120 min`, net win above `460 min`.
- **Regime 3 — Missed Escapes (`certifies_zero_unknowns = false`):**
  - Run `46527359845` (`fix-13198-where-explanation`) slipped past `build (ubuntu-py310-xdist)` and 29 other CPython jobs; only `build (ubuntu-pypy3-xdist)` failed.
  - Run `46914930360` (`fix/pdb-exception-group-leaf`) slipped past 30 of 31 matrix jobs; only `build (ubuntu-py310-xdist)` failed.
  - Eight fast smoke jobs (`package`, `build (doctesting)`, `build (ubuntu-py310-freeze)`, and the five `unittest-*` jobs) missed `8/8 (100%)` of observed failing runs.

### Dataset B: Full Audit Ledger (`N = 398` runs, `226` failure shapes, `p = 82/398 = 20.60%`, defaults `L_esc = 240 min`, `C_fp = 15 min`, `alpha = 0`)

- **Gate cost disclosure:** Raw ledger files contain outcomes and survival flags, not wall-clock runtimes. Gate costs `C_g` below (`0.5 / 1.0 / 15.0 / 5.0 min`) are explicit user assumptions editable in the browser viewer.
- **Regime 1 — Clear Win ($\Delta\text{Cost} < 0$):**
  - `disjoint_blocker_audit`: catches `111/115 (96.52%)` logged blockers that survived both builder unit tests and builder-shipped verifiers, with conservative `FP = 5/280` (`1` invalid-review defect in `ledger.json` + `4` `ERRATA_CORRECTION` rows in `FAILURE_SHAPES_LOG.jsonl`, `FPR = 1.79%`, `FDR = 6.66%`). At assumed `C_g = 15.0 min`, marginal $\Delta\text{Cost} = -32.51\text{ min/run}$ and $L_{\mathrm{esc}}^* = 76.5\text{ min}$.
- **Regime 2 — Net Drag ($\Delta\text{Cost} \ge 0$):**
  - `strict_zero_caveat_stop_gate` (blocking merges on non-blocking caveats after `disjoint_blocker_audit`): adds `0/115 (0.0%)` marginal blocker lift while triggering `115/280 (41.07%)` false-alarm stops (`PASS WITH CAVEATS` rows on passing runs; standalone `FDR = 62.12%`, marginal `FDR = 100.0%`). At assumed `C_g = 5.0 min`, marginal $\Delta\text{Cost} = +9.89\text{ min/run}$ ($L_{\mathrm{esc}}^* = \infty$).
  - `builder_shipped_verifier` after `builder_unit_tests`: marginal catch `2/113` remaining blockers ($\Delta\mathrm{TPR} = 1.74\%$), break-even $L_{\mathrm{esc}}^* = 279.1\text{ min}$ (`+0.14 min/run` at `L_esc = 240 min`).
- **Regime 3 — Missed Escapes (`certifies_zero_unknowns = false`):**
  - `224/226 (99.12%)` logged failure shapes survived `builder_unit_tests` (`113/115 = 98.26%` of blockers).
  - `222/226 (98.23%)` survived both `builder_unit_tests` and `builder_shipped_verifier` (`111/115 = 96.52%` of blockers).
  - Disjoint audits also miss defects: the raw ledger logs multi-round R1-to-R2/R3 failures, `1` invalid-review archive defect, `3` prelaunch checker false-acceptance defects, `4` errata corrections, and `1` unconfirmed static finding.

## One-Command Reproduction (< 1s, Bare Python Stdlib)

```sh
# 1. Replay both real datasets from raw files (deterministically writes results/voi_replay_summary.json)
/usr/bin/python3 -I scripts/replay_voi.py --json

# 2. Verify SHA-256 pins, raw-to-summary recomputation equality, anti-scam invariants, and UI hygiene
/usr/bin/python3 -I scripts/verify_voi_bench.py --json

# 3. Run clean control + 12 hostile restamped/structural lie probes (works on chmod 0555/0444 read-only copies)
/usr/bin/python3 -I scripts/verify_voi_bench.py --self-test-lies --json

# 4. Run full zero-mock unit test suite
/usr/bin/python3 -I tests/test_voi_bench.py

# 5. Replay your own CSV from the command line (exit codes: 0 PASS, 1 FAIL, 2 USAGE)
/usr/bin/python3 -I scripts/replay_voi.py --print-csv-template > /tmp/sample.csv
/usr/bin/python3 -I scripts/replay_voi.py --csv /tmp/sample.csv --l-esc 120 --c-fp 15 --alpha 0.5 --json
```

## Interactive Browser Viewer

Open locally with Python's built-in static server (zero CDNs, zero trackers, zero server uploads):

```sh
/usr/bin/python3 -I -m http.server 8000
```

Visit `http://127.0.0.1:8000/`. Use **Load Your Own CSV** to drop in a local CSV (`run_id,gate,cost_minutes,flagged,true_defect`); all parsing and DOM updates stay client-side using `textContent` and `createElement` only.

## License

MIT (`LICENSE`).

---

*Open frontier questions & prior-art calls: [nulspec.com/questions](https://nulspec.com/questions/) · Minimal Viable Corpus v1.1 (`btih:6bb952396faccd6d30d9b3e5b76d51b30582cc0b`) — pointers to earlier work or concrete counterexamples are welcome.*
