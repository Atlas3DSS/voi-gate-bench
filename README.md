# voi-gate-bench

## What We Cannot Say

- **`certifies_zero_unknowns: false`:** Passing `scripts/replay_voi.py`, `scripts/verify_voi_bench.py`, `--self-test-lies`, `tests/test_voi_bench.py`, or every CI matrix job does not establish zero undiscovered defects in this repository, its browser viewer, or any software system evaluated with it.
- **Dataset A ground-truth and scope boundaries (`data/dataset_a_pytest_ci/`):** Ground truth is strictly the GitHub Actions workflow `22158026` `check` summary conclusion across `N = 84` contiguous completed runs (`8` failing runs, `1` false alarm) from `2026-11-30` to `2026-12-06` in one Python repository (`pytest-dev/pytest`), excluding `16` cancelled runs. This snapshot cannot measure post-merge bugs that passed all `31` matrix jobs, defects inside excluded cancelled runs, runner dollar billing, queue wait, parallel critical-path latency, or generalization to other repositories or time windows.
- **Dataset B unmeasured costs, survivorship bias, and cross-file coupling (`data/dataset_b_audit_ledger/`):** Raw files (`ledger.json`, `FAILURE_SHAPES_LOG.jsonl`) do not record per-gate wall-clock durations; Dataset B `C_g` values (`0.5 / 1.0 / 15.0 / 5.0 min`) are unmeasured user assumptions. `FAILURE_SHAPES_LOG.jsonl` (`226` rows, `115` blockers) is a retrospective audit ledger rather than a log of every local pre-audit catch, so builder-gate recall applies only to logged failure shapes and `disjoint_blocker_audit` recall (`111/115`) cannot bound defects that escaped disjoint audit altogether. Base defect rate `p = 82/398` (`fail_or_stop` bucket, with `21` `partial` and `15` `prelaunch_or_diagnostic` rows excluded from both `fail_or_stop` and the `280` passing-run denominator) is coupled across files with blocker recall and passing-run FPR; all rows come from one upstream archive (`Atlas3DSS/chemistry-coprocessor` @ `a2829198d7e3f356f29a56a1fef43809e6d37761`), leaving cross-organization generalization unmeasured.
- **Model and test-coverage boundaries:** Alert-fatigue decay $\mathrm{TPR}_{\mathrm{eff}}(g, \alpha) = \mathrm{TPR}_g / (1 + \alpha \cdot \mathrm{FDR}_g)$ is an assumed parametric form, not an empirically fitted human-response curve in this repository. CI (`.github/workflows/verify.yml`) checks `node --check app.js` and static hygiene regexes rather than executing live browser DOM/CSV interactions, and `< 1s` replay latency is hardware-dependent.

## What We Can Falsify

| ID | Falsifiable Statement | Binary Kill Condition | Status |
|---|---|---|---|
| **F1** | `scripts/replay_voi.py` deterministically reproduces `results/voi_replay_summary.json` from the pinned raw files in `data/` with `schema_version: "1.0.0"`, `certifies_zero_unknowns: false`, and every tracked non-`SHA256SUMS.txt` file matching `SHA256SUMS.txt`. | Running `/usr/bin/python3 -I scripts/verify_voi_bench.py --json` on a clean checkout exits non-zero or reports `ok: false`, `SHA256_MISMATCH`, or `SUMMARY_RECOMPUTE_MISMATCH`. | **not yet falsified** (CI workflow `Verify voi-gate-bench` run `48187297698` on `0c0bce903b` exited `0`) |
| **F2** | `scripts/verify_voi_bench.py --self-test-lies` passes the `1` clean control and rejects all `12` restamped/structural tamper probes (`lie_01`–`lie_12`), including on `chmod 0555/0444` read-only copies with zero `.pyc`/`__pycache__` artifacts. | Running `/usr/bin/python3 -I scripts/verify_voi_bench.py --self-test-lies --json` or `/usr/bin/python3 -I tests/test_voi_bench.py` exits non-zero, reports `passed_probes != 13`, or writes any `.pyc`/`__pycache__` entry. | **not yet falsified** (CI run `48187297698` on `0c0bce903b` exited `0`) |
| **F3** | On pinned Dataset A (`N = 84`, `p = 8/84`, defaults `L_esc = 120`, `C_fp = 15`, `alpha = 0`), `build (ubuntu-py310-xdist)` yields `TPR = 7/8`, `FPR = 0/76`, $\Delta\text{Cost} = -7.90\text{ min/run}$; `build (ubuntu-py310-pluggy)` has `FP = 1/76` (`run_id 47587768017`) and marginal $\Delta\text{Cost} = +2.29\text{ min/run}$; `build (ubuntu-pypy3-xdist)` has marginal $L_{\mathrm{esc}}^* = 459.5\text{ min}$; and `9` jobs (`package`, `build (doctesting)`, `build (ubuntu-py310-freeze)`, and `6` `unittest-*` jobs) record `TP = 0/8`. | Independent recomputation from `data/dataset_a_pytest_ci/pytest_workflow_22158026_jobs_raw.json` (SHA-256 `18ddbd9a...`) disagrees on any count or metric outside 6-decimal rounding. | **not yet falsified** (reconciled against `results/voi_replay_summary.json` and `scripts/replay_voi.py` at `0c0bce903b`) |
| **F4** | On pinned Dataset B (`398` `ledger.json` rows, `226` `FAILURE_SHAPES_LOG.jsonl` rows, `115` blockers, `280` passing runs, defaults `L_esc = 240`, `C_fp = 15`, `alpha = 0`, assumed `C_g = 0.5 / 1.0 / 15.0 / 5.0 min`), `224/226` shapes survive unit tests, `222/226` (`111/115` blockers) survive both builder gates, `disjoint_blocker_audit` records `FP = 5/280` and marginal $\Delta\text{Cost} = -32.51\text{ min/run}$, and `strict_zero_caveat_stop_gate` adds `0/115` blockers with `115/280` false-alarm stops (`+9.89 min/run`). | Independent recomputation from the pinned raw files (`9279806f...`, `8a57e183...`) under the same status-bucket rules and assumed `C_g` disagrees on any count or metric outside 6-decimal rounding. | **not yet falsified** (reconciled against `results/voi_replay_summary.json` and `scripts/replay_voi.py` at `0c0bce903b`) |
| **F5** | Static browser files (`index.html`, `styles.css`, `app.js`) contain zero external HTTP/HTTPS `<script>`/`<link>`/`@import` references, zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval`/`new Function` sinks, valid JS syntax, and both `MEASURED FACTS` and `USER ASSUMPTIONS` sections. | `scripts/verify_voi_bench.py` flags `UI_CDN_FORBIDDEN`, `UI_XSS_FORBIDDEN`, or `UI_MISSING_SEPARATION`, or `node --check app.js` exits non-zero. | **not yet falsified** (CI run `48187297698` and static inspection at `0c0bce903b`) |
| **F6** | Full CLI replay finishes in `< 1s` wall time and the browser viewer (`index.html` + `app.js`) updates interactive sliders and client-side `Load Your Own CSV` outputs without runtime errors in a live browser. | Timed `/usr/bin/python3 -I scripts/replay_voi.py --stdout-only --json` exceeds `1.0s` on a test host, or a live browser test throws runtime errors or miscomputes slider/CSV outputs. | **untested** (not asserted by `.github/workflows/verify.yml` or executed in a live browser engine during this audit) |

## What We Cannot Falsify

The items below are chosen human design, scope, and licensing commitments; they carry zero weight inside formal or empirical verdicts:

- **Licensing and publication policy:** Distributing the code, browser viewer, and verbatim dataset snapshots under the MIT License (`LICENSE`).
- **Objective function and default assumptions:** Selecting linear expected single-run cost $\Delta\text{Cost}$, hyperbolic fatigue scaling $1 / (1 + \alpha \cdot \mathrm{FDR}_g)$, default parameters (`L_esc`, `C_fp`, `alpha`, primary gate `g_1`), and Dataset B assumed gate costs `C_g` (`0.5 / 1.0 / 15.0 / 5.0 min`).
- **Dataset scope and bucketing choices:** Choosing `pytest-dev/pytest` workflow `22158026` page 1 (excluding `16` cancelled runs) for Dataset A, the `Atlas3DSS/chemistry-coprocessor` R2 ledger archive for Dataset B, and the status-bucket rule separating `fail_or_stop`, `pass_clean`/`pass_with_caveats`, `partial`, and `prelaunch_or_diagnostic`.
- **Implementation and interface framing:** Enforcing bare Python stdlib (`python3 -I`, `PYC=0`), zero-CDN vanilla HTML/CSS/JS with visual separation of `MEASURED FACTS` and `USER ASSUMPTIONS`, and the Human/Centaur/Agent three-endpoint layout.

## Three-Endpoint Contract

**[Human (Browser UI)](#interactive-browser-viewer) · [Centaur (CLI & Audit Workflow)](#one-command-reproduction--1s-bare-python-stdlib) · [Agent (JSON Contract)](#three-endpoint-contract)**

Zero-dependency, MIT-licensed benchmark and client-side browser replay tool measuring when a verification gate lowers total expected cost, adds net drag, or misses unseen defects.

| Endpoint | Entry Point | Contract & Checked Invariants |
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
  - `build (ubuntu-py310-xdist)`: measured mean runtime `2.10 min` (`125.8 s`), `TPR = 7/8 (87.5%)`, `FPR = 0/76 (0.0%)`, $\Delta\text{Cost} = -7.90\text{ min/run}$, model break-even $L_{\mathrm{esc}}^* = 25.2\text{ min}$.
- **Regime 2 — Net Drag ($\Delta\text{Cost} \ge 0$):**
  - **Redundant correlated legs ($\mathrm{TPR}(g_2 \mid g_1=\text{pass}) = 0.0\%$):** `build (ubuntu-py310-lsof-numpy-pexpect)` (`9.58 min`, standalone `TPR = 62.5%`), `build (windows-py314)` (`9.89 min`, standalone `TPR = 37.5%`), and `build (ubuntu-py312)` (`7.82 min`, standalone `TPR = 62.5%`) each catch zero defects missed by `build (ubuntu-py310-xdist)`, giving infinite marginal break-even ($L_{\mathrm{esc}}^* = \infty$).
  - **Redundant + noisy gate (`FPR > 0`):** `build (ubuntu-py310-pluggy)` (`2.11 min`, `FP = 1/76`, `FPR = 1.32%` on clean run `47587768017`, `0.0%` marginal lift after `ubuntu-py310-xdist`, marginal $\Delta\text{Cost} = +2.29\text{ min/run}$).
  - **Threshold-dependent orthogonal gate:** `build (ubuntu-pypy3-xdist)` (`5.47 min`, conditional marginal lift `1/1 = 100.0%` of the defect missed by `ubuntu-py310-xdist`, incremental $\Delta\mathrm{TPR} = 1/8 = 12.5\%$) has marginal break-even $L_{\mathrm{esc}}^* = 459.5\text{ min}$: net drag (`+4.04 min`) at `L_esc = 120 min`, net win above `460 min`.
- **Regime 3 — Missed Escapes (`certifies_zero_unknowns = false`):**
  - Run `46527359845` (`fix-13198-where-explanation`) slipped past `build (ubuntu-py310-xdist)` and 29 other CPython jobs; only `build (ubuntu-pypy3-xdist)` failed.
  - Run `46914930360` (`fix/pdb-exception-group-leaf`) slipped past 30 of 31 matrix jobs; only `build (ubuntu-py310-xdist)` failed.
  - Nine fast smoke jobs (`package`, `build (doctesting)`, `build (ubuntu-py310-freeze)`, and the six `unittest-*` jobs) missed `8/8 (100%)` of observed failing runs.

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
