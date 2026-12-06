"use strict";

(function () {
  const FATIGUE_ALPHAS = [0.0, 0.5, 1.0, 2.0, 4.0];
  const SVG_NS = "http://www.w3.org/2000/svg";

  const CSV_TEMPLATE = [
    "run_id,gate,cost_minutes,flagged,true_defect",
    "run-001,fast_lint,0.5,1,1",
    "run-001,slow_matrix,8.0,1,1",
    "run-001,flaky_e2e,4.0,1,1",
    "run-002,fast_lint,0.5,0,0",
    "run-002,slow_matrix,8.0,0,0",
    "run-002,flaky_e2e,4.0,1,0",
    "run-003,fast_lint,0.5,0,1",
    "run-003,slow_matrix,8.0,0,1",
    "run-003,flaky_e2e,4.0,0,1",
    "run-004,fast_lint,0.5,0,0",
    "run-004,slow_matrix,8.0,0,0",
    "run-004,flaky_e2e,4.0,0,0",
    ""
  ].join("\n");

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) {
      el.className = className;
    }
    if (text !== undefined && text !== null) {
      el.textContent = String(text);
    }
    return el;
  }

  function safeHttpsUrl(raw) {
    if (typeof raw !== "string") {
      return null;
    }
    const trimmed = raw.trim();
    if (!/^https:\/\/[^\s"'<>]+$/i.test(trimmed)) {
      return null;
    }
    return trimmed;
  }

  function fmtNum(v, digits) {
    if (v === null || v === undefined || !Number.isFinite(v)) {
      return "inf";
    }
    return Number(v).toFixed(digits);
  }

  function fmtSigned(v, digits) {
    if (v === null || v === undefined || !Number.isFinite(v)) {
      return "inf";
    }
    const n = Number(v);
    const prefix = n > 0 ? "+" : "";
    return prefix + n.toFixed(digits);
  }

  function fmtPct(v) {
    if (v === null || v === undefined || !Number.isFinite(v)) {
      return "-";
    }
    return (Number(v) * 100).toFixed(1) + "%";
  }

  function computeBayesFdr(p, tpr, fpr) {
    const alertRate = p * tpr + (1 - p) * fpr;
    if (alertRate <= 0) {
      return 0;
    }
    return ((1 - p) * fpr) / alertRate;
  }

  function computeVoi(costCg, p, tpr, fpr, lEsc, cFp, alpha) {
    const fdr = computeBayesFdr(p, tpr, fpr);
    const tprEff = tpr / (1 + alpha * fdr);
    const fpTerm = (1 - p) * fpr * cFp;
    const avoided = p * tprEff * lEsc;
    const deltaCost = costCg + fpTerm - avoided;
    const denom = p * tprEff;
    const breakeven = denom > 0 ? (costCg + fpTerm) / denom : null;
    const sweep = FATIGUE_ALPHAS.map(function (aStep) {
      const te = tpr / (1 + aStep * fdr);
      const dc = costCg + fpTerm - p * te * lEsc;
      const be = p * te > 0 ? (costCg + fpTerm) / (p * te) : null;
      return { alpha: aStep, tpr_eff: te, delta_cost: dc, breakeven_L_esc: be };
    });
    return {
      fdr: fdr,
      tpr_eff: tprEff,
      fp_term: fpTerm,
      avoided_loss: avoided,
      delta_cost: deltaCost,
      breakeven_L_esc: breakeven,
      sweep: sweep
    };
  }

  function classifyRegime(deltaCost, catches, marginalCatches, fpr, isPrimary) {
    const effCatches = isPrimary ? catches : (marginalCatches !== null ? marginalCatches : catches);
    if (deltaCost < 0 && effCatches > 0) {
      return { code: "regime_1_clear_win", label: "Clear Win", reason: "net_cost_reduction" };
    }
    if (!isPrimary && marginalCatches === 0 && fpr > 0) {
      return { code: "regime_2_net_drag", label: "Net Drag", reason: "redundant_and_noisy_fpr" };
    }
    if (!isPrimary && marginalCatches === 0) {
      return { code: "regime_2_net_drag", label: "Net Drag", reason: "redundant_zero_marginal_lift" };
    }
    if (effCatches === 0 && fpr > 0) {
      return { code: "regime_2_net_drag", label: "Net Drag", reason: "zero_catches_and_false_alarms" };
    }
    if (effCatches === 0) {
      return { code: "regime_2_net_drag", label: "Net Drag", reason: "zero_observed_catches" };
    }
    if (fpr >= 0.1) {
      return { code: "regime_2_net_drag", label: "Net Drag", reason: "high_fpr_overhead" };
    }
    return { code: "regime_2_net_drag", label: "Net Drag", reason: "below_breakeven_threshold" };
  }

  function parseCsvLine(line) {
    const out = [];
    let cur = "";
    let inQuotes = false;
    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i];
      if (inQuotes) {
        if (ch === '"') {
          if (i + 1 < line.length && line[i + 1] === '"') {
            cur += '"';
            i += 1;
          } else {
            inQuotes = false;
          }
        } else {
          cur += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ",") {
        out.push(cur);
        cur = "";
      } else {
        cur += ch;
      }
    }
    if (inQuotes) {
      throw new Error("Unterminated quoted field in CSV");
    }
    out.push(cur);
    return out;
  }

  function parseBoolCell(raw, colName, rowNum) {
    const norm = String(raw || "").trim().toLowerCase();
    if (norm === "1" || norm === "true" || norm === "yes" || norm === "fail" || norm === "failed") {
      return true;
    }
    if (norm === "0" || norm === "false" || norm === "no" || norm === "pass" || norm === "passed") {
      return false;
    }
    throw new Error("Row " + rowNum + " column '" + colName + "': invalid boolean '" + raw + "'");
  }

  function parseUserCsv(csvText, fileName) {
    const lines = String(csvText || "")
      .replace(/\r\n/g, "\n")
      .replace(/\r/g, "\n")
      .split("\n")
      .filter(function (l) {
        return l.trim().length > 0;
      });
    if (lines.length < 2) {
      throw new Error("CSV must include a header row and at least one data row.");
    }
    const headers = parseCsvLine(lines[0]).map(function (h) {
      return h.trim();
    });
    const required = ["run_id", "gate", "cost_minutes", "flagged", "true_defect"];
    const idxMap = {};
    for (let i = 0; i < required.length; i += 1) {
      const col = required[i];
      const pos = headers.indexOf(col);
      if (pos === -1) {
        throw new Error("CSV missing required column: " + col);
      }
      idxMap[col] = pos;
    }

    const runsById = {};
    const gateDurs = {};
    const gateSet = {};

    for (let r = 1; r < lines.length; r += 1) {
      const cells = parseCsvLine(lines[r]);
      const rid = String(cells[idxMap.run_id] || "").trim();
      const gate = String(cells[idxMap.gate] || "").trim();
      if (!rid || !gate) {
        throw new Error("Row " + (r + 1) + ": run_id and gate must be non-empty.");
      }
      const rawCost = String(cells[idxMap.cost_minutes] || "").trim();
      if (rawCost === "") {
        throw new Error("Row " + (r + 1) + ": cost_minutes is empty.");
      }
      const costNum = Number(rawCost);
      if (!Number.isFinite(costNum) || costNum < 0) {
        throw new Error("Row " + (r + 1) + ": cost_minutes must be a finite number >= 0.");
      }
      const flagged = parseBoolCell(cells[idxMap.flagged], "flagged", r + 1);
      const defect = parseBoolCell(cells[idxMap.true_defect], "true_defect", r + 1);

      if (!Object.prototype.hasOwnProperty.call(runsById, rid)) {
        runsById[rid] = { run_id: rid, defect: defect, failed_gates: {} };
      } else if (runsById[rid].defect !== defect) {
        throw new Error("Row " + (r + 1) + ": conflicting true_defect for run_id '" + rid + "'.");
      }
      if (flagged) {
        runsById[rid].failed_gates[gate] = true;
      }
      if (!Object.prototype.hasOwnProperty.call(gateDurs, gate)) {
        gateDurs[gate] = [];
      }
      gateDurs[gate].push(costNum);
      gateSet[gate] = true;
    }

    const gateNames = Object.keys(gateSet).sort();
    const runIds = Object.keys(runsById).sort();
    const compactRuns = runIds.map(function (rid) {
      return {
        run_id: rid,
        defect: runsById[rid].defect,
        failed_gates: Object.keys(runsById[rid].failed_gates).sort()
      };
    });

    const nRuns = compactRuns.length;
    const nDefect = compactRuns.filter(function (x) {
      return x.defect;
    }).length;
    const nClean = nRuns - nDefect;
    const baseP = nRuns > 0 ? nDefect / nRuns : 0;

    const measuredGates = gateNames.map(function (g) {
      const durs = gateDurs[g];
      const meanCost = durs.reduce(function (acc, x) {
        return acc + x;
      }, 0) / durs.length;
      return {
        gate: g,
        n_runs_observed: durs.length,
        mean_cost_minutes: meanCost,
        cost_source: "user_provided_csv_cost_minutes"
      };
    });

    return {
      dataset_id: "custom_csv",
      title: "Custom CSV Upload: " + String(fileName || "uploaded.csv"),
      certifies_zero_unknowns: false,
      measured_facts: {
        source_files: [
          {
            path: String(fileName || "uploaded.csv"),
            sha256: "client-side-local-csv (" + String(csvText.length) + " chars)",
            bytes: String(csvText).length
          }
        ],
        provenance: {
          mode: "client_side_only_zero_upload",
          rows_parsed: lines.length - 1
        },
        n_runs: nRuns,
        n_defective_runs: nDefect,
        n_clean_runs: nClean,
        base_defect_rate_p: baseP,
        n_gates: gateNames.length,
        gates: measuredGates,
        regime_3_missed_escapes: {
          certifies_zero_unknowns: false,
          note: "Observed runs where true_defect=1 and one or more gates passed (flagged=0). Passing all observed checks never certifies zero unseen defects.",
          examples: []
        },
        false_alarm_examples: [],
        per_run_outcomes: compactRuns
      },
      default_assumptions: {
        cost_unit: "minutes",
        escaped_defect_cost_L_esc: 120.0,
        false_alarm_cost_C_fp: 15.0,
        alert_fatigue_alpha: 0.0,
        primary_gate: gateNames[0],
        gate_cost_source: "user_provided_csv_cost_minutes"
      }
    };
  }

  function evaluateRunMatrixDataset(ds, assumptions) {
    const mf = ds.measured_facts;
    const runs = mf.per_run_outcomes || [];
    const nRuns = runs.length;
    const nDefect = runs.filter(function (r) {
      return r.defect;
    }).length;
    const nClean = nRuns - nDefect;
    const baseP = nRuns > 0 ? nDefect / nRuns : 0;

    const gateNames = mf.gates.map(function (g) {
      return g.gate;
    });
    const costByGate = {};
    for (let i = 0; i < mf.gates.length; i += 1) {
      costByGate[mf.gates[i].gate] = Number(mf.gates[i].mean_cost_minutes);
    }

    const primaryGate = gateNames.indexOf(assumptions.primaryGate) !== -1
      ? assumptions.primaryGate
      : gateNames[0];

    const primaryMissed = runs.filter(function (r) {
      return r.defect && r.failed_gates.indexOf(primaryGate) === -1;
    });

    const rows = gateNames.map(function (g) {
      let tp = 0;
      let fp = 0;
      let fn = 0;
      let tn = 0;
      let margTp = 0;
      let margFp = 0;
      for (let i = 0; i < runs.length; i += 1) {
        const r = runs[i];
        const flagged = r.failed_gates.indexOf(g) !== -1;
        const pFlagged = r.failed_gates.indexOf(primaryGate) !== -1;
        if (r.defect && flagged) {
          tp += 1;
          if (!pFlagged) {
            margTp += 1;
          }
        } else if (r.defect && !flagged) {
          fn += 1;
        } else if (!r.defect && flagged) {
          fp += 1;
          if (!pFlagged) {
            margFp += 1;
          }
        } else {
          tn += 1;
        }
      }

      const tpr = nDefect > 0 ? tp / nDefect : 0;
      const fpr = nClean > 0 ? fp / nClean : 0;
      const isPrimary = g === primaryGate;
      const condTpr = isPrimary
        ? null
        : (primaryMissed.length > 0 ? margTp / primaryMissed.length : null);
      const deltaTpr = isPrimary ? tpr : (nDefect > 0 ? margTp / nDefect : 0);
      const deltaFpr = isPrimary ? fpr : (nClean > 0 ? margFp / nClean : 0);
      const cG = costByGate[g];

      const standalone = computeVoi(cG, baseP, tpr, fpr, assumptions.lEsc, assumptions.cFp, assumptions.alpha);
      const marginal = isPrimary
        ? standalone
        : computeVoi(cG, baseP, deltaTpr, deltaFpr, assumptions.lEsc, assumptions.cFp, assumptions.alpha);

      const regime = classifyRegime(
        marginal.delta_cost,
        tp,
        isPrimary ? null : margTp,
        fpr,
        isPrimary
      );

      return {
        gate: g,
        isPrimary: isPrimary,
        cost_minutes: cG,
        cost_is_assumed: false,
        tp: tp,
        fp: fp,
        fn: fn,
        tn: tn,
        tpr: tpr,
        fpr: fpr,
        fdr: standalone.fdr,
        cond_tpr: condTpr,
        delta_tpr: deltaTpr,
        delta_fpr: deltaFpr,
        standalone: standalone,
        marginal: marginal,
        regime: regime
      };
    });

    const escapes = [];
    for (let i = 0; i < runs.length; i += 1) {
      const r = runs[i];
      if (!r.defect) {
        continue;
      }
      const nFlagged = r.failed_gates.length;
      const nPassed = gateNames.length - nFlagged;
      if (nPassed > 0) {
        escapes.push({
          title: "run " + r.run_id + (r.head_branch ? " (" + r.head_branch + ")" : ""),
          detail: (r.failed_gates.indexOf(primaryGate) === -1 ? "MISSED BY PRIMARY GATE g1 | " : "") +
            nPassed + "/" + gateNames.length + " gates passed despite defect; flagged by: " +
            (r.failed_gates.length > 0 ? r.failed_gates.slice(0, 4).join(", ") + (r.failed_gates.length > 4 ? " ..." : "") : "none"),
          url: r.evidence_url || null,
          slippedPrimary: r.failed_gates.indexOf(primaryGate) === -1,
          nPassed: nPassed
        });
      }
    }
    escapes.sort(function (a, b) {
      if (a.slippedPrimary !== b.slippedPrimary) {
        return a.slippedPrimary ? -1 : 1;
      }
      return b.nPassed - a.nPassed;
    });

    return {
      kind: "run_matrix",
      baseP: baseP,
      nRuns: nRuns,
      nDefect: nDefect,
      nClean: nClean,
      primaryGate: primaryGate,
      primaryMissedCount: primaryMissed.length,
      rows: rows,
      escapes: escapes,
      escapeNote: mf.regime_3_missed_escapes.note
    };
  }

  function evaluateDatasetB(ds, assumptions) {
    const mf = ds.measured_facts;
    const baseP = Number(mf.base_defect_rate_p);
    const rows = mf.gates.map(function (g) {
      const cG = Object.prototype.hasOwnProperty.call(assumptions.datasetBCosts, g.gate)
        ? Number(assumptions.datasetBCosts[g.gate])
        : Number(g.assumed_cost_minutes);
      const standalone = computeVoi(
        cG,
        baseP,
        Number(g.tpr),
        Number(g.fpr),
        assumptions.lEsc,
        assumptions.cFp,
        assumptions.alpha
      );
      const marginal = computeVoi(
        cG,
        baseP,
        Number(g.incremental_delta_tpr),
        Number(g.incremental_delta_fpr),
        assumptions.lEsc,
        assumptions.cFp,
        assumptions.alpha
      );
      const isStage1 = g.gate === "builder_unit_tests";
      const regime = classifyRegime(
        marginal.delta_cost,
        Number(g.tp),
        Number(g.marginal_new_tp),
        Number(g.fpr),
        isStage1
      );
      return {
        gate: g.gate,
        isPrimary: isStage1,
        cost_minutes: cG,
        cost_is_assumed: true,
        tp: Number(g.tp),
        fp: Number(g.fp),
        fn: Number(g.fn),
        tn: Number(g.tn),
        tpr: Number(g.tpr),
        fpr: Number(g.fpr),
        fdr: standalone.fdr,
        cond_tpr: Number(g.conditional_tpr_given_prior_pass),
        delta_tpr: Number(g.incremental_delta_tpr),
        delta_fpr: Number(g.incremental_delta_fpr),
        standalone: standalone,
        marginal: marginal,
        regime: regime
      };
    });

    const r3 = mf.regime_3_missed_escapes;
    const escapes = (r3.blocker_escape_examples || []).map(function (ex) {
      return {
        title: ex.event_id + " [" + ex.category_shape + " · " + ex.severity + "]",
        detail: "Survived unit tests & shipped verifier; caught by " + ex.caught_by + " — " + ex.mechanism,
        url: null
      };
    });
    const r1s = r3.r1_to_r2_multiround_examples || [];
    for (let i = 0; i < Math.min(2, r1s.length); i += 1) {
      escapes.push({
        title: "Ledger R1->R2 miss (" + r1s[i].date + "): " + r1s[i].run,
        detail: r1s[i].status + " — " + r1s[i].what,
        url: null
      });
    }

    return {
      kind: "audit_ledger",
      baseP: baseP,
      nRuns: Number(mf.ledger_total_rows),
      nDefect: Number(mf.ledger_status_buckets.fail_or_stop),
      nClean: Number(mf.passing_runs_denominator),
      primaryGate: "sequential_pipeline",
      primaryMissedCount: Number(mf.blocker_survival.survived_both_builder_gates),
      rows: rows,
      escapes: escapes,
      escapeNote: r3.note
    };
  }

  function renderSvgBarChart(container, rows) {
    clearNode(container);
    if (!rows.length) {
      container.appendChild(makeEl("p", "regime-desc", "No gates to chart."));
      return;
    }
    const sorted = rows.slice().sort(function (a, b) {
      return a.marginal.delta_cost - b.marginal.delta_cost;
    });
    const maxAbs = Math.max(
      1.0,
      sorted.reduce(function (mx, r) {
        return Math.max(mx, Math.abs(r.marginal.delta_cost));
      }, 0)
    );

    const rowH = 26;
    const padTop = 22;
    const padBottom = 18;
    const labelW = 285;
    const chartW = 540;
    const rightPad = 95;
    const totalW = labelW + chartW + rightPad;
    const totalH = padTop + sorted.length * rowH + padBottom;
    const zeroX = labelW + chartW / 2;

    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 " + totalW + " " + totalH);
    svg.setAttribute("width", String(totalW));
    svg.setAttribute("height", String(totalH));
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Marginal DeltaCost bar chart");

    // Zero baseline
    const axis = document.createElementNS(SVG_NS, "line");
    axis.setAttribute("x1", String(zeroX));
    axis.setAttribute("y1", String(padTop - 8));
    axis.setAttribute("x2", String(zeroX));
    axis.setAttribute("y2", String(totalH - padBottom));
    axis.setAttribute("stroke", "#475569");
    axis.setAttribute("stroke-width", "1.5");
    svg.appendChild(axis);

    const headLeft = document.createElementNS(SVG_NS, "text");
    headLeft.setAttribute("x", String(zeroX - 8));
    headLeft.setAttribute("y", "13");
    headLeft.setAttribute("text-anchor", "end");
    headLeft.setAttribute("fill", "#047857");
    headLeft.setAttribute("font-size", "11");
    headLeft.setAttribute("font-family", "ui-monospace, monospace");
    headLeft.textContent = "<- Clear Win (DeltaCost < 0)";
    svg.appendChild(headLeft);

    const headRight = document.createElementNS(SVG_NS, "text");
    headRight.setAttribute("x", String(zeroX + 8));
    headRight.setAttribute("y", "13");
    headRight.setAttribute("text-anchor", "start");
    headRight.setAttribute("fill", "#b91c1c");
    headRight.setAttribute("font-size", "11");
    headRight.setAttribute("font-family", "ui-monospace, monospace");
    headRight.textContent = "Net Drag (DeltaCost >= 0) ->";
    svg.appendChild(headRight);

    for (let i = 0; i < sorted.length; i += 1) {
      const r = sorted[i];
      const y = padTop + i * rowH;
      const val = r.marginal.delta_cost;
      const barLen = Math.max(2, (Math.abs(val) / maxAbs) * (chartW / 2 - 12));
      const barX = val < 0 ? zeroX - barLen : zeroX;
      const fill = val < 0 ? "#059669" : "#dc2626";

      const label = document.createElementNS(SVG_NS, "text");
      label.setAttribute("x", String(labelW - 10));
      label.setAttribute("y", String(y + 15));
      label.setAttribute("text-anchor", "end");
      label.setAttribute("fill", "#111827");
      label.setAttribute("font-size", "11");
      label.setAttribute("font-family", "ui-monospace, monospace");
      label.textContent = r.gate.length > 38 ? r.gate.slice(0, 35) + "..." : r.gate;
      svg.appendChild(label);

      const rect = document.createElementNS(SVG_NS, "rect");
      rect.setAttribute("x", String(barX));
      rect.setAttribute("y", String(y + 4));
      rect.setAttribute("width", String(barLen));
      rect.setAttribute("height", "16");
      rect.setAttribute("rx", "3");
      rect.setAttribute("fill", fill);
      svg.appendChild(rect);

      const valText = document.createElementNS(SVG_NS, "text");
      valText.setAttribute("x", String(labelW + chartW + 8));
      valText.setAttribute("y", String(y + 15));
      valText.setAttribute("text-anchor", "start");
      valText.setAttribute("fill", fill);
      valText.setAttribute("font-size", "11");
      valText.setAttribute("font-family", "ui-monospace, monospace");
      valText.textContent = fmtSigned(val, 2) + "m";
      svg.appendChild(valText);
    }

    container.appendChild(svg);
  }

  function createApp(doc) {
    const state = {
      bundle: null,
      customDataset: null,
      activeKey: "dataset_a_pytest_ci",
      searchQuery: "",
      assumptions: {
        lEsc: 120,
        cFp: 15,
        alpha: 0.0,
        primaryGate: "build (ubuntu-py310-xdist)",
        datasetBCosts: {
          builder_unit_tests: 0.5,
          builder_shipped_verifier: 1.0,
          disjoint_blocker_audit: 15.0,
          strict_zero_caveat_stop_gate: 5.0
        }
      }
    };

    const el = {
      tabA: doc.getElementById("tab-dataset-a"),
      tabB: doc.getElementById("tab-dataset-b"),
      tabCsv: doc.getElementById("tab-custom-csv"),
      csvInput: doc.getElementById("csv-file-input"),
      btnTemplate: doc.getElementById("btn-download-template"),
      banner: doc.getElementById("status-banner"),
      datasetTitle: doc.getElementById("dataset-title"),
      factsKpis: doc.getElementById("facts-kpis"),
      factsProv: doc.getElementById("facts-provenance"),
      sliderLEsc: doc.getElementById("slider-l-esc"),
      valLEsc: doc.getElementById("val-l-esc"),
      sliderCFp: doc.getElementById("slider-c-fp"),
      valCFp: doc.getElementById("val-c-fp"),
      sliderAlpha: doc.getElementById("slider-alpha"),
      valAlpha: doc.getElementById("val-alpha"),
      primaryRow: doc.getElementById("primary-gate-row"),
      selectPrimary: doc.getElementById("select-primary-gate"),
      dsBCostBox: doc.getElementById("dataset-b-cost-controls"),
      dsBCostList: doc.getElementById("dataset-b-cost-list"),
      btnReset: doc.getElementById("btn-reset-assumptions"),
      countR1: doc.getElementById("count-regime-1"),
      countR2: doc.getElementById("count-regime-2"),
      countR3: doc.getElementById("count-regime-3"),
      listR1: doc.getElementById("list-regime-1"),
      listR2: doc.getElementById("list-regime-2"),
      listR3: doc.getElementById("list-regime-3"),
      noteR3: doc.getElementById("regime-3-note"),
      chartBox: doc.getElementById("chart-container"),
      searchInput: doc.getElementById("gate-search"),
      tableBody: doc.getElementById("gate-table-body"),
      fatigueBox: doc.getElementById("fatigue-container")
    };

    function showBanner(msg, kind) {
      if (!el.banner) {
        return;
      }
      if (!msg) {
        el.banner.hidden = true;
        el.banner.textContent = "";
        return;
      }
      el.banner.hidden = false;
      el.banner.className = "status-banner " + (kind || "");
      el.banner.textContent = msg;
    }

    function currentDataset() {
      if (state.activeKey === "custom_csv") {
        return state.customDataset;
      }
      if (!state.bundle || !state.bundle.datasets) {
        return null;
      }
      return state.bundle.datasets[state.activeKey] || null;
    }

    function applyDefaultsForActive() {
      const ds = currentDataset();
      if (!ds) {
        return;
      }
      const defs = ds.default_assumptions;
      state.assumptions.lEsc = Number(defs.escaped_defect_cost_L_esc);
      state.assumptions.cFp = Number(defs.false_alarm_cost_C_fp);
      state.assumptions.alpha = Number(defs.alert_fatigue_alpha);
      state.assumptions.primaryGate = String(defs.primary_gate || "");
      if (defs.assumed_gate_costs_minutes) {
        state.assumptions.datasetBCosts = Object.assign({}, defs.assumed_gate_costs_minutes);
      }
      syncControlInputs();
    }

    function syncControlInputs() {
      const ds = currentDataset();
      if (!ds) {
        return;
      }
      el.sliderLEsc.value = String(state.assumptions.lEsc);
      el.valLEsc.textContent = String(state.assumptions.lEsc);
      el.sliderCFp.value = String(state.assumptions.cFp);
      el.valCFp.textContent = String(state.assumptions.cFp);
      el.sliderAlpha.value = String(state.assumptions.alpha);
      el.valAlpha.textContent = Number(state.assumptions.alpha).toFixed(1);

      const isAuditLedger = ds.dataset_id === "dataset_b_audit_ledger";
      el.primaryRow.hidden = isAuditLedger;
      el.dsBCostBox.hidden = !isAuditLedger;

      if (!isAuditLedger) {
        clearNode(el.selectPrimary);
        const gates = ds.measured_facts.gates || [];
        for (let i = 0; i < gates.length; i += 1) {
          const opt = makeEl("option", null, gates[i].gate);
          opt.value = gates[i].gate;
          if (gates[i].gate === state.assumptions.primaryGate) {
            opt.selected = true;
          }
          el.selectPrimary.appendChild(opt);
        }
      } else {
        clearNode(el.dsBCostList);
        const gates = ds.measured_facts.gates || [];
        for (let i = 0; i < gates.length; i += 1) {
          const gName = gates[i].gate;
          const row = makeEl("div", "assumed-cost-item");
          const lbl = makeEl("label", null, gName);
          const inp = doc.createElement("input");
          inp.type = "number";
          inp.min = "0";
          inp.step = "0.5";
          inp.value = String(state.assumptions.datasetBCosts[gName]);
          inp.addEventListener("input", function () {
            const v = Number(inp.value);
            if (Number.isFinite(v) && v >= 0) {
              state.assumptions.datasetBCosts[gName] = v;
              render();
            }
          });
          row.appendChild(lbl);
          row.appendChild(inp);
          el.dsBCostList.appendChild(row);
        }
      }
    }

    function renderMeasuredFacts(ds, ev) {
      el.datasetTitle.textContent = ds.title;
      clearNode(el.factsKpis);

      const kpis = ds.dataset_id === "dataset_b_audit_ledger"
        ? [
            { label: "Ledger Runs", value: String(ds.measured_facts.ledger_total_rows) },
            { label: "Failure Shapes", value: String(ds.measured_facts.failure_shapes_total_rows) },
            { label: "Base Rate p", value: fmtPct(ev.baseP) },
            { label: "Survived Builder Gates", value: ds.measured_facts.all_severities_survival.survived_both_builder_gates + "/226" }
          ]
        : [
            { label: "Observed Runs", value: String(ev.nRuns) },
            { label: "Defective Runs", value: String(ev.nDefect) },
            { label: "Base Rate p", value: fmtPct(ev.baseP) },
            { label: "Gates Observed", value: String(ev.rows.length) }
          ];

      for (let i = 0; i < kpis.length; i += 1) {
        const card = makeEl("div", "kpi-card");
        card.appendChild(makeEl("div", "kpi-label", kpis[i].label));
        card.appendChild(makeEl("div", "kpi-value", kpis[i].value));
        el.factsKpis.appendChild(card);
      }

      clearNode(el.factsProv);
      const srcFiles = ds.measured_facts.source_files || [];
      for (let i = 0; i < srcFiles.length; i += 1) {
        const row = makeEl("div", "prov-row");
        row.appendChild(makeEl("strong", null, srcFiles[i].path + ": "));
        row.appendChild(makeEl("code", null, "sha256=" + String(srcFiles[i].sha256).slice(0, 24) + "..."));
        el.factsProv.appendChild(row);
      }

      const prov = ds.measured_facts.provenance || {};
      if (prov.source_repository) {
        const row = makeEl("div", "prov-row");
        row.appendChild(makeEl("strong", null, "Source: "));
        const safe = safeHttpsUrl(prov.source_repository);
        if (safe) {
          const a = makeEl("a", null, safe);
          a.href = safe;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          row.appendChild(a);
        }
        if (prov.retrieved_at_utc) {
          row.appendChild(makeEl("span", null, " (retrieved " + prov.retrieved_at_utc + ")"));
        }
        el.factsProv.appendChild(row);
      }
      if (prov.upstream_github_commit_sha) {
        const row = makeEl("div", "prov-row");
        row.appendChild(makeEl("strong", null, "Upstream commit pin: "));
        row.appendChild(makeEl("code", null, prov.upstream_github_commit_sha.slice(0, 16)));
        if (prov.upstream_hf_revision_sha) {
          row.appendChild(makeEl("span", null, " | HF rev: "));
          row.appendChild(makeEl("code", null, prov.upstream_hf_revision_sha.slice(0, 16)));
        }
        el.factsProv.appendChild(row);
      }
      if (prov.cost_measurement_disclosure) {
        const row = makeEl("div", "prov-row");
        row.appendChild(makeEl("strong", null, "Cost disclosure: "));
        row.appendChild(makeEl("span", null, prov.cost_measurement_disclosure));
        el.factsProv.appendChild(row);
      }
    }

    function renderRegimes(ev) {
      const wins = ev.rows.filter(function (r) {
        return r.regime.code === "regime_1_clear_win";
      });
      const drags = ev.rows.filter(function (r) {
        return r.regime.code === "regime_2_net_drag";
      });

      el.countR1.textContent = String(wins.length);
      el.countR2.textContent = String(drags.length);
      el.countR3.textContent = String(ev.escapes.length);
      el.noteR3.textContent = ev.escapeNote;

      clearNode(el.listR1);
      if (wins.length === 0) {
        el.listR1.appendChild(makeEl("li", "regime-item", "No gate beats break-even at current L_esc / C_fp / alpha assumptions."));
      } else {
        wins.sort(function (a, b) {
          return a.marginal.delta_cost - b.marginal.delta_cost;
        });
        for (let i = 0; i < wins.length; i += 1) {
          const r = wins[i];
          const li = makeEl("li", "regime-item");
          li.appendChild(makeEl("div", "regime-item-title", r.gate));
          li.appendChild(
            makeEl(
              "div",
              "regime-item-meta",
              "DeltaCost " + fmtSigned(r.marginal.delta_cost, 2) + "m | L*_esc " +
                fmtNum(r.marginal.breakeven_L_esc, 1) + "m | TPR " + fmtPct(r.tpr) + " | FPR " + fmtPct(r.fpr)
            )
          );
          el.listR1.appendChild(li);
        }
      }

      clearNode(el.listR2);
      if (drags.length === 0) {
        el.listR2.appendChild(makeEl("li", "regime-item", "No net-drag gates at current assumptions."));
      } else {
        drags.sort(function (a, b) {
          return b.marginal.delta_cost - a.marginal.delta_cost;
        });
        for (let i = 0; i < drags.length; i += 1) {
          const r = drags[i];
          const li = makeEl("li", "regime-item");
          li.appendChild(makeEl("div", "regime-item-title", r.gate));
          li.appendChild(
            makeEl(
              "div",
              "regime-item-meta",
              "DeltaCost " + fmtSigned(r.marginal.delta_cost, 2) + "m | L*_esc " +
                fmtNum(r.marginal.breakeven_L_esc, 1) + "m | reason: " + r.regime.reason
            )
          );
          el.listR2.appendChild(li);
        }
      }

      clearNode(el.listR3);
      if (ev.escapes.length === 0) {
        el.listR3.appendChild(
          makeEl("li", "regime-item", "No partial-pass escapes in observed rows; certifies_zero_unknowns remains false.")
        );
      } else {
        for (let i = 0; i < ev.escapes.length; i += 1) {
          const ex = ev.escapes[i];
          const li = makeEl("li", "regime-item");
          li.appendChild(makeEl("div", "regime-item-title", ex.title));
          li.appendChild(makeEl("div", "regime-item-meta", ex.detail));
          const safe = safeHttpsUrl(ex.url);
          if (safe) {
            const a = makeEl("a", null, "Verify public run");
            a.href = safe;
            a.target = "_blank";
            a.rel = "noopener noreferrer";
            li.appendChild(a);
          }
          el.listR3.appendChild(li);
        }
      }
    }

    function renderTable(ev) {
      clearNode(el.tableBody);
      const q = state.searchQuery.trim().toLowerCase();
      const filtered = ev.rows.filter(function (r) {
        return !q || r.gate.toLowerCase().indexOf(q) !== -1 || r.regime.reason.toLowerCase().indexOf(q) !== -1;
      });
      filtered.sort(function (a, b) {
        return a.marginal.delta_cost - b.marginal.delta_cost;
      });

      for (let i = 0; i < filtered.length; i += 1) {
        const r = filtered[i];
        const tr = doc.createElement("tr");
        const gateText = r.gate + (r.isPrimary && ev.kind === "run_matrix" ? " [g1]" : "");
        tr.appendChild(makeEl("td", "mono", gateText));
        tr.appendChild(makeEl("td", "mono", fmtNum(r.cost_minutes, 2) + (r.cost_is_assumed ? "*" : "")));
        tr.appendChild(makeEl("td", "mono", r.tp + " / " + r.fp + " / " + r.fn));
        tr.appendChild(makeEl("td", "mono", fmtPct(r.tpr)));
        tr.appendChild(makeEl("td", "mono", fmtPct(r.fpr) + " / " + fmtPct(r.fdr)));
        tr.appendChild(
          makeEl(
            "td",
            "mono",
            r.isPrimary && ev.kind === "run_matrix"
              ? "primary g1"
              : fmtPct(r.cond_tpr) + " (dTPR " + fmtPct(r.delta_tpr) + ")"
          )
        );
        tr.appendChild(makeEl("td", "mono", fmtPct(r.marginal.tpr_eff)));
        tr.appendChild(
          makeEl(
            "td",
            r.standalone.delta_cost < 0 ? "delta-win" : "delta-drag",
            fmtSigned(r.standalone.delta_cost, 2)
          )
        );
        tr.appendChild(
          makeEl(
            "td",
            r.marginal.delta_cost < 0 ? "delta-win" : "delta-drag",
            fmtSigned(r.marginal.delta_cost, 2)
          )
        );
        tr.appendChild(makeEl("td", "mono", fmtNum(r.marginal.breakeven_L_esc, 1)));
        const badgeTd = doc.createElement("td");
        badgeTd.appendChild(
          makeEl(
            "span",
            r.regime.code === "regime_1_clear_win" ? "pill pill-win" : "pill pill-drag",
            r.regime.label + " (" + r.regime.reason + ")"
          )
        );
        tr.appendChild(badgeTd);
        el.tableBody.appendChild(tr);
      }
    }

    function renderFatigue(ev) {
      clearNode(el.fatigueBox);
      const noisy = ev.rows.filter(function (r) {
        return r.fdr > 0;
      });
      if (noisy.length === 0) {
        el.fatigueBox.appendChild(
          makeEl("div", "fatigue-card", "All gates in this dataset have 0 observed false positives (FDR = 0), so TPR_eff is invariant to alpha.")
        );
        return;
      }
      for (let i = 0; i < noisy.length; i += 1) {
        const r = noisy[i];
        const card = makeEl("div", "fatigue-card");
        card.appendChild(makeEl("h3", null, r.gate + " (FDR " + fmtPct(r.fdr) + ", FPR " + fmtPct(r.fpr) + ")"));
        const tbl = makeEl("table", "fatigue-mini-table");
        const thead = doc.createElement("thead");
        const hr = doc.createElement("tr");
        hr.appendChild(makeEl("th", null, "alpha"));
        hr.appendChild(makeEl("th", null, "TPR_eff"));
        hr.appendChild(makeEl("th", null, "Standalone dCost"));
        hr.appendChild(makeEl("th", null, "Break-even L*_esc"));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        const tbody = doc.createElement("tbody");
        for (let j = 0; j < r.standalone.sweep.length; j += 1) {
          const s = r.standalone.sweep[j];
          const tr = doc.createElement("tr");
          tr.appendChild(makeEl("td", null, fmtNum(s.alpha, 1)));
          tr.appendChild(makeEl("td", null, fmtPct(s.tpr_eff)));
          tr.appendChild(makeEl("td", null, fmtSigned(s.delta_cost, 2) + "m"));
          tr.appendChild(makeEl("td", null, fmtNum(s.breakeven_L_esc, 1) + "m"));
          tbody.appendChild(tr);
        }
        tbl.appendChild(tbody);
        card.appendChild(tbl);
        el.fatigueBox.appendChild(card);
      }
    }

    function updateTabs() {
      const mapping = [
        [el.tabA, "dataset_a_pytest_ci"],
        [el.tabB, "dataset_b_audit_ledger"],
        [el.tabCsv, "custom_csv"]
      ];
      for (let i = 0; i < mapping.length; i += 1) {
        const btn = mapping[i][0];
        const key = mapping[i][1];
        const active = state.activeKey === key;
        btn.className = active ? "tab-btn active" : "tab-btn";
        btn.setAttribute("aria-selected", active ? "true" : "false");
      }
      el.tabCsv.hidden = !state.customDataset;
    }

    function render() {
      const ds = currentDataset();
      if (!ds) {
        return;
      }
      updateTabs();
      const ev = ds.dataset_id === "dataset_b_audit_ledger"
        ? evaluateDatasetB(ds, state.assumptions)
        : evaluateRunMatrixDataset(ds, state.assumptions);
      renderMeasuredFacts(ds, ev);
      renderRegimes(ev);
      renderSvgBarChart(el.chartBox, ev.rows);
      renderTable(ev);
      renderFatigue(ev);
    }

    function loadBundle(bundle) {
      state.bundle = bundle;
      state.activeKey = "dataset_a_pytest_ci";
      applyDefaultsForActive();
      render();
    }

    function loadCsvText(csvText, fileName) {
      try {
        const parsed = parseUserCsv(csvText, fileName);
        state.customDataset = parsed;
        state.activeKey = "custom_csv";
        applyDefaultsForActive();
        render();
        showBanner(
          "Loaded custom CSV locally (" + parsed.measured_facts.n_runs + " runs, " +
            parsed.measured_facts.n_gates + " gates). Nothing was uploaded to any server.",
          "ok"
        );
        return { ok: true, dataset: parsed };
      } catch (err) {
        showBanner("CSV error: " + String(err && err.message ? err.message : err), "error");
        return { ok: false, error: String(err && err.message ? err.message : err) };
      }
    }

    function bindEvents() {
      el.tabA.addEventListener("click", function () {
        state.activeKey = "dataset_a_pytest_ci";
        applyDefaultsForActive();
        showBanner("", "");
        render();
      });
      el.tabB.addEventListener("click", function () {
        state.activeKey = "dataset_b_audit_ledger";
        applyDefaultsForActive();
        showBanner("", "");
        render();
      });
      el.tabCsv.addEventListener("click", function () {
        if (state.customDataset) {
          state.activeKey = "custom_csv";
          applyDefaultsForActive();
          render();
        }
      });
      el.sliderLEsc.addEventListener("input", function () {
        state.assumptions.lEsc = Number(el.sliderLEsc.value);
        el.valLEsc.textContent = String(state.assumptions.lEsc);
        render();
      });
      el.sliderCFp.addEventListener("input", function () {
        state.assumptions.cFp = Number(el.sliderCFp.value);
        el.valCFp.textContent = String(state.assumptions.cFp);
        render();
      });
      el.sliderAlpha.addEventListener("input", function () {
        state.assumptions.alpha = Number(el.sliderAlpha.value);
        el.valAlpha.textContent = Number(state.assumptions.alpha).toFixed(1);
        render();
      });
      el.selectPrimary.addEventListener("change", function () {
        state.assumptions.primaryGate = el.selectPrimary.value;
        render();
      });
      el.searchInput.addEventListener("input", function () {
        state.searchQuery = el.searchInput.value;
        render();
      });
      el.btnReset.addEventListener("click", function () {
        applyDefaultsForActive();
        render();
      });
      el.btnTemplate.addEventListener("click", function () {
        if (typeof Blob !== "undefined" && typeof URL !== "undefined" && URL.createObjectURL) {
          const blob = new Blob([CSV_TEMPLATE], { type: "text/csv;charset=utf-8" });
          const href = URL.createObjectURL(blob);
          const a = doc.createElement("a");
          a.href = href;
          a.download = "voi_gate_bench_template.csv";
          doc.body.appendChild(a);
          a.click();
          doc.body.removeChild(a);
          URL.revokeObjectURL(href);
        }
      });
      el.csvInput.addEventListener("change", function () {
        const files = el.csvInput.files;
        if (!files || !files.length) {
          return;
        }
        const file = files[0];
        const reader = new FileReader();
        reader.onload = function () {
          loadCsvText(String(reader.result || ""), file.name);
        };
        reader.onerror = function () {
          showBanner("Failed to read selected CSV file.", "error");
        };
        reader.readAsText(file);
      });
    }

    return {
      state: state,
      bindEvents: bindEvents,
      loadBundle: loadBundle,
      loadCsvText: loadCsvText,
      render: render
    };
  }

  const exported = {
    CSV_TEMPLATE: CSV_TEMPLATE,
    safeHttpsUrl: safeHttpsUrl,
    computeBayesFdr: computeBayesFdr,
    computeVoi: computeVoi,
    classifyRegime: classifyRegime,
    parseCsvLine: parseCsvLine,
    parseUserCsv: parseUserCsv,
    evaluateRunMatrixDataset: evaluateRunMatrixDataset,
    evaluateDatasetB: evaluateDatasetB,
    createApp: createApp
  };

  if (typeof globalThis !== "undefined") {
    globalThis.__VOI_BENCH__ = exported;
  }

  if (typeof document !== "undefined" && typeof window !== "undefined" && typeof fetch === "function") {
    document.addEventListener("DOMContentLoaded", function () {
      const app = createApp(document);
      app.bindEvents();
      fetch("./results/voi_replay_summary.json", { cache: "no-store" })
        .then(function (resp) {
          if (!resp.ok) {
            throw new Error("HTTP " + resp.status + " loading results/voi_replay_summary.json");
          }
          return resp.json();
        })
        .then(function (data) {
          app.loadBundle(data);
        })
        .catch(function (err) {
          const banner = document.getElementById("status-banner");
          if (banner) {
            banner.hidden = false;
            banner.className = "status-banner error";
            banner.textContent = "Could not fetch ./results/voi_replay_summary.json (" +
              String(err && err.message ? err.message : err) +
              "). Serve locally via: python3 -m http.server 8000";
          }
        });
    });
  }
})();
