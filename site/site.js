/* Eventum interactive 6-scenario simulator, conformance filter & brief copy */
(function () {
  "use strict";

  var SCENARIOS = {
    "moving-input": {
      title: "Moving-Input Supersession Fencing",
      subtitle: "Source moves 7 -> 8 -> 9 mid-flight; stale check-compat:1 is fenced as superseded while cost stays untouched at r1.",
      digest: "74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b",
      mode: "dag",
      steps: [
        {
          op: "revise(source: r7 -> r8)",
          note: "Trusted writer updates source to revision 8; Vestigium marks build, compat, and assessment stale. Eventum launches only the ready frontier (check-build:1, check-compat:1). Cost stays fresh.",
          starts: ["check-build", "check-compat"],
          outcome: "frontier_dispatched",
          revs: { source: 8, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: ["build", "compat", "assessment"],
          quarantined: [],
          active: ["check-build:1", "check-compat:1"],
          superseded: [],
          wfState: "maintaining"
        },
        {
          op: "sweep()",
          note: "Safety sweep inspects graph & timers: frontier repairs already in flight, so zero duplicate dispatches are emitted.",
          starts: [],
          outcome: "deduplicated",
          revs: { source: 8, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: ["build", "compat", "assessment"],
          quarantined: [],
          active: ["check-build:1", "check-compat:1"],
          superseded: [],
          wfState: "maintaining"
        },
        {
          op: "accept(check-build:1)",
          note: "Verified build handoff applies cleanly to Vestigium (build -> r2). Assessment still waits on compat.",
          starts: [],
          outcome: "applied",
          revs: { source: 8, build: 2, compat: 1, assessment: 1, cost: 1 },
          stale: ["compat", "assessment"],
          quarantined: [],
          active: ["check-compat:1"],
          superseded: [],
          wfState: "maintaining"
        },
        {
          op: "revise(source: r8 -> r9)",
          note: "Source moves again while check-compat:1 (targeting r8) is still running! Build becomes stale again -> check-build:2 dispatched immediately.",
          starts: ["check-build"],
          outcome: "input_advanced",
          revs: { source: 9, build: 2, compat: 1, assessment: 1, cost: 1 },
          stale: ["build", "compat", "assessment"],
          quarantined: [],
          active: ["check-build:2", "check-compat:1 (r8)"],
          superseded: [],
          wfState: "maintaining"
        },
        {
          op: "accept(check-compat:1)",
          note: "check-compat:1 finishes for source r8, but source is now r9. Eventum fences it as SUPERSEDED (not failed, not written!) and dispatches check-compat:2 against r9.",
          starts: ["check-compat"],
          outcome: "superseded",
          revs: { source: 9, build: 2, compat: 1, assessment: 1, cost: 1 },
          stale: ["build", "compat", "assessment"],
          quarantined: [],
          active: ["check-build:2", "check-compat:2"],
          superseded: ["check-compat:1"],
          wfState: "superseded_fenced"
        },
        {
          op: "accept(check-compat:2)",
          note: "Verified compat result for r9 applies (compat -> r2). Assessment still waits for check-build:2.",
          starts: [],
          outcome: "applied",
          revs: { source: 9, build: 2, compat: 2, assessment: 1, cost: 1 },
          stale: ["build", "assessment"],
          quarantined: [],
          active: ["check-build:2"],
          superseded: ["check-compat:1"],
          wfState: "maintaining"
        },
        {
          op: "accept(check-build:2)",
          note: "Verified build result for r9 applies (build -> r3). Both direct dependencies are fresh -> Eventum dispatches check-assessment:1.",
          starts: ["check-assessment"],
          outcome: "frontier_unlocked",
          revs: { source: 9, build: 3, compat: 2, assessment: 1, cost: 1 },
          stale: ["assessment"],
          quarantined: [],
          active: ["check-assessment:1"],
          superseded: ["check-compat:1"],
          wfState: "maintaining"
        },
        {
          op: "accept(check-assessment:1)",
          note: "Assessment updates to r2 against source r9, build r3, compat r2. Zero stale claims remain; unrelated cost stayed untouched at r1.",
          starts: [],
          outcome: "converged",
          revs: { source: 9, build: 3, compat: 2, assessment: 2, cost: 1 },
          stale: [],
          quarantined: [],
          active: [],
          superseded: ["check-compat:1"],
          wfState: "fresh"
        }
      ]
    },
    "join": {
      title: "Correlated Fact Join Across Duplicates & Restart",
      subtitle: "Duplicate build b42 is deduplicated; lint and test run in parallel, survive restart, and unlock report exactly once.",
      digest: "8cd6f3c31256cffcd7073ee794a7eb929de1c691e919cb6436c613dc18682e9d",
      mode: "workflow",
      steps: [
        {
          op: "publish(build.accepted id=b42)",
          note: "Journal commits b42 (RFC 8785 JCS identity) and persists outbox commands for parallel steps lint:1 and test:1.",
          starts: ["lint", "test"],
          outcome: "dispatched",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: [],
          quarantined: [],
          active: ["lint:1", "test:1"],
          superseded: [],
          wfState: "running"
        },
        {
          op: "publish(build.accepted id=b42) [duplicate]",
          note: "Redelivered b42 hits ingress idempotency constraint -> zero new workflow instance and zero duplicate starts.",
          starts: [],
          outcome: "deduplicated",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: [],
          quarantined: [],
          active: ["lint:1", "test:1"],
          superseded: [],
          wfState: "running"
        },
        {
          op: "accept(lint:1)",
          note: "lint:1 verified acceptance recorded for b42. Join barrier still requires test:1 before unlocking summarize -> report.",
          starts: [],
          outcome: "join_waiting",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: [],
          quarantined: [],
          active: ["test:1"],
          superseded: [],
          wfState: "waiting_join"
        },
        {
          op: "accept(lint:1) [duplicate receipt]",
          note: "Duplicate acceptance receipt for lint:1 ignored cleanly; join state unchanged.",
          starts: [],
          outcome: "deduplicated",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: [],
          quarantined: [],
          active: ["test:1"],
          superseded: [],
          wfState: "waiting_join"
        },
        {
          op: "restart() [daemon reload]",
          note: "Cold reopen from SQLite WAL restores exact join progress and active handle for test:1 with zero re-sends.",
          starts: [],
          outcome: "recovered",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: [],
          quarantined: [],
          active: ["test:1"],
          superseded: [],
          wfState: "waiting_join"
        },
        {
          op: "accept(test:1)",
          note: "Both lint and test are now accepted for b42 -> join barrier unlocks and dispatches report:1.",
          starts: ["report"],
          outcome: "join_unlocked",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: [],
          quarantined: [],
          active: ["report:1"],
          superseded: [],
          wfState: "running"
        },
        {
          op: "accept(report:1)",
          note: "report:1 verified acceptance settles audit workflow for b42 to terminal succeeded.",
          starts: [],
          outcome: "workflow_succeeded",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: [],
          quarantined: [],
          active: [],
          superseded: [],
          wfState: "succeeded"
        }
      ]
    },
    "expiry": {
      title: "Exact-Equality UTC Expiry Across Restart",
      subtitle: "Assessment has a 21,600s TTL; +21,599s does nothing, +1s triggers selective repair, surviving restart cleanly.",
      digest: "74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b",
      mode: "dag",
      steps: [
        {
          op: "advance(+21,599s)",
          note: "One second before assessment TTL (21,600s): exact equality (now >= expiry) has not been reached; zero dispatches.",
          starts: [],
          outcome: "still_fresh",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: [],
          quarantined: [],
          active: [],
          superseded: [],
          wfState: "fresh"
        },
        {
          op: "advance(+1s) [now == expiry]",
          note: "Exact equality reached -> assessment marked stale; Eventum launches check-assessment:1 without touching upstream build/compat/cost.",
          starts: ["check-assessment"],
          outcome: "expiry_triggered",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: ["assessment"],
          quarantined: [],
          active: ["check-assessment:1"],
          superseded: [],
          wfState: "maintaining"
        },
        {
          op: "restart() [daemon reload]",
          note: "Durable maintenance record and timer generation survive restart with zero duplicate check-assessment starts.",
          starts: [],
          outcome: "recovered",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: ["assessment"],
          quarantined: [],
          active: ["check-assessment:1"],
          superseded: [],
          wfState: "maintaining"
        },
        {
          op: "accept(check-assessment:1)",
          note: "Verified refresh applies cleanly (assessment -> r2) with a fresh 21,600s TTL.",
          starts: [],
          outcome: "converged",
          revs: { source: 7, build: 1, compat: 1, assessment: 2, cost: 1 },
          stale: [],
          quarantined: [],
          active: [],
          superseded: [],
          wfState: "fresh"
        }
      ]
    },
    "revocation": {
      title: "Root Revocation & Fail-Closed Quarantine",
      subtitle: "Revoking source quarantines every transitive dependent; guarded daily workflow blocks fail-closed instead of auto-unrevoking.",
      digest: "d1a60561d8ad3c6e69d9fd918853b502c363d7f6af7cb5b27a0e4cbbc57a97c2",
      mode: "dag",
      steps: [
        {
          op: "revoke(source)",
          note: "Revocation transitively quarantines source, build, compat, and assessment. Eventum never auto-unrevokes -> zero repair starts. Cost stays fresh.",
          starts: [],
          outcome: "quarantined",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: [],
          quarantined: ["source", "build", "compat", "assessment"],
          active: [],
          superseded: [],
          wfState: "quarantined"
        },
        {
          op: "trigger_daily() [requires_fresh: assessment]",
          note: "Daily workflow checks assessment guard at dispatch: target is quarantined -> workflow transitions to blocked fail-closed.",
          starts: [],
          outcome: "workflow_blocked",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: [],
          quarantined: ["source", "build", "compat", "assessment"],
          active: [],
          superseded: [],
          wfState: "blocked"
        }
      ]
    },
    "after-write": {
      title: "SIGKILL After Graph Commit (Two-Store Recovery)",
      subtitle: "Process crashes between Vestigium JSON commit and SQLite journal confirmation; restart observes postimage at r2 without double-incrementing.",
      digest: "74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b",
      mode: "dag",
      steps: [
        {
          op: "advance(+21,600s)",
          note: "Assessment expires at exact TTL -> check-assessment:1 dispatched.",
          starts: ["check-assessment"],
          outcome: "expiry_triggered",
          revs: { source: 7, build: 1, compat: 1, assessment: 1, cost: 1 },
          stale: ["assessment"],
          quarantined: [],
          active: ["check-assessment:1"],
          superseded: [],
          wfState: "maintaining"
        },
        {
          op: "accept(check-assessment:1) + SIGKILL(after_graph_commit)",
          note: "Vestigium JSON commits assessment r2 atomically, then OS SIGKILL kills Eventum BEFORE SQLite records apply completion!",
          starts: [],
          outcome: "crash_after_graph_commit",
          revs: { source: 7, build: 1, compat: 1, assessment: 2, cost: 1 },
          stale: [],
          quarantined: [],
          active: ["apply_pending:assessment"],
          superseded: [],
          wfState: "crashed"
        },
        {
          op: "restart() [postimage_observed]",
          note: "Recovery compares pending apply intent digest against on-disk Vestigium postimage -> confirms r2 cleanly via postimage_observed (zero re-apply, zero double-increment!).",
          starts: [],
          outcome: "postimage_observed",
          revs: { source: 7, build: 1, compat: 1, assessment: 2, cost: 1 },
          stale: [],
          quarantined: [],
          active: [],
          superseded: [],
          wfState: "fresh"
        },
        {
          op: "restart() [idempotency check]",
          note: "Second restart confirms stable r2 state and identical 1..LatestSeq prefix replay digest.",
          starts: [],
          outcome: "idempotent",
          revs: { source: 7, build: 1, compat: 1, assessment: 2, cost: 1 },
          stale: [],
          quarantined: [],
          active: [],
          superseded: [],
          wfState: "fresh"
        }
      ]
    },
    "guard": {
      title: "Guarded Workflow (requires_fresh Hold & Resume)",
      subtitle: "Daily report requires fresh assessment; holds in waiting while check-assessment repairs, then resumes automatically.",
      digest: "73b131c796e2f8c452d08e5fd0edd0768c0ecf1083a54b388a9526e542ee2238",
      mode: "dag",
      steps: [
        {
          op: "revise(build: r1 -> r2)",
          note: "Build updates to r2 -> downstream assessment becomes stale and Eventum dispatches check-assessment:1.",
          starts: ["check-assessment"],
          outcome: "repair_started",
          revs: { source: 7, build: 2, compat: 1, assessment: 1, cost: 1 },
          stale: ["assessment"],
          quarantined: [],
          active: ["check-assessment:1"],
          superseded: [],
          wfState: "maintaining"
        },
        {
          op: "trigger_daily() [requires_fresh: assessment]",
          note: "Daily cron fires while assessment is stale -> guard coalesces onto the active repair and parks daily workflow in waiting.",
          starts: [],
          outcome: "guard_waiting",
          revs: { source: 7, build: 2, compat: 1, assessment: 1, cost: 1 },
          stale: ["assessment"],
          quarantined: [],
          active: ["check-assessment:1", "daily (waiting)"],
          superseded: [],
          wfState: "waiting"
        },
        {
          op: "accept(check-assessment:1)",
          note: "Assessment refreshes to r2 -> guard re-evaluates fresh evidence at dispatch and resumes daily workflow to launch report:1!",
          starts: ["report"],
          outcome: "guard_resumed",
          revs: { source: 7, build: 2, compat: 1, assessment: 2, cost: 1 },
          stale: [],
          quarantined: [],
          active: ["report:1"],
          superseded: [],
          wfState: "resumed"
        }
      ]
    }
  };

  var currentKey = "moving-input";
  var currentStep = 0;
  var playTimer = null;

  function qs(sel, root) {
    return (root || document).querySelector(sel);
  }
  function qsa(sel, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(sel));
  }

  function stopPlay() {
    if (playTimer) {
      window.clearInterval(playTimer);
      playTimer = null;
    }
    var btn = qs("#evt-sim-play");
    if (btn) btn.textContent = "Auto-Play";
  }

  function styleNode(id, state, rev) {
    var box = qs("#dag-node-" + id);
    var revEl = qs("#dag-rev-" + id);
    var stEl = qs("#dag-st-" + id);
    if (!box || !revEl || !stEl) return;

    var stroke = "#7ee2b8";
    var fill = "#1b2a25";
    var badgeColor = "#7ee2b8";
    var label = "FRESH";

    if (state === "quarantined") {
      stroke = "#f05a3e";
      fill = "#2d1714";
      badgeColor = "#f7a190";
      label = "QUARANTINED";
    } else if (state === "stale") {
      stroke = "#f4c22d";
      fill = "#2d2612";
      badgeColor = "#f4c22d";
      label = "STALE";
    } else if (state === "untouched") {
      stroke = "#7d847e";
      fill = "#1d2322";
      badgeColor = "#c7c3b2";
      label = "UNTOUCHED";
    }

    box.setAttribute("stroke", stroke);
    box.setAttribute("fill", fill);
    revEl.textContent = "r" + String(rev);
    stEl.textContent = label;
    stEl.setAttribute("fill", badgeColor);
  }

  function renderSimulator() {
    var sc = SCENARIOS[currentKey];
    if (!sc) return;
    if (currentStep < 0) currentStep = 0;
    if (currentStep >= sc.steps.length) currentStep = sc.steps.length - 1;
    var step = sc.steps[currentStep];

    qsa("[data-evt-scenario]").forEach(function (btn) {
      var on = btn.getAttribute("data-evt-scenario") === currentKey;
      btn.setAttribute("aria-selected", String(on));
    });

    var titleEl = qs("#evt-sim-title");
    var subEl = qs("#evt-sim-sub");
    if (titleEl) titleEl.textContent = sc.title;
    if (subEl) subEl.textContent = sc.subtitle;

    // Update SVG claim nodes
    ["source", "build", "compat", "assessment", "cost"].forEach(function (id) {
      var st = "fresh";
      if (step.quarantined.indexOf(id) !== -1) st = "quarantined";
      else if (step.stale.indexOf(id) !== -1) st = "stale";
      else if (id === "cost") st = "untouched";
      styleNode(id, st, step.revs[id]);
    });

    var activeSvg = qs("#dag-active-text");
    if (activeSvg) {
      activeSvg.textContent = step.active.length
        ? "DISPATCHED / ACTIVE: " + step.active.join(" · ")
        : "ACTIVE RUNS: none (quiescent)";
    }
    var supSvg = qs("#dag-super-text");
    if (supSvg) {
      if (step.superseded.length) {
        supSvg.textContent = "FENCED SUPERSEDED: " + step.superseded.join(", ") + " (not applied)";
        supSvg.setAttribute("fill", "#f05a3e");
      } else {
        supSvg.textContent = "STATE: " + step.wfState.toUpperCase() + " · OUTCOME: " + step.outcome;
        supSvg.setAttribute("fill", "#c7c3b2");
      }
    }

    // Build step timeline list
    var listEl = qs("#evt-step-list");
    if (listEl) {
      listEl.innerHTML = sc.steps.map(function (s, idx) {
        var cur = idx === currentStep;
        var badge = s.starts.length
          ? '<span class="evt-status-tag evt-status-pass">+' + s.starts.join(", ") + "</span>"
          : '<span class="evt-status-tag">' + s.outcome + "</span>";
        return (
          '<button type="button" class="evt-step-btn" data-evt-step="' + idx + '"' +
          (cur ? ' aria-current="step"' : "") + ">" +
          '<span class="evt-step-num">' + String(idx + 1).padStart(2, "0") + "</span>" +
          '<span class="evt-step-main">' +
            '<span class="evt-step-op">' + s.op + "</span>" +
            '<span class="evt-step-note">' + (cur ? s.note : (s.starts.length ? "Starts: " + s.starts.join(", ") : "Outcome: " + s.outcome)) + "</span>" +
          "</span>" +
          badge +
          "</button>"
        );
      }).join("");

      qsa("[data-evt-step]", listEl).forEach(function (btn) {
        btn.addEventListener("click", function () {
          stopPlay();
          currentStep = parseInt(btn.getAttribute("data-evt-step"), 10) || 0;
          renderSimulator();
        });
      });
    }

    var detailEl = qs("#evt-step-detail");
    if (detailEl) {
      detailEl.innerHTML =
        '<div class="mono" style="font-size:11.5px;font-weight:700;color:var(--cid-accent,var(--ne));margin-bottom:4px;">STEP ' +
        (currentStep + 1) + " / " + sc.steps.length + " · " + step.op + "</div>" +
        '<div style="font-size:13.5px;color:var(--cid-ink,var(--fg));line-height:1.55;">' + step.note + "</div>";
    }

    var digestEl = qs("#evt-sim-digest");
    if (digestEl) {
      digestEl.textContent = sc.digest;
    }

    var prevBtn = qs("#evt-sim-prev");
    var nextBtn = qs("#evt-sim-next");
    if (prevBtn) prevBtn.disabled = currentStep === 0;
    if (nextBtn) nextBtn.disabled = currentStep === sc.steps.length - 1;
  }

  function initSimulator() {
    qsa("[data-evt-scenario]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        stopPlay();
        currentKey = btn.getAttribute("data-evt-scenario");
        currentStep = 0;
        renderSimulator();
      });
    });

    var prevBtn = qs("#evt-sim-prev");
    var nextBtn = qs("#evt-sim-next");
    var resetBtn = qs("#evt-sim-reset");
    var playBtn = qs("#evt-sim-play");

    if (prevBtn) {
      prevBtn.addEventListener("click", function () {
        stopPlay();
        if (currentStep > 0) {
          currentStep -= 1;
          renderSimulator();
        }
      });
    }
    if (nextBtn) {
      nextBtn.addEventListener("click", function () {
        stopPlay();
        var sc = SCENARIOS[currentKey];
        if (sc && currentStep < sc.steps.length - 1) {
          currentStep += 1;
          renderSimulator();
        }
      });
    }
    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        stopPlay();
        currentStep = 0;
        renderSimulator();
      });
    }
    if (playBtn) {
      playBtn.addEventListener("click", function () {
        if (playTimer) {
          stopPlay();
          return;
        }
        var sc = SCENARIOS[currentKey];
        if (!sc) return;
        if (currentStep >= sc.steps.length - 1) {
          currentStep = 0;
          renderSimulator();
        }
        playBtn.textContent = "Pause";
        playTimer = window.setInterval(function () {
          var active = SCENARIOS[currentKey];
          if (!active || currentStep >= active.steps.length - 1) {
            stopPlay();
            return;
          }
          currentStep += 1;
          renderSimulator();
        }, 1600);
      });
    }

    renderSimulator();
  }

  function initConformanceFilter() {
    var btns = qsa("[data-conf-filter]");
    var cards = qsa("[data-conf-cat]");
    btns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var filter = btn.getAttribute("data-conf-filter");
        btns.forEach(function (b) {
          b.classList.toggle("is-active", b === btn);
          b.setAttribute("aria-pressed", String(b === btn));
        });
        cards.forEach(function (card) {
          var cat = card.getAttribute("data-conf-cat") || "";
          card.hidden = filter !== "all" && cat.indexOf(filter) === -1;
        });
      });
    });
  }

  function initCopyBrief() {
    var btn = qs("#copy-agent-brief");
    var ta = qs("#agent-brief-text");
    var status = qs("#copy-status");
    if (!btn || !ta) return;

    btn.addEventListener("click", function () {
      var text = ta.value || "";
      function finish(msg) {
        if (status) status.textContent = msg;
        var orig = btn.textContent;
        btn.textContent = "Copied";
        window.setTimeout(function () {
          btn.textContent = orig;
        }, 1500);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          finish("Copied Eventum agent brief (" + text.length + " chars).");
        }, function () {
          ta.select();
          try { document.execCommand("copy"); } catch (_e) {}
          finish("Copied Eventum agent brief.");
        });
      } else {
        ta.select();
        try { document.execCommand("copy"); } catch (_e) {}
        finish("Copied Eventum agent brief.");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initSimulator();
    initConformanceFilter();
    initCopyBrief();
  });
})();
