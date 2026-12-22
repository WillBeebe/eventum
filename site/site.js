/* Eventum homepage demos:
   1. The review watch. Same rules as reviewwatch/reconciler.go and eventum_reconciler.go:
      bookmark, pages of 128, skip what was seen, full picture when too far behind.
   2. Six recorded runs from examples/scenarios.json.
   3. Which tests to show.
   4. "Copied" message for the agent briefing. */
(function () {
  "use strict";

  var SCENARIOS = {"moving-input":{"title":"It changed again mid-check","subtitle":"The source moves from version 7 to 8, and then to 9 while a check is still running.","digest":"74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b","steps":[{"op":"The source changes to version 8","note":"Three facts are now out of date. Eventum starts the two checks that can run right away. The assessment needs both, so it waits. Cost isn’t touched.","running":["build check","compat check"],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":8},"stale":["assessment","build","compat"],"gone":[]},{"op":"Eventum looks again","note":"Both checks are already running, so it starts nothing new.","running":["build check","compat check"],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":8},"stale":["assessment","build","compat"],"gone":[]},{"op":"The build check comes back","note":"Build is current again. The assessment is still waiting for compat.","running":["compat check"],"revs":{"assessment":1,"build":2,"compat":1,"cost":1,"source":8},"stale":["assessment","compat"],"gone":[]},{"op":"The source changes again, to version 9","note":"Build is out of date once more, so a second build check starts. The compat check is still looking at version 8.","running":["second build check","compat check, on version 8"],"revs":{"assessment":1,"build":2,"compat":1,"cost":1,"source":9},"stale":["assessment","build","compat"],"gone":[]},{"op":"The compat check comes back too late","note":"It looked at version 8, and the source is now at 9. Eventum throws that answer away and starts a new check.","running":["second build check","second compat check"],"revs":{"assessment":1,"build":2,"compat":1,"cost":1,"source":9},"stale":["assessment","build","compat"],"gone":[]},{"op":"The second compat check comes back","note":"This one looked at version 9, so it counts.","running":["second build check"],"revs":{"assessment":1,"build":2,"compat":2,"cost":1,"source":9},"stale":["assessment","build"],"gone":[]},{"op":"The second build check comes back","note":"Everything the assessment needs is current, so its check starts.","running":["assessment check"],"revs":{"assessment":1,"build":3,"compat":2,"cost":1,"source":9},"stale":["assessment"],"gone":[]},{"op":"The assessment is current","note":"Every fact now matches version 9 of the source. Cost was never touched.","running":[],"revs":{"assessment":2,"build":3,"compat":2,"cost":1,"source":9},"stale":[],"gone":[]}]},"join":{"title":"The same news twice","subtitle":"A build finishes, and the news arrives twice. This one is about jobs, so the facts stay as they are.","digest":"8cd6f3c31256cffcd7073ee794a7eb929de1c691e919cb6436c613dc18682e9d","steps":[{"op":"Build 42 is finished","note":"Eventum writes that down first. Then it starts two jobs side by side, lint and test.","running":["lint","test"],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]},{"op":"The same news arrives again","note":"It already has that one. Nothing new starts.","running":["lint","test"],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]},{"op":"Lint is done","note":"The report needs both, so it waits for the tests.","running":["test"],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]},{"op":"Lint says it’s done again","note":"Already counted. Nothing changes.","running":["test"],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]},{"op":"Eventum is restarted","note":"It reads its own notes, sees the tests are still running, and doesn’t start them twice.","running":["test"],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]},{"op":"The tests are done","note":"Both answers are in, so the report starts.","running":["report"],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]},{"op":"The report is done","note":"That’s everything owed for build 42, and each job ran once.","running":[],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]}]},"expiry":{"title":"It got too old","subtitle":"The assessment is good for six hours. After that it needs a fresh look.","digest":"74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b","steps":[{"op":"One second to go","note":"It’s still good, so nothing starts.","running":[],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]},{"op":"Six hours exactly","note":"The assessment is out of date. Eventum starts one check and leaves the other facts alone.","running":["assessment check"],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":["assessment"],"gone":[]},{"op":"Eventum is restarted","note":"The check is still on its list, so it isn’t started twice.","running":["assessment check"],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":["assessment"],"gone":[]},{"op":"The check comes back","note":"The assessment is current, with another six hours on the clock.","running":[],"revs":{"assessment":2,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]}]},"revocation":{"title":"Someone took it back","subtitle":"The source is withdrawn, so nothing built on it can be trusted. We test this with a stand-in, because Vestigium, which keeps the facts, can’t withdraw one live yet.","digest":"d1a60561d8ad3c6e69d9fd918853b502c363d7f6af7cb5b27a0e4cbbc57a97c2","steps":[{"op":"The source is withdrawn","note":"Build, compat and the assessment go with it. Eventum starts nothing, because a check can’t make a withdrawn fact good again.","running":[],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":["assessment","build","compat","source"],"gone":["assessment","build","compat","source"]},{"op":"The daily report comes due","note":"It needs the assessment, so it’s blocked. It doesn’t go out with a bad answer.","running":[],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":["assessment","build","compat","source"],"gone":["assessment","build","compat","source"]}]},"after-write":{"title":"The power went out","subtitle":"The new answer was saved, but the plug was pulled before Eventum could tick it off.","digest":"74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b","steps":[{"op":"Six hours are up","note":"The assessment is out of date, so its check starts.","running":["assessment check"],"revs":{"assessment":1,"build":1,"compat":1,"cost":1,"source":7},"stale":["assessment"],"gone":[]},{"op":"The answer is saved, then the power goes","note":"The new answer is in the facts file. Eventum’s own notes don’t say so yet.","running":[],"revs":{"assessment":2,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]},{"op":"Eventum starts again","note":"It compares its notes with the file, sees the answer is already there, and ticks it off. Nothing is written twice.","running":[],"revs":{"assessment":2,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]},{"op":"One more restart","note":"Same result. There’s nothing left to do.","running":[],"revs":{"assessment":2,"build":1,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]}]},"guard":{"title":"Hold the report","subtitle":"The daily report needs a current assessment, and it comes due while that’s out of date.","digest":"73b131c796e2f8c452d08e5fd0edd0768c0ecf1083a54b388a9526e542ee2238","steps":[{"op":"Build changes","note":"That puts the assessment out of date, so its check starts.","running":["assessment check"],"revs":{"assessment":1,"build":2,"compat":1,"cost":1,"source":7},"stale":["assessment"],"gone":[]},{"op":"The daily report comes due","note":"A check is already running. The report waits for that one, and doesn’t start another.","running":["assessment check","daily report, waiting"],"revs":{"assessment":1,"build":2,"compat":1,"cost":1,"source":7},"stale":["assessment"],"gone":[]},{"op":"The assessment is current","note":"Eventum looks at it once more, and then the report starts.","running":["report"],"revs":{"assessment":2,"build":2,"compat":1,"cost":1,"source":7},"stale":[],"gone":[]}]}};

  function qs(sel, root) { return (root || document).querySelector(sel); }
  function qsa(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  function set(sel, text) { var el = qs(sel); if (el) el.textContent = text; }

  /* 1. The review watch */
  function initReviewWatch() {
    var root = qs("#rw-demo");
    if (!root) return;
    var MAX_RETAINED = 4096, PAGE_SIZE = 128;
    var kind = "slot_opened", alive, sweeps, high, low, events, review, bookmark, seen, state, title, why;

    var STATES = {
      noop_unwitnessed: "hasn\u2019t opened yet",
      probe_scheduled: "waiting for the reviewer",
      noop_terminal: "finished",
      safety_hold: "on hold, because someone objected",
      repair_pending: "reviewer missing, repair written down"
    };

    function start() {
      alive = true; sweeps = 0; high = 0; low = 1; events = []; bookmark = 0; seen = {}; state = "noop_unwitnessed";
      review = { opened: false, approved: false, dissented: false, lost: false, settled: false };
      title = "All quiet.";
      why = "Send an update and the watch hears about it. Then try losing the alert, or stopping the watch.";
    }

    // reviewwatch/policy.go: an objection stays on hold whatever comes later
    function apply(ev) {
      if (ev.kind === "slot_opened") {
        if (state === "noop_unwitnessed") state = "probe_scheduled";
      } else if (ev.kind === "verdict_dissent") {
        state = "safety_hold";
      } else if (ev.kind === "attempt_lost") {
        if (state !== "safety_hold" && state !== "noop_terminal") state = "repair_pending";
      } else if (state !== "safety_hold") {
        state = "noop_terminal";
      }
    }

    // reviewwatch/reconciler.go: syncFromSnapshot
    function fullPicture() {
      state = review.dissented ? "safety_hold"
        : review.settled || review.approved ? "noop_terminal"
        : review.lost ? "repair_pending"
        : review.opened ? "probe_scheduled" : "noop_unwitnessed";
      for (var k = 0; k < events.length; k++) seen[events[k].seq] = true;
      bookmark = high;
    }

    function look() {
      if (!alive) {
        title = "The watch is off. Reviews carry on.";
        why = "Nobody is waiting for it. Start it again and it picks up where it left off, at update " + bookmark + ".";
        return;
      }
      if (high === 0 || bookmark >= high) {
        title = "Nothing new.";
        why = high ? "The watch has already seen all " + high + (high === 1 ? " update." : " updates.") : "No updates have been sent yet.";
        return;
      }
      if (bookmark === 0) {
        fullPicture();
        title = "It took a first look.";
        why = "The watch had no bookmark yet, so it asked for the full picture and saved its place at update " + bookmark + ".";
        return;
      }
      if (bookmark < low - 1) {
        fullPicture();
        title = "Too far behind, so it started fresh.";
        why = "The updates it missed aren\u2019t kept any more. It didn\u2019t guess. It asked for the full picture and saved its place at update " + bookmark + ".";
        return;
      }
      var pending = events.filter(function (e) { return e.seq > bookmark && e.seq >= low; });
      var pages = Math.max(1, Math.ceil(pending.length / PAGE_SIZE)), count = 0;
      pending.forEach(function (ev) {
        if (!seen[ev.seq]) { seen[ev.seq] = true; apply(ev); count += 1; }
        bookmark = ev.seq;
      });
      title = "It caught up on " + count + (count === 1 ? " update." : " updates.");
      why = "It read on from its bookmark and saved its new place, update " + bookmark + "."
        + (pages > 1 ? " That took " + pages + " pages." : "")
        + (state === "repair_pending" ? " The reviewer went missing, so it wrote the repair down before trying it." : "")
        + (state === "safety_hold" ? " Someone objected, and that stays on hold whatever comes later." : "");
    }

    function send(loseAlert) {
      high += 1;
      events.push({ seq: high, kind: kind });
      if (events.length > MAX_RETAINED) { events.shift(); low = events[0].seq; }
      review[{ slot_opened: "opened", verdict_approve: "approved", verdict_dissent: "dissented", attempt_lost: "lost", stage_settled: "settled" }[kind]] = true;
      if (!alive) {
        title = "Update " + high + " went through anyway.";
        why = "The watch is off, and the review didn\u2019t wait for it. Start the watch to see it catch up.";
      } else if (loseAlert) {
        title = "The alert got lost.";
        why = "Update " + high + " is saved, but the watch hasn\u2019t heard about it. Wait 15 seconds.";
      } else {
        look();
      }
    }

    function render() {
      set("#rw-verdict", title);
      set("#rw-why", why);
      set("#rw-state", STATES[state]);
      set("#rw-status", alive ? "running" + (sweeps ? ", " + sweeps * 15 + " seconds on" : "") : "stopped");
      set("#rw-reviews-n", String(high));
      set("#rw-watch-n", String(bookmark));
      set("#rw-watch-sub", alive ? "updates seen" : "stopped");
      set("#rw-kill", alive ? "Stop the watch" : "Start the watch");
      var r = qs("#rw-reviews-gear"), w = qs("#rw-watch-gear");
      if (r) r.setAttribute("transform", "rotate(" + (high % 26) * 7 + " 118 108)");
      if (w) w.setAttribute("transform", "rotate(" + (bookmark % 26) * -7 + " 362 108)");
      var host = qs("#rw-watch");
      if (host) host.setAttribute("class", "rw-wheel" + (alive ? "" : " is-off"));
    }

    function on(sel, fn) { qs(sel).addEventListener("click", function () { fn(); render(); }); }

    qsa("[data-rw-kind]", root).forEach(function (btn) {
      btn.addEventListener("click", function () {
        kind = btn.getAttribute("data-rw-kind");
        qsa("[data-rw-kind]", root).forEach(function (b) { b.setAttribute("aria-pressed", String(b === btn)); });
      });
    });
    on("#rw-emit", function () { send(false); });
    on("#rw-drop-wake", function () { send(true); });
    on("#rw-kill", function () {
      if (alive) {
        alive = false;
        title = "The watch has stopped.";
        why = "Its bookmark is safe on disk, at update " + bookmark + ". Send a few more updates, then start it again.";
      } else {
        alive = true;
        look();
      }
    });
    on("#rw-sweep", function () { sweeps += 1; look(); });
    on("#rw-evict", function () {
      if (high === 0) send(true);
      high += MAX_RETAINED + 1;
      low = high - MAX_RETAINED + 1;
      events = [{ seq: high, kind: kind }];
      title = "The watch is " + (high - bookmark).toLocaleString("en-US") + " updates behind.";
      why = "Only the newest 4,096 are kept, so some of what it missed is gone. " + (alive ? "Wait 15 seconds to see what it does." : "Start it again to see what it does.");
    });
    on("#rw-reset", start);

    start();
    render();
  }

  /* 2. Six recorded runs */
  function initSimulator() {
    var list = qs("#evt-step-list");
    if (!list) return;
    var NAMES = { source: "source", build: "build", compat: "compat", assessment: "assessment", cost: "cost" };
    var key = "moving-input", at = 0, timer = null;

    function names(ids) { return ids.map(function (id) { return NAMES[id] || id; }).join(", "); }
    function stop() {
      if (timer) { window.clearInterval(timer); timer = null; }
      set("#evt-sim-play", "Play");
    }

    function render() {
      var run = SCENARIOS[key], step = run.steps[at];
      qsa("[data-evt-scenario]").forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-evt-scenario") === key)); });
      set("#evt-sim-sub", run.subtitle);
      set("#evt-sim-digest", run.digest);
      Object.keys(NAMES).forEach(function (id) {
        var g = qs("#fact-" + id);
        g.setAttribute("data-state", step.gone.indexOf(id) >= 0 ? "gone" : step.stale.indexOf(id) >= 0 ? "stale" : "current");
        qs(".fact-ver", g).textContent = String(step.revs[id]);
      });
      set("#evt-stale-k", step.gone.length ? "Withdrawn" : "Out of date");
      set("#evt-stale", names(step.gone.length ? step.gone : step.stale) || "nothing");
      set("#evt-running", step.running.join(", ") || "nothing");

      var keep = document.activeElement && document.activeElement.getAttribute("data-evt-step");
      list.textContent = "";
      run.steps.forEach(function (s, i) {
        var li = document.createElement("li"), b = document.createElement("button"), op = document.createElement("span");
        b.type = "button";
        b.className = "step";
        b.setAttribute("data-evt-step", String(i));
        if (i === at) b.setAttribute("aria-current", "step");
        op.className = "step-op";
        op.textContent = s.op;
        b.appendChild(op);
        if (i === at) {
          var note = document.createElement("span");
          note.className = "step-note";
          note.textContent = s.note;
          b.appendChild(note);
        }
        b.addEventListener("click", function () { stop(); at = i; render(); });
        li.appendChild(b);
        list.appendChild(li);
      });
      if (keep !== null && keep !== undefined) {
        var again = qs('[data-evt-step="' + at + '"]', list);
        if (again) again.focus({ preventScroll: true });
      }
      qs("#evt-sim-prev").disabled = at === 0;
      qs("#evt-sim-next").disabled = at === run.steps.length - 1;
    }

    qsa("[data-evt-scenario]").forEach(function (b) {
      b.addEventListener("click", function () { stop(); key = b.getAttribute("data-evt-scenario"); at = 0; render(); });
    });
    qs("#evt-sim-prev").addEventListener("click", function () { stop(); if (at > 0) at -= 1; render(); });
    qs("#evt-sim-next").addEventListener("click", function () { stop(); if (at < SCENARIOS[key].steps.length - 1) at += 1; render(); });
    qs("#evt-sim-reset").addEventListener("click", function () { stop(); at = 0; render(); });
    qs("#evt-sim-play").addEventListener("click", function () {
      if (timer) { stop(); return; }
      if (at >= SCENARIOS[key].steps.length - 1) at = 0;
      render();
      set("#evt-sim-play", "Pause");
      timer = window.setInterval(function () {
        if (at >= SCENARIOS[key].steps.length - 1) { stop(); return; }
        at += 1;
        render();
      }, 2600);
    });
    render();
  }

  /* 3. Which tests to show */
  function initTests() {
    var btns = qsa("[data-conf-filter]"), rows = qsa("[data-conf-cat]");
    btns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var want = btn.getAttribute("data-conf-filter");
        btns.forEach(function (b) { b.setAttribute("aria-pressed", String(b === btn)); });
        rows.forEach(function (row) { row.hidden = want !== "all" && row.getAttribute("data-conf-cat") !== want; });
      });
    });
  }

  /* 4. Agent briefing */
  function initCopyStatus() {
    var btn = qs("#copy-agent-brief");
    if (btn) btn.addEventListener("click", function () { set("#copy-status", "Copied. Paste it into your agent\u2019s session."); });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initReviewWatch();
    initSimulator();
    initTests();
    initCopyStatus();
  });
})();
