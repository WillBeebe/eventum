/* Eventum: the "Stop the clock" wheel. No inline styles. */
(function () {
  "use strict";

  var TAU = Math.PI * 2;
  var YE = "#ffcb00", K = "#15110a", RE = "#e4240c", WH = "#ffffff", SH = "#d79a00";

  function f(n) { return Math.round(n * 100) / 100; }
  function pol(cx, cy, r, deg) {
    var rad = deg * Math.PI / 180;
    return [cx + r * Math.cos(rad), cy + r * Math.sin(rad)];
  }
  function gearPath(cx, cy, r, N, m) {
    var pts = [], q = 360 / N;
    for (var k = 0; k < N; k++) {
      var a = k * q;
      [[-0.29, -1.15], [-0.2, 0], [-0.11, 1], [0.11, 1], [0.2, 0], [0.29, -1.15]].forEach(function (pair) {
        var p = pol(cx, cy, r + pair[1] * m * 0.9, a + pair[0] * q);
        pts.push(f(p[0]) + " " + f(p[1]));
      });
    }
    return "M" + pts.join("L") + "Z";
  }
  function arcPath(cx, cy, r, a, b) {
    var p = pol(cx, cy, r, a), q = pol(cx, cy, r, b);
    return "M" + f(p[0]) + " " + f(p[1]) + "A" + r + " " + r + " 0 " + (Math.abs(b - a) > 180 ? 1 : 0) + " " + (b > a ? 1 : 0) + " " + f(q[0]) + " " + f(q[1]);
  }

  function renderEscapement(state) {
    var stack = state >= 2;
    var paused = (state % 2) === 1;
    var cx = 240, cy = 200;
    var d = '<path d="' + gearPath(cx + 6, cy + 8, 166, 32, 8) + '" fill="' + SH + '"/>';
    d += '<path d="' + gearPath(cx, cy, 166, 32, 8) + '" fill="' + K + '"/>';
    d += '<circle cx="' + cx + '" cy="' + cy + '" r="142" fill="' + YE + '"/>';
    d += '<circle cx="' + cx + '" cy="' + cy + '" r="134" fill="' + K + '"/>';

    if (stack) {
      // Ten changes collapsed onto one current assessment tooth
      for (var j = 0; j < 10; j++) {
        var a0 = -104 + j * 3.1;
        d += '<path d="' + arcPath(cx, cy, 98, a0 - 1.2, a0 + 1.2) + '" fill="none" stroke="' + (j === 9 ? RE : YE) + '" stroke-width="46"/>';
      }
      var p1 = pol(cx, cy, 98, -90);
      d += '<text x="' + f(p1[0]) + '" y="' + f(p1[1] + 9) + '" text-anchor="middle" font-size="24" class="d" fill="' + WH + '">1</text>';
    } else {
      for (var i = 0; i < 10; i++) {
        var a = i * 36 - 90;
        var p = pol(cx, cy, 98, a);
        d += '<path d="' + arcPath(cx, cy, 98, a - 12, a + 12) + '" fill="none" stroke="' + (i === 0 ? RE : YE) + '" stroke-width="46"/>';
        d += '<text x="' + f(p[0]) + '" y="' + f(p[1] + 8) + '" text-anchor="middle" font-size="22" class="d" fill="' + (i === 0 ? WH : K) + '">' + (i + 1) + '</text>';
      }
    }

    d += '<circle cx="' + cx + '" cy="' + cy + '" r="58" fill="' + YE + '"/>';
    d += '<text x="' + cx + '" y="' + (cy + 26) + '" text-anchor="middle" font-size="72" class="d" fill="' + K + '">' + (stack ? "1" : "10") + "</text>";

    var handRot = paused ? 78 : 0;
    d += '<g transform="rotate(' + handRot + " " + cx + " " + cy + ')">';
    d += '<path d="M' + cx + " " + (cy - 62) + "L" + (cx - 6) + " " + (cy - 138) + "L" + cx + " " + (cy - 154) + "L" + (cx + 6) + " " + (cy - 138) + 'Z" fill="' + (paused ? RE : WH) + '"/>';
    d += "</g>";

    if (paused) {
      d += '<g transform="rotate(-10 ' + cx + " " + cy + ')">';
      d += '<rect x="114" y="164" width="252" height="72" fill="' + RE + '"/>';
      d += '<text x="' + cx + '" y="218" text-anchor="middle" font-size="48" class="d" fill="' + WH + '">INTERRUPTED</text>';
      d += "</g>";
    }

    var label = (paused ? "Interrupted. " : "Running. ") + (stack ? "Keep current: 1 assessment." : "Audit each: 10 jobs.");
    return '<svg class="art cid-art" viewBox="58 18 372 372" role="img" aria-label="' + label + '">' + d + "</svg>";
  }

  function mount(host) {
    if (!host || host.dataset.cidMounted === "true") return;
    host.dataset.cidMounted = "true";
    var state = 0; // bit 0: paused, bit 1: keep current
    var stage = host.querySelector("[data-cid-stage]");
    var controls = host.querySelector("[data-cid-controls]");
    var reply = host.querySelector("[data-cid-reply]");
    if (!stage || !controls) return;

    function render(keepFocus) {
      var prevIdx = keepFocus ? Array.prototype.indexOf.call(controls.children, document.activeElement) : -1;
      var stack = state >= 2;
      var paused = (state % 2) === 1;
      stage.innerHTML = renderEscapement(state);
      if (reply) {
        reply.textContent = (paused ? "Interrupted. What you owe is saved on disk. " : "Running. ") +
          (stack ? "Ten changes, one assessment to keep current." : "Ten changes, ten separate audits.");
      }

      controls.textContent = "";
      [
        ["Audit each", state & 1, !stack, "cid-audit"],
        ["Keep current", 2 + (state & 1), stack, "cid-current"],
        [paused ? "Resume" : "Interrupt", state ^ 1, paused, "cid-interrupt"],
        ["Start over", 0, null, "cid-reset"],
      ].forEach(function (spec) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.id = spec[3];
        btn.className = "tap" + (spec[2] ? " on" : "");
        btn.textContent = spec[0];
        if (spec[2] !== null) btn.setAttribute("aria-pressed", String(spec[2]));
        btn.addEventListener("click", function () {
          state = spec[1];
          render(true);
        });
        controls.appendChild(btn);
      });

      if (prevIdx >= 0 && controls.children[prevIdx]) {
        controls.children[prevIdx].focus({ preventScroll: true });
      }
    }

    stage.addEventListener("click", function () {
      state = state ^ 1;
      render(false);
    });

    render(false);
  }

  function boot() {
    var hosts = document.querySelectorAll('[data-cid-mount="eventum"], #cid-eventum-mount');
    for (var i = 0; i < hosts.length; i++) mount(hosts[i]);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
