/* Catena 1.0 interactive identity gesture — 07 Eventum (The escapement) */
/* Strict CSP compatible: zero eval, zero inline event handlers, cid-eventum- prefixed IDs. */
(function () {
  "use strict";

  var SLUG = "eventum";
  var NAME = "Eventum";
  var WORLD_TITLE = "The escapement";
  var DESCRIPTION = "Ten teeth fan out or collect on an industrial clock.";
  var DISCLOSURE = "Illustrative escapement \u2014 not a live execution. Not a live SQLite WAL reducer run.";
  var INITIAL = 0;
  var OPPOSITE = 3;
  var SIG_THEME = "light";
  var IS_SLIDER = false;
  var IS_HOLD = false;
  var DEVICE_D = "M45 6A21 21 0 1 0 68 29M49 5V26L66 16M77 7V18M85 7V18";
  var PRODUCT_URLS = ["https://catena.fyi/", "https://comlink.fyi/", "https://nexum.fyi/", "https://fari.fyi/", "https://nectere.fyi/", "https://cogitamus.fyi/", "https://fari.fyi/memoria/", "https://eventum.fyi/", "https://speculum.fyi/", "https://vestigium.fyi/", "https://catena.fyi/legatus/", "https://catena.fyi/instantia/", "https://fabrica.fyi/", "https://pactum.fyi/", "https://catena.fyi/concordia/", "https://catena.fyi/forum/", "https://catena.fyi/conspectus/", "https://catena.fyi/extensions/", "https://fides.fyi/"];

  var TAU = Math.PI * 2;
  var sin = Math.sin, cos = Math.cos, abs = Math.abs, round = Math.round, min = Math.min, max = Math.max;
  var sans = "Arial, Helvetica, sans-serif";
  var black = "Arial Black, Arial, sans-serif";
  var serif = "Georgia, Times New Roman, serif";
  var mono = "Courier New, monospace";
  var narrow = "Impact, Arial Narrow, sans-serif";
  var w = "#f9f3e5";
  var k = "#12151a";
  var I = 'font-style="italic"';

  function pad(n) { return String(n).padStart(2, "0"); }
  function rep(n, fn) { var s = ""; for (var j = 0; j < n; j++) s += fn(j); return s; }
  function f(n) { return Math.round(n * 100) / 100; }
  function pt(x, y) { return f(x) + "," + f(y); }
  function polar(x, y, r, a) { return pt(x + r * cos(a), y + r * sin(a)); }
  function noise(n) { var z = sin(n * 73.21 + 3.8) * 41731; return z - Math.floor(z); }
  function R(x, y, b, h, c, rx, e) {
    rx = rx === undefined ? 0 : rx; e = e || "";
    return '<rect x="' + f(x) + '" y="' + f(y) + '" width="' + f(b) + '" height="' + f(h) + '" rx="' + rx + '" fill="' + c + '" ' + e + '/>';
  }
  function C(x, y, r, c, s, a, e) {
    c = c === undefined ? "none" : c; s = s === undefined ? "none" : s; a = a === undefined ? 1 : a; e = e || "";
    return '<circle cx="' + f(x) + '" cy="' + f(y) + '" r="' + f(r) + '" fill="' + c + '" stroke="' + s + '" stroke-width="' + a + '" ' + e + '/>';
  }
  function P(d, c, s, a, e) {
    c = c === undefined ? "none" : c; s = s === undefined ? "none" : s; a = a === undefined ? 1 : a; e = e || "";
    return '<path d="' + d + '" fill="' + c + '" stroke="' + s + '" stroke-width="' + a + '" ' + e + '/>';
  }
  function L(x, y, u, v2, c, a, e) {
    a = a === undefined ? 1 : a; e = e || "";
    return P("M" + pt(x, y) + "L" + pt(u, v2), "none", c, a, e);
  }
  function G(b, t, e) { return '<g transform="' + (t || "") + '" ' + (e || "") + '>' + b + '</g>'; }
  function op(b, x) { return G(b, "", 'opacity="' + x + '"'); }
  function clip(id, b, inside) { return '<defs><clipPath id="' + id + '">' + b + '</clipPath></defs>' + G(inside, "", 'clip-path="url(#' + id + ')"'); }
  function tr(x, y) { return "translate(" + x + " " + y + ")"; }
  function rot(a, x, y) { return "rotate(" + a + " " + x + " " + y + ")"; }
  function path(n, fn) { return "M" + rep(n, function (j) { return (j ? "L" : "") + fn(j); }); }
  function star(x, y, r, r2, n, a) {
    a = a || 0;
    return P(path(n * 2, function (j) { return polar(x, y, j % 2 ? r2 : r, a + j * Math.PI / n); }) + "Z", "currentColor");
  }
  function T(s, x, y, size, clr, font, wt, anc, ls, more) {
    font = font || sans; wt = wt === undefined ? 400 : wt; anc = anc || "middle"; ls = ls === undefined ? 0 : ls; more = more || "";
    return '<text x="' + x + '" y="' + y + '" text-anchor="' + anc + '" fill="' + clr + '" font-family="' + font + '" font-size="' + size + '" font-weight="' + wt + '" letter-spacing="' + ls + '" ' + more + '>' + s + '</text>';
  }
  function sig(b) { return G(b, "", 'class="signature"'); }
  function back(c) { return R(0, 0, 800, 480, c); }
  function color(b, c) { return G(b, "", 'color="' + c + '"'); }
  function grad(id, colors, vertical) {
    var stops = colors.map(function (c, idx2) {
      return '<stop stop-color="' + c + '" offset="' + (idx2 / (colors.length - 1)) + '"/>';
    }).join("");
    return '<defs><linearGradient id="' + id + '" x2="' + (vertical ? 0 : 1) + '" y2="' + (vertical ? 1 : 0) + '">' + stops + '</linearGradient></defs>';
  }
  function url(id) { return "url(#" + id + ")"; }
  function reg(x, y, c) { return L(x - 9, y, x + 9, y, c, 1.7) + L(x, y - 9, x, y + 9, c, 1.7); }
  function ring(x, y, r, n, c, from, to) {
    from = from === undefined ? 0 : from; to = to === undefined ? TAU : to;
    return rep(n, function (j) {
      return P("M" + polar(x, y, r, from + j * (to - from) / n) + "L" + polar(x, y, r + (j % 5 ? 6 : 14), from + j * (to - from) / n), "none", c, j % 5 ? 1.2 : 2);
    });
  }

  function renderArt(v, uid) {
    var d = "";
    var id = uid || ("cid-" + SLUG + "-art");
    {
      // A broken chronograph. State = 2 * maintenance + paused
 const ink='#1b2120',bg='#f4c22d',hot='#d83b20';d=back(bg);let stack=v>=2,halt=v%2;
 d+=C(534,232,256,ink)+C(534,232,226,bg)+ring(534,232,199,100,ink)+C(534,232,174,'none',ink,2);
 d+=rep(10,j=>{let angle=stack?-.45+j*.044:j*TAU/10-Math.PI/2;return G(R(511,73,46,70,j===9?hot:ink,2)+R(522,83,24,6,bg),rot(angle*360/TAU+90,534,232))});
 d+=C(534,232,62,ink)+T(stack?'1':'10',534,253,64,bg,black,900,'middle',-4)+G(P('M531 161L534 17 540 161Z',hot),rot(halt?84:15,534,232));
 if(halt)d+=G(R(361,191,346,83,bg)+T('PAUSED',534,252,62,ink,black,900,'middle',-3),rot(-11,534,232));
 d+=sig(G(T('EVENTUM',0,0,89,ink,narrow,900,'middle',0,'textLength="408" lengthAdjust="spacingAndGlyphs"'),tr(102,242)+' rotate(-90)'))+rep(12,j=>R(146,41+j*35,92-j%3*22,6,ink))
    }
    return '<svg xmlns="http://www.w3.org/2000/svg" class="cid-art" role="img" aria-label="' + NAME + ' — ' + WORLD_TITLE + '" viewBox="0 0 800 480" width="800" height="480"><title>' + NAME + ' / ' + WORLD_TITLE + '</title><desc>' + DESCRIPTION + '</desc>' + d + '</svg>';
  }

  function renderDevice(ink) {
    var stroke = ink || (SIG_THEME === "dark" ? "#f2efe6" : "#16171c");
    return '<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-label="' + NAME + ' secondary device" viewBox="0 0 96 56" width="96" height="56"><title>' + NAME + ' / secondary device</title><path d="' + DEVICE_D + '" fill="none" stroke="' + stroke + '" stroke-width="3.1" stroke-linejoin="round" stroke-linecap="round"/></svg>';
  }

  var mountCounter = 0;

  function mount(hostEl) {
    if (!hostEl || hostEl.dataset.cidMounted === "true") return null;
    hostEl.dataset.cidMounted = "true";
    mountCounter += 1;
    var uid = "cid-" + SLUG + "-art-" + mountCounter;
    var state = INITIAL;
    var held = false;
    var dragId = null;

    var stageEl = hostEl.querySelector("[data-cid-stage]");
    var controlsEl = hostEl.querySelector("[data-cid-controls]");
    var replyEl = hostEl.querySelector("[data-cid-reply]");

    if (!stageEl) {
      hostEl.textContent = "";
      stageEl = document.createElement("div");
      stageEl.className = "cid-stage" + (IS_SLIDER ? " cid-drag" : (IS_HOLD ? " cid-hold" : ""));
      stageEl.setAttribute("data-cid-stage", SLUG);
      controlsEl = document.createElement("div");
      controlsEl.className = "cid-controls";
      controlsEl.setAttribute("data-cid-controls", SLUG);
      replyEl = document.createElement("p");
      replyEl.className = "cid-reply";
      replyEl.setAttribute("data-cid-reply", SLUG);
      replyEl.setAttribute("aria-live", "polite");
      var discEl = document.createElement("p");
      discEl.className = "cid-disclosure";
      discEl.textContent = DISCLOSURE;
      hostEl.appendChild(stageEl);
      hostEl.appendChild(controlsEl);
      hostEl.appendChild(replyEl);
      hostEl.appendChild(discEl);
    }

    function computeState(v) {
      var txt = "";
      var unit = "";
      var buttons = [];
      var links = [];
      var slide = null;
      function toggle(label, newV, active) {
        buttons.push([label, function () { set(newV, true); }, active === undefined ? null : active]);
      }
      function go(label, targetIdx) {
        links.push([label, PRODUCT_URLS[targetIdx] || "https://catena.fyi/"]);
      }
      toggle('Audit each',v&1,v<2);toggle('Keep current',2+(v&1),v>=2);toggle(v%2?'Resume':'Interrupt',v^1);txt=(v%2?'Paused. The obligation survives a restart. ':'Running. ')+(v>=2?'Ten changes, one assessment to keep current.':'Ten changes, ten independent audits.');
      return { txt: txt, unit: unit, buttons: buttons, links: links, slide: slide };
    }

    function render(rebuildControls) {
      var info = computeState(state);
      stageEl.innerHTML = renderArt(state, uid);
      if (replyEl) replyEl.textContent = info.txt;

      if (controlsEl && rebuildControls) {
        var prevFocus = Array.prototype.indexOf.call(controlsEl.children, document.activeElement);
        controlsEl.textContent = "";

        if (info.slide) {
          var lbl = document.createElement("label");
          lbl.className = "cid-slider";
          var sp = document.createElement("span");
          sp.textContent = info.slide[0];
          var inp = document.createElement("input");
          inp.type = "range";
          inp.id = uid + "-range";
          inp.min = String(info.slide[1]);
          inp.max = String(info.slide[2]);
          inp.step = "1";
          inp.value = String(min(state, info.slide[2]));
          inp.setAttribute("aria-label", info.slide[0]);
          var out = document.createElement("output");
          out.id = uid + "-value";
          out.setAttribute("for", inp.id);
          out.textContent = info.unit;
          inp.addEventListener("input", function (ev) {
            set(Number(ev.target.value), false);
          });
          lbl.appendChild(sp);
          lbl.appendChild(inp);
          lbl.appendChild(out);
          controlsEl.appendChild(lbl);
        }

        info.buttons.forEach(function (item) {
          var btn = document.createElement("button");
          btn.type = "button";
          btn.className = "cid-btn" + (info.buttons.length === 1 ? " cid-btn-strong" : "");
          btn.textContent = item[0];
          if (item[2] !== null) btn.setAttribute("aria-pressed", String(Boolean(item[2])));
          btn.addEventListener("click", item[1]);
          controlsEl.appendChild(btn);
        });

        info.links.forEach(function (item) {
          var a = document.createElement("a");
          a.className = "cid-btn cid-btn-link";
          a.href = item[1];
          a.textContent = item[0];
          controlsEl.appendChild(a);
        });

        var rst = document.createElement("button");
        rst.type = "button";
        rst.className = "cid-btn cid-btn-reset";
        rst.setAttribute("data-cid-reset", "true");
        rst.textContent = "Reset";
        rst.addEventListener("click", function () { set(INITIAL, true); });
        controlsEl.appendChild(rst);

        if (prevFocus >= 0 && controlsEl.children[prevFocus]) {
          controlsEl.children[prevFocus].focus({ preventScroll: true });
        }
      }

      if (info.slide && controlsEl) {
        var rEl = controlsEl.querySelector('input[type="range"]');
        var oEl = controlsEl.querySelector("output");
        if (oEl) oEl.textContent = info.unit;
        if (rEl) {
          rEl.disabled = (SLUG === "speculum" && state > 100);
          rEl.value = String(min(state, info.slide[2]));
          rEl.setAttribute("aria-valuetext", info.unit);
        }
      }

      hostEl.dispatchEvent(new CustomEvent("catena:identity-state", {
        bubbles: true,
        detail: { slug: SLUG, state: state, reply: info.txt }
      }));
    }

    function set(nextV, rebuildControls) {
      var old = state;
      if (old === nextV && !rebuildControls) return;
      state = nextV;
      render(rebuildControls !== false);
    }

    function ratio(ev) {
      var rect = stageEl.getBoundingClientRect();
      if (!rect.width) return 0.5;
      return max(0, min(1, (ev.clientX - rect.left) / rect.width));
    }

    function place(ev) {
      var t = ratio(ev);
      if (SLUG === "fari") t = (t * 800 - 126) / 548;
      if (SLUG === "conspectus") t = (t * 800 - 196) / 410;
      var val = round(max(0, min(1, t)) * (SLUG === "instantia" ? 119 : 100));
      if (SLUG === "speculum") val = max(4, min(96, val));
      set(val, false);
    }

    if (IS_SLIDER || IS_HOLD) {
      stageEl.addEventListener("pointerdown", function (ev) {
        if (ev.button !== 0) return;
        dragId = ev.pointerId;
        if (stageEl.setPointerCapture) stageEl.setPointerCapture(dragId);
        if (IS_HOLD) {
          held = true;
          set(1, true);
        } else if (SLUG === "speculum" && state === 101) {
          set(48, true);
        } else {
          place(ev);
        }
      });
      stageEl.addEventListener("pointermove", function (ev) {
        if (ev.pointerId === dragId && IS_SLIDER) place(ev);
      });
      var release = function (ev) {
        if (ev.pointerId === dragId) {
          dragId = null;
          if (held) {
            held = false;
            set(0, true);
          }
        }
      };
      stageEl.addEventListener("pointerup", release);
      stageEl.addEventListener("pointercancel", release);
      stageEl.addEventListener("lostpointercapture", release);
    } else {
      stageEl.addEventListener("click", function (ev) {
        var t = ratio(ev);
        var v = state;
        set(v ^ 1);
      });
    }

    render(true);
    return {
      getState: function () { return state; },
      setState: function (v) { set(v, true); },
      reset: function () { set(INITIAL, true); }
    };
  }

  var handlingClick = false;
  var TOGGLE_SEL = "[data-eco-theme-toggle], [data-theme-toggle], #theme-toggle";

  function resolveActivePolarity(el) {
    var world = el && el.matches && el.matches('[data-world="' + SLUG + '"]')
      ? el
      : (el && el.closest ? el.closest('[data-world="' + SLUG + '"]') : null);
    if (!world) return SIG_THEME;
    var mode = world.getAttribute("data-world-mode");
    if (mode === "native") return SIG_THEME;
    if (mode === "alt") return SIG_THEME === "dark" ? "light" : "dark";
    var explicit = world.getAttribute("data-theme");
    if (explicit === "dark" || explicit === "light") return explicit;
    var rootTheme = document.documentElement.getAttribute("data-theme");
    if (SIG_THEME === "dark" && rootTheme === "light") return "light";
    if (SIG_THEME === "light" && rootTheme === "dark" && document.documentElement.getAttribute("data-cid-user-theme") === "true") return "dark";
    return SIG_THEME;
  }

  function refreshDevices() {
    var nodes = document.querySelectorAll('[data-cid-device="' + SLUG + '"]');
    for (var j = 0; j < nodes.length; j++) {
      var pol = resolveActivePolarity(nodes[j]);
      nodes[j].innerHTML = renderDevice(pol === "dark" ? "#f2efe6" : "#16171c");
    }
  }

  function setWorldsMode(targetTheme) {
    var worlds = document.querySelectorAll('[data-world="' + SLUG + '"]');
    for (var j = 0; j < worlds.length; j++) {
      var nextMode = targetTheme === SIG_THEME ? "native" : "alt";
      worlds[j].setAttribute("data-world-mode", nextMode);
    }
    refreshDevices();
  }

  function boot() {
    var hosts = document.querySelectorAll('[data-cid-mount="' + SLUG + '"], #cid-' + SLUG + '-mount');
    for (var j = 0; j < hosts.length; j++) mount(hosts[j]);
    refreshDevices();
  }

  // Capture-phase delegation runs before ecosystem.js / comlink-ui.js / nexum site.js click
  // handlers, so html[data-theme] holds the pre-click theme; align all worlds with the target
  // polarity the user actually selected ("Light mode" -> light, "Dark mode" -> dark).
  document.addEventListener("click", function (ev) {
    var target = ev.target;
    if (!target || !target.closest) return;
    if (!target.closest(TOGGLE_SEL)) return;
    handlingClick = true;
    var cur = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
    var targetTheme = cur === "light" ? "dark" : "light";
    setWorldsMode(targetTheme);
    window.setTimeout(function () {
      document.documentElement.setAttribute("data-cid-user-theme", "true");
      handlingClick = false;
    }, 0);
  }, true);

  // Race-free D1 protection: ignore boot-time catena:theme-change regardless of script load
  // order; only follow catena:theme-change once the user has explicitly toggled the theme.
  document.addEventListener("catena:theme-change", function (ev) {
    if (handlingClick) return;
    if (document.documentElement.getAttribute("data-cid-user-theme") !== "true") return;
    var theme = ev && ev.detail && ev.detail.theme;
    if (theme === "dark" || theme === "light") {
      setWorldsMode(theme);
    } else {
      refreshDevices();
    }
  });

  window.CatenaIdentity = window.CatenaIdentity || {};
  window.CatenaIdentity[SLUG] = {
    slug: SLUG,
    name: NAME,
    initial: INITIAL,
    opposite: OPPOSITE,
    mount: mount,
    renderArt: renderArt,
    renderDevice: renderDevice,
    refreshDevices: refreshDevices
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
