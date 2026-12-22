/* Catena engineering plates. Source: github.com/WillBeebe/catena/tree/main/site */
(function () {
  "use strict";

  var SITE_THEME_KEY = "catena.siteTheme.v1";
  var BP_THEME_KEY = "catena.bpTheme.v1";

  var BP_THEMES = [
    { id: "cyanotype", label: "Cyanotype", subtitle: "1954 Prussian Blue" },
    { id: "vellum", label: "Vellum", subtitle: "Diazo Whiteprint" },
    { id: "mechanics", label: "Mechanics", subtitle: "1962 Cutaway Plate" },
    { id: "slate-cad", label: "Slate CAD", subtitle: "Midnight Obsidian" }
  ];

  // Serve each site independently. Navigation to sibling sites always uses the public origin.
  var PROJECTS = [
    ['00', 'Catena', 'Architecture', 'https://catena.fyi/', 'https://catena.fyi/engineering.html', 'catena.fyi'],
    ['04', 'Nectere', 'Runtime', 'https://nectere.fyi/', 'https://nectere.fyi/engineering.html', 'nectere.fyi'],
    ['05', 'Cogitamus', 'Cognition', 'https://cogitamus.fyi/', 'https://cogitamus.fyi/engineering.html', 'cogitamus.fyi'],
    ['03', 'Fari', 'Grammar', 'https://fari.fyi/', 'https://fari.fyi/engineering.html', 'fari.fyi'],
    ['01', 'Comlink', 'Transport', 'https://comlink.fyi/', 'https://comlink.fyi/engineering.html', 'comlink.fyi'],
    ['02', 'Nexum', 'Agreements', 'https://nexum.fyi/', 'https://nexum.fyi/engineering.html', 'nexum.fyi'],
    ['06', 'Memoria', 'Memory', 'https://fari.fyi/memoria/', 'https://fari.fyi/memoria/engineering.html', 'fari.fyi/memoria'],
    ['07', 'Eventum', 'Orchestration', 'https://eventum.fyi/', 'https://eventum.fyi/engineering.html', 'eventum.fyi']
  ].map(function (entry) {
    var id = entry[1].toLowerCase();
    var isSelf = id === document.body.dataset.project;
    var home = isSelf ? './index.html' : entry[3];
    var eng = entry[4] ? (isSelf ? './engineering.html' : entry[4]) : '';
    return { id: id, num: entry[0], name: entry[1], dot: 'eco-dot-' + id,
      home: home, engineering: eng, domain: entry[5], version: entry[2] };
  });

  function safeGet(key, fallback) {
    try {
      var val = window.localStorage.getItem(key);
      return val !== null ? val : fallback;
    } catch (_err) {
      return fallback;
    }
  }

  function safeSet(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch (_err) {
      /* file:// or private browsing may block localStorage; fail open */
    }
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function findProject(id) {
    for (var i = 0; i < PROJECTS.length; i++) {
      if (PROJECTS[i].id === id) return PROJECTS[i];
    }
    return PROJECTS[0]; /* catena */
  }

  /* ── Theme Management (Site Dark/Light + Global Blueprint Theme) ── */
  function setSiteTheme(theme) {
    var next = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    safeSet(SITE_THEME_KEY, next);

    var toggle = document.querySelector("[data-eco-theme-toggle]");
    if (toggle) {
      toggle.setAttribute("aria-pressed", String(next === "light"));
      toggle.textContent = next === "light" ? "Dark mode" : "Light mode";
    }
    document.dispatchEvent(new CustomEvent("catena:theme-change", { detail: { theme: next } }));
  }

  function validBpTheme(theme) {
    for (var i = 0; i < BP_THEMES.length; i++) {
      if (BP_THEMES[i].id === theme) return theme;
    }
    return "cyanotype";
  }

  function syncSheetToolbarButtons(sheet, theme) {
    var btns = sheet.querySelectorAll("[data-bp-theme-btn]");
    for (var i = 0; i < btns.length; i++) {
      var active = btns[i].getAttribute("data-bp-theme-btn") === theme;
      btns[i].setAttribute("aria-pressed", String(active));
      btns[i].classList.toggle("is-active", active);
    }
  }

  function setBlueprintTheme(theme, options) {
    var opts = options || {};
    var next = validBpTheme(theme);

    if (opts.sheet) {
      opts.sheet.setAttribute("data-bp-theme", next);
      syncSheetToolbarButtons(opts.sheet, next);
      return next;
    }

    document.documentElement.setAttribute("data-bp-theme", next);
    safeSet(BP_THEME_KEY, next);

    var selects = document.querySelectorAll("[data-eco-bp-select]");
    for (var s = 0; s < selects.length; s++) {
      selects[s].value = next;
    }

    var sheets = document.querySelectorAll(".bp-sheet:not([data-bp-locked='true'])");
    for (var i = 0; i < sheets.length; i++) {
      sheets[i].setAttribute("data-bp-theme", next);
      syncSheetToolbarButtons(sheets[i], next);
    }

    document.dispatchEvent(new CustomEvent("catena:bp-theme-change", { detail: { theme: next } }));
    return next;
  }

  /* ── Unified Header & Footer Injection ── */
  function buildHeader(container) {
    var projectId = document.body.dataset.project || "catena";
    var pageId = (document.body && document.body.dataset.page) || "home";
    var project = findProject(projectId);

    var customSubnav = container.querySelector("[data-page-nav]");
    var customSubnavHtml = customSubnav ? customSubnav.innerHTML : "";

    var railHtml = PROJECTS.map(function (p) {
      var isCurrent = p.id === projectId;
      return (
        '<a class="eco-rail-link' + (isCurrent ? " is-active" : "") + '"' +
        (isCurrent ? ' aria-current="page"' : "") +
        ' href="' + escapeHtml(p.home) + '">' +
        '<span class="eco-dot ' + p.dot + '" aria-hidden="true"></span>' +
        '<span>' + escapeHtml(p.name) + '</span>' +
        '</a>'
      );
    }).join("");

    var bpOptionsHtml = BP_THEMES.map(function (t) {
      return '<option value="' + t.id + '">' + escapeHtml(t.label) + '</option>';
    }).join("");

    var defaultSubLinks = [];
    if (project.home && project.engineering) {
      defaultSubLinks.push(
        '<a href="' + escapeHtml(project.home) + '"' +
        (pageId === "home" ? ' aria-current="page" class="is-active"' : "") +
        '>Overview</a>'
      );
      defaultSubLinks.push(
        '<a href="' + escapeHtml(project.engineering) + '"' +
        (pageId === "engineering" ? ' aria-current="page" class="is-active"' : "") +
        '>Engineering Blueprints</a>'
      );
    }

    var subbarHtml = "";
    if (defaultSubLinks.length || customSubnavHtml) {
      subbarHtml =
        '<div class="eco-subbar"><div class="eco-subbar-in">' +
        '<nav class="eco-subnav" aria-label="Page sections">' +
        defaultSubLinks.join("") +
        customSubnavHtml +
        '</nav>' +
        '<span class="mono" style="font-size:11px;color:var(--fg-mute);white-space:nowrap;">' +
        escapeHtml(project.domain) +
        '</span>' +
        '</div></div>';
    }

    container.classList.add("eco-header");
    container.innerHTML =
      '<div class="eco-hd-top">' +
        '<a class="eco-brand" href="' + escapeHtml(project.home) + '">' +
          '<span class="eco-layer-num">' + escapeHtml(project.num) + '</span>' +
          '<span>' + escapeHtml(project.name) + '</span>' +
          '<span class="eco-brand-ver hide-sm">' + escapeHtml(project.version) + '</span>' +
        '</a>' +
        '<nav class="eco-rail" aria-label="Catena distributed cognitive architecture">' + railHtml + '</nav>' +
        '<div class="eco-actions">' +
          '<label class="sr-only" for="eco-bp-global-select">Blueprint theme</label>' +
          '<select id="eco-bp-global-select" class="eco-bp-select" data-eco-bp-select title="Drawing style">' +
            bpOptionsHtml +
          '</select>' +
          '<button type="button" class="eco-ctrl-btn" data-eco-theme-toggle aria-pressed="false">Light mode</button>' +
          '<a class="eco-ctrl-btn is-primary hide-sm" href="https://github.com/WillBeebe/' + project.id + '">GitHub</a>' +
        '</div>' +
      '</div>' +
      subbarHtml;

    var themeBtn = container.querySelector("[data-eco-theme-toggle]");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        var cur = document.documentElement.getAttribute("data-theme") || "dark";
        setSiteTheme(cur === "light" ? "dark" : "light");
      });
    }

    var bpSel = container.querySelector("[data-eco-bp-select]");
    if (bpSel) {
      bpSel.addEventListener("change", function () {
        setBlueprintTheme(bpSel.value);
      });
    }

  }

  function buildFooter(container) {
    var project = findProject(document.body.dataset.project);
    var engLinks = PROJECTS.filter(function (p) { return Boolean(p.engineering); }).map(function (p) {
      return '<a href="' + p.engineering + '">' + p.name + '</a>';
    });
    container.classList.add('eco-footer');
    container.innerHTML = '<div class="eco-ft-in"><div class="eco-ft-row">' +
      '<nav class="eco-ft-links" aria-label="Engineering pages"><strong>Engineering</strong>' + engLinks.join('') + '</nav>' +
      '<div class="eco-ft-links"><a href="https://catena.fyi/atlas.html">Atlas</a>' +
      '<a href="https://catena.fyi/#collection">Collection</a>' +
      '<a href="https://github.com/WillBeebe/' + project.id + '">Source on GitHub</a></div></div>' +
      '<p class="eco-ft-disclaimer">Catena distributed cognitive architecture · Experimental software. The cryptography has not been independently audited.</p></div>';
  }

  function copyText(text, btn) {
    var orig = btn ? btn.textContent : "";
    function done() {
      if (!btn) return;
      btn.textContent = "Copied";
      window.setTimeout(function () {
        btn.textContent = orig;
      }, 1500);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () {
        fallbackCopy(text);
        done();
      });
    } else {
      fallbackCopy(text);
      done();
    }
  }

  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
    } catch (_err) {
      /* ignore */
    }
    document.body.removeChild(ta);
  }

  /* ── Interactive Blueprint Drafting-Board Controller ── */
  function initBlueprintSheets(scope) {
    var rootEl = scope || document;
    var sheets = rootEl.querySelectorAll(".bp-sheet");
    var savedTheme = validBpTheme(document.documentElement.dataset.bpTheme);

    for (var i = 0; i < sheets.length; i++) {
      initSingleBlueprint(sheets[i], savedTheme);
    }
  }

  function initSingleBlueprint(sheet, defaultTheme) {
    if (sheet.dataset.bpInit === "true") return;
    sheet.dataset.bpInit = "true";

    // Use native SVG presentation attributes so the label stays centered at any zoom.
    sheet.querySelectorAll('.bp-callout-pin text').forEach(function (label) {
      label.setAttribute('dominant-baseline', 'central');
      label.setAttribute('text-anchor', 'middle');
    });
    var locked = sheet.dataset.bpLocked === "true";
    var initialTheme = locked
      ? validBpTheme(sheet.getAttribute("data-bp-theme") || "cyanotype")
      : validBpTheme(defaultTheme || sheet.getAttribute("data-bp-theme") || "cyanotype");
    sheet.setAttribute("data-bp-theme", initialTheme);

    /* Auto-populate theme switcher buttons if container has [data-bp-theme-controls] */
    var themeSlot = sheet.querySelector("[data-bp-theme-controls]");
    if (themeSlot && !themeSlot.children.length) {
      themeSlot.innerHTML = BP_THEMES.map(function (t) {
        return (
          '<button type="button" class="bp-btn" data-bp-theme-btn="' + t.id + '"' +
          ' aria-pressed="' + String(t.id === initialTheme) + '" title="' + escapeHtml(t.subtitle) + '">' +
          '<span class="bp-swatch bp-swatch-' + t.id + '" aria-hidden="true"></span>' +
          '<span>' + escapeHtml(t.label) + '</span>' +
          '</button>'
        );
      }).join("");
    }
    syncSheetToolbarButtons(sheet, initialTheme);

    var themeBtns = sheet.querySelectorAll("[data-bp-theme-btn]");
    for (var b = 0; b < themeBtns.length; b++) {
      themeBtns[b].addEventListener("click", function (ev) {
        var chosen = ev.currentTarget.getAttribute("data-bp-theme-btn");
        if (locked) {
          setBlueprintTheme(chosen, { sheet: sheet });
        } else {
          setBlueprintTheme(chosen);
        }
      });
    }

    /* Zoom, Grid & Expand Controls */
    var stage = sheet.querySelector(".bp-stage");
    var zoomReadout = sheet.querySelector("[data-bp-zoom-readout]");
    var zoom = 1;

    function applyZoom(nextZoom) {
      zoom = Math.max(0.75, Math.min(2.25, Math.round(nextZoom * 100) / 100));
      if (stage) {
        stage.style.width = (zoom * 100) + "%";
        stage.style.minWidth = (zoom * 840) + "px";
      }
      if (zoomReadout) {
        zoomReadout.textContent = Math.round(zoom * 100) + "%";
      }
    }

    var zoomIn = sheet.querySelector("[data-bp-zoom='in']");
    var zoomOut = sheet.querySelector("[data-bp-zoom='out']");
    var zoomReset = sheet.querySelector("[data-bp-zoom='reset']");
    if (zoomIn) zoomIn.addEventListener("click", function () { applyZoom(zoom + 0.25); });
    if (zoomOut) zoomOut.addEventListener("click", function () { applyZoom(zoom - 0.25); });
    if (zoomReset) zoomReset.addEventListener("click", function () { applyZoom(1); });

    var gridBtn = sheet.querySelector("[data-bp-grid-toggle]");
    if (gridBtn) {
      gridBtn.addEventListener("click", function () {
        var off = sheet.classList.toggle("bp-grid-off");
        gridBtn.setAttribute("aria-pressed", String(!off));
      });
    }

    var expandBtn = sheet.querySelector("[data-bp-expand]");
    if (expandBtn) {
      expandBtn.addEventListener("click", function () {
        var expanded = sheet.classList.toggle("is-expanded");
        expandBtn.setAttribute("aria-pressed", String(expanded));
        expandBtn.textContent = expanded ? "Close" : "Expand";
      });
    }

    if (sheet.querySelector('.bp-flow') && gridBtn) {
      var motion = document.createElement('button');
      motion.type = 'button';
      motion.className = 'bp-btn';
      function toggleMotion(paused) {
        sheet.classList.toggle('bp-paused', paused);
        sheet.classList.toggle('bp-playing', !paused);
        motion.textContent = paused ? 'Play flow' : 'Pause flow';
      }
      toggleMotion(window.matchMedia('(prefers-reduced-motion: reduce)').matches);
      motion.addEventListener('click', function () { toggleMotion(!sheet.classList.contains('bp-paused')); });
      gridBtn.after(motion);
    }

    /* Layer Filter Buttons */
    var filterBtns = sheet.querySelectorAll("[data-bp-filter]");
    for (var f = 0; f < filterBtns.length; f++) {
      filterBtns[f].addEventListener("click", function (ev) {
        var layer = ev.currentTarget.getAttribute("data-bp-filter");
        if (layer === "all") {
          sheet.removeAttribute("data-bp-active-layer");
        } else {
          sheet.setAttribute("data-bp-active-layer", layer);
        }
        for (var k = 0; k < filterBtns.length; k++) {
          var isOn = filterBtns[k].getAttribute("data-bp-filter") === layer;
          filterBtns[k].setAttribute("aria-pressed", String(isOn));
          filterBtns[k].classList.toggle("is-active", isOn);
        }
      });
    }

    /* Interactive SVG Callouts */
    var callouts = sheet.querySelectorAll("[data-callout]");
    var panel = sheet.querySelector(".bp-callout-panel");
    function activateCallout(el) {
      for (var c = 0; c < callouts.length; c++) {
        callouts[c].classList.toggle("is-active", callouts[c] === el);
        callouts[c].setAttribute("aria-pressed", String(callouts[c] === el));
      }
      if (!panel || !el) return;
      var idxEl = panel.querySelector("[data-callout-out='index']");
      var titleEl = panel.querySelector("[data-callout-out='title']");
      var bodyEl = panel.querySelector("[data-callout-out='body']");
      var citeEl = panel.querySelector("[data-callout-out='cite']");
      var badgeEl = panel.querySelector("[data-callout-out='badge']");

      if (idxEl) idxEl.textContent = el.getAttribute("data-callout") || "01";
      if (titleEl) titleEl.textContent = el.getAttribute("data-callout-title") || "Component";
      if (bodyEl) bodyEl.textContent = el.getAttribute("data-callout-body") || "";
      if (citeEl) {
        var cite = el.getAttribute("data-callout-cite") || "";
        citeEl.textContent = cite;
        citeEl.hidden = !cite;
      }
      if (badgeEl) {
        var badge = el.getAttribute("data-callout-badge") || "";
        badgeEl.textContent = badge;
        badgeEl.hidden = !badge;
      }
    }

    for (var c = 0; c < callouts.length; c++) {
      (function (el) {
        if (el.dataset.calloutTitle) el.setAttribute("aria-label", el.dataset.calloutTitle);
        if (!el.hasAttribute("tabindex")) el.setAttribute("tabindex", "0");
        if (!el.hasAttribute("role")) el.setAttribute("role", "button");
        el.addEventListener("click", function () { activateCallout(el); });
        el.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            activateCallout(el);
          }
        });
      })(callouts[c]);
    }
    if (callouts.length) {
      activateCallout(callouts[0]);
    }
  }

  /* ── Shared Tabs & Code-Copy Helpers ── */
  function initTabsAndCopy() {
    var groups = document.querySelectorAll("[data-tab-group]");
    for (var g = 0; g < groups.length; g++) {
      (function (group) {
        var btns = group.querySelectorAll("[data-tab]");
        var panels = group.querySelectorAll("[data-tab-panel]");
        function select(id) {
          for (var i = 0; i < btns.length; i++) {
            var active = btns[i].getAttribute("data-tab") === id;
            btns[i].setAttribute("aria-selected", String(active));
            btns[i].classList.toggle("is-active", active);
          }
          for (var j = 0; j < panels.length; j++) {
            panels[j].hidden = panels[j].getAttribute("data-tab-panel") !== id;
          }
        }
        for (var b = 0; b < btns.length; b++) {
          btns[b].addEventListener("click", function (ev) {
            select(ev.currentTarget.getAttribute("data-tab"));
          });
        }
      })(groups[g]);
    }

    var copyBtns = document.querySelectorAll("[data-copy-target], .code-copy");
    for (var c = 0; c < copyBtns.length; c++) {
      copyBtns[c].addEventListener("click", function (ev) {
        var btn = ev.currentTarget;
        var targetId = btn.getAttribute("data-copy-target");
        var el = targetId ? document.getElementById(targetId) : btn.closest(".code-block").querySelector("pre");
        if (el) copyText(el.textContent, btn);
      });
    }
  }

  /* ── Escape Key Closes Expanded Blueprint Sheet ── */
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Escape") return;
    var expanded = document.querySelectorAll(".bp-sheet.is-expanded");
    for (var i = 0; i < expanded.length; i++) {
      expanded[i].classList.remove("is-expanded");
      var btn = expanded[i].querySelector("[data-bp-expand]");
      if (btn) {
        btn.setAttribute("aria-pressed", "false");
        btn.textContent = "Expand";
        btn.focus();
      }
    }
  });

  /* ── Boot ── */
  function boot() {
    var header = document.querySelector("[data-catena-shell='header']");
    if (header) buildHeader(header);

    var footer = document.querySelector("[data-catena-shell='footer']");
    if (footer) buildFooter(footer);

    var initialSite = safeGet(SITE_THEME_KEY, document.documentElement.getAttribute("data-theme") || "dark");
    setSiteTheme(initialSite);
    if (header && window.ResizeObserver) {
      new ResizeObserver(function () {
        document.documentElement.style.scrollPaddingTop = (header.offsetHeight + 12) + 'px';
      }).observe(header);
    }

    var urlBp = "";
    try {
      var params = new URLSearchParams(window.location.search || "");
      urlBp = params.get("bp") || "";
    } catch (_err) {
      urlBp = "";
    }
    var initialBp = validBpTheme(urlBp || safeGet(BP_THEME_KEY, document.documentElement.getAttribute("data-bp-theme") || "cyanotype"));
    setBlueprintTheme(initialBp);

    initBlueprintSheets(document);
    initTabsAndCopy();
  }

  window.CatenaEcosystem = {
    BP_THEMES: BP_THEMES,
    PROJECTS: PROJECTS,
    setSiteTheme: setSiteTheme,
    setBlueprintTheme: setBlueprintTheme,
    initBlueprintSheets: initBlueprintSheets
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
