/* Shared page behaviour for the Catena family. No dependencies, storage, or network calls. */
(function () {
  "use strict";
  var doc = document;

  /* A numbered part in a drawing is a plain link to its note further down the page.
     With this script, pointing at it also shows the note beside the drawing. */
  var pop = null;
  function hide() {
    if (pop) { pop.remove(); pop = null; }
  }
  function show(link) {
    var item = doc.getElementById(link.getAttribute("href").slice(1));
    hide();
    if (!item) return;
    pop = doc.createElement("div");
    pop.className = "pop";
    pop.setAttribute("role", "tooltip");
    Array.prototype.forEach.call(item.children, function (node) { pop.appendChild(node.cloneNode(true)); });
    doc.body.appendChild(pop);
    var at = link.getBoundingClientRect(), box = pop.getBoundingClientRect();
    var x = at.left + at.width / 2 - box.width / 2;
    var y = at.top - box.height - 14;
    if (y < 12) y = Math.min(at.bottom + 14, window.innerHeight - box.height - 12);
    pop.style.left = Math.max(16, Math.min(x, window.innerWidth - box.width - 16)) + "px";
    pop.style.top = Math.max(12, y) + "px";
  }
  doc.querySelectorAll("svg a.no").forEach(function (link) {
    link.addEventListener("pointerenter", function (ev) { if (ev.pointerType !== "touch") show(link); });
    link.addEventListener("pointerleave", hide);
    link.addEventListener("focus", function () { if (link.matches(":focus-visible")) show(link); });
    link.addEventListener("blur", hide);
    link.addEventListener("click", hide);
  });
  doc.addEventListener("keydown", function (ev) { if (ev.key === "Escape") hide(); });
  window.addEventListener("scroll", hide, { passive: true });

  /* Copy buttons: data-copy holds the id of the text to copy. */
  doc.querySelectorAll("[data-copy]").forEach(function (button) {
    var label = button.textContent;
    button.addEventListener("click", function () {
      var source = doc.getElementById(button.getAttribute("data-copy"));
      var text = "value" in source ? source.value : source.textContent;
      function done(message) {
        button.textContent = message;
        window.setTimeout(function () { button.textContent = label; }, 1800);
      }
      if (!navigator.clipboard) { done("Select the text to copy"); return; }
      navigator.clipboard.writeText(text.trim()).then(
        function () { done("Copied"); },
        function () { done("Select the text to copy"); }
      );
    });
  });

  /* A drawing that is wider than its column can be scrolled from the keyboard. */
  function reach() {
    doc.querySelectorAll(".pan").forEach(function (pan) {
      if (pan.scrollWidth > pan.clientWidth + 2) {
        pan.tabIndex = 0;
        pan.setAttribute("role", "region");
        pan.setAttribute("aria-label", "Drawing, scrolls sideways");
      } else {
        pan.removeAttribute("tabindex");
        pan.removeAttribute("role");
        pan.removeAttribute("aria-label");
      }
    });
  }
  reach();
  window.addEventListener("resize", reach);
})();
