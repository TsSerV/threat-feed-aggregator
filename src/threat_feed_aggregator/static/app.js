// Keys for a list of items or of CVEs: j and k move through it, o opens the one in focus.
// The page works the same without this file. It only moves the focus and clicks a link.
(() => {
  "use strict";

  const links = Array.from(document.querySelectorAll(".item-title a, .cve-title a"));
  if (links.length === 0) {
    return;
  }

  // The hint is hidden in the markup, so it is never shown when the keys do not work.
  const hint = document.getElementById("keys");
  if (hint) {
    hint.hidden = false;
  }

  const isTyping = (target) =>
    target instanceof HTMLElement &&
    (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName));

  document.addEventListener("keydown", (event) => {
    if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) {
      return;
    }
    if (isTyping(event.target)) {
      return;
    }
    const current = links.indexOf(document.activeElement);
    if (event.key === "j") {
      links[Math.min(current + 1, links.length - 1)].focus();
    } else if (event.key === "k") {
      links[Math.max(current - 1, 0)].focus();
    } else if (event.key === "o" && current !== -1) {
      links[current].click();
    } else {
      return;
    }
    event.preventDefault();
  });
})();
