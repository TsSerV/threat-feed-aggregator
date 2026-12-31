// For a list of items or of CVEs: keys to move through it and to reach the search, and the
// buttons of an item without reading the page anew. The page works the same without this
// file. It moves the focus, clicks what is on the page, and sends the forms of the page in
// the background.
(() => {
  "use strict";

  // What the reader marks

  const OTHER = { read: "unread", unread: "read", bookmark: "unbookmark", unbookmark: "bookmark" };

  // Turn a button into the one for its other state, and show the new state on its row.
  const swap = (form) => {
    const row = form.closest(".item");
    const button = form.querySelector("button");
    const address = new URL(form.action);
    const parts = address.pathname.split("/");
    const change = parts.pop();
    address.pathname = [...parts, OTHER[change]].join("/");
    form.action = address.href;

    const label = button.dataset.other;
    button.dataset.other = button.textContent;
    button.textContent = label;
    button.setAttribute("aria-label", `${label}: ${row.querySelector(".item-title").textContent}`);

    if (change === "bookmark" || change === "unbookmark") {
      row.classList.toggle("bookmarked", change === "bookmark");
      return;
    }
    row.classList.toggle("read", change === "read");
    const unread = document.getElementById("unread");
    if (unread) {
      const count = Number(unread.textContent) + (change === "read" ? -1 : 1);
      unread.textContent = String(Math.max(count, 0));
    }
  };

  const send = async (form) => {
    // A change that is on its way is not sent twice. The button is not disabled meanwhile:
    // a browser takes the focus from a disabled button and does not give it back, and the
    // reader who pressed it with the keyboard would be at the top of the page.
    if (form.classList.contains("sending")) {
      return;
    }
    form.classList.add("sending");
    try {
      // The server answers a change with the way back to the page. It is not followed: that
      // it came says that the change is made.
      const answer = await fetch(form.action, { method: "POST", redirect: "manual" });
      if (answer.type !== "opaqueredirect") {
        throw new Error("not done");
      }
    } catch {
      // Whatever went wrong, the browser sends the form itself and shows what comes back.
      form.submit();
      return;
    }
    form.classList.remove("sending");
    swap(form);
  };

  document.addEventListener("submit", (event) => {
    if (event.target instanceof HTMLFormElement && event.target.closest(".state")) {
      event.preventDefault();
      send(event.target);
    }
  });

  // An article that is opened from the page is read.
  document.addEventListener("click", (event) => {
    const link = event.target instanceof Element && event.target.closest(".item-title a");
    const row = link && link.closest(".item");
    if (row && !row.classList.contains("read")) {
      send(row.querySelector(".mark-read"));
    }
  });

  // Keys

  const links = Array.from(document.querySelectorAll(".item-title a, .cve-title a"));
  // The search field of the Feed view. One key leads to it, with or without a list.
  const search = document.getElementById("q");
  if (links.length === 0 && !search) {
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

  // The button of the item in focus, for a key that marks. A CVE in a list has none.
  const mark = (link, kind) => {
    const row = link.closest(".item");
    return row && row.querySelector(`.${kind}`);
  };

  document.addEventListener("keydown", (event) => {
    if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) {
      return;
    }
    if (isTyping(event.target)) {
      return;
    }
    const current = links.indexOf(document.activeElement);
    if (event.key === "/" && search) {
      search.focus();
      search.select();
    } else if (event.key === "j" && links.length > 0) {
      links[Math.min(current + 1, links.length - 1)].focus();
    } else if (event.key === "k" && links.length > 0) {
      links[Math.max(current - 1, 0)].focus();
    } else if (event.key === "o" && current !== -1) {
      links[current].click();
    } else if ((event.key === "m" || event.key === "b") && current !== -1) {
      const form = mark(links[current], event.key === "m" ? "mark-read" : "mark-bookmark");
      if (!form) {
        return;
      }
      form.requestSubmit();
    } else {
      return;
    }
    event.preventDefault();
  });
})();
