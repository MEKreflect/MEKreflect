/* MEKreflect Studio - Keyboard-First Command Palette (Cmd+K / Ctrl+K)
 * Explicit local command registry only. Never parses or executes arbitrary user text.
 */

import { clearNode, el } from "./state.js";

export function createCommandPalette(commands, options = {}) {
  const overlay = document.getElementById("palette-overlay");
  const input = document.getElementById("palette-input");
  const listEl = document.getElementById("palette-list");
  const closeBtn = document.getElementById("palette-close");
  const openBtn = document.getElementById("btn-open-palette");
  const shortcutLabel = document.getElementById("palette-shortcut-label");

  if (!overlay || !input || !listEl) {
    return { open() {}, close() {} };
  }

  const isMac = typeof navigator !== "undefined" &&
    typeof navigator.platform === "string" &&
    navigator.platform.toLowerCase().includes("mac");
  if (shortcutLabel) {
    shortcutLabel.textContent = isMac ? "Cmd+K" : "Ctrl+K";
  }

  let isOpen = false;
  let activeIndex = 0;
  let filtered = commands.slice();
  let returnFocusEl = null;

  function renderList() {
    clearNode(listEl);
    if (filtered.length === 0) {
      listEl.appendChild(
        el("li", { className: "palette-item-desc", text: "No matching Studio commands." })
      );
      return;
    }
    if (activeIndex < 0) {
      activeIndex = 0;
    }
    if (activeIndex >= filtered.length) {
      activeIndex = filtered.length - 1;
    }

    for (let i = 0; i < filtered.length; i += 1) {
      const cmd = filtered[i];
      const isSelected = i === activeIndex;
      const btn = el(
        "button",
        {
          type: "button",
          className: isSelected ? "palette-item palette-active" : "palette-item",
          attrs: {
            role: "option",
            "aria-selected": isSelected ? "true" : "false",
            "data-command-id": cmd.id,
          },
          on: {
            click: () => activate(cmd),
            mouseenter: () => {
              activeIndex = i;
              renderList();
            },
          },
        },
        [
          el("div", { className: "stack-sm" }, [
            el("span", { text: cmd.title }),
            el("span", { className: "palette-item-desc", text: cmd.description }),
          ]),
          el("span", { className: "kbd", text: cmd.category }),
        ]
      );
      listEl.appendChild(el("li", {}, [btn]));
    }
  }

  function filterCommands(queryText) {
    const q = String(queryText || "").trim().toLowerCase();
    const visible = commands.filter((c) => typeof c.isVisible !== "function" || Boolean(c.isVisible()));
    if (!q) {
      filtered = visible.slice();
    } else {
      filtered = visible.filter(
        (c) =>
          c.title.toLowerCase().includes(q) ||
          c.description.toLowerCase().includes(q) ||
          c.category.toLowerCase().includes(q)
      );
    }
    activeIndex = 0;
    renderList();
  }

  function open() {
    if (isOpen) {
      return;
    }
    returnFocusEl = document.activeElement instanceof HTMLElement ? document.activeElement : openBtn;
    isOpen = true;
    overlay.classList.remove("hidden");
    input.value = "";
    filterCommands("");
    input.focus();
  }

  function close() {
    if (!isOpen) {
      return;
    }
    isOpen = false;
    overlay.classList.add("hidden");
    if (returnFocusEl && typeof returnFocusEl.focus === "function") {
      returnFocusEl.focus();
    }
    returnFocusEl = null;
  }

  function activate(cmd) {
    close();
    if (cmd && typeof cmd.run === "function") {
      cmd.run();
    }
  }

  input.addEventListener("input", () => {
    filterCommands(input.value);
  });

  input.addEventListener("keydown", (evt) => {
    if (evt.key === "ArrowDown") {
      evt.preventDefault();
      if (filtered.length > 0) {
        activeIndex = (activeIndex + 1) % filtered.length;
        renderList();
      }
    } else if (evt.key === "ArrowUp") {
      evt.preventDefault();
      if (filtered.length > 0) {
        activeIndex = (activeIndex - 1 + filtered.length) % filtered.length;
        renderList();
      }
    } else if (evt.key === "Enter") {
      evt.preventDefault();
      if (filtered[activeIndex]) {
        activate(filtered[activeIndex]);
      }
    } else if (evt.key === "Escape") {
      evt.preventDefault();
      close();
    }
  });

  if (closeBtn) {
    closeBtn.addEventListener("click", close);
  }
  if (openBtn) {
    openBtn.addEventListener("click", open);
  }
  overlay.addEventListener("click", (evt) => {
    if (evt.target === overlay) {
      close();
    }
  });

  document.addEventListener("keydown", (evt) => {
    if ((evt.metaKey || evt.ctrlKey) && evt.key.toLowerCase() === "k") {
      evt.preventDefault();
      if (isOpen) {
        close();
      } else {
        open();
      }
      return;
    }
    if (evt.key === "Escape" && isOpen) {
      evt.preventDefault();
      close();
      return;
    }
    if (
      !isOpen &&
      !evt.metaKey &&
      !evt.ctrlKey &&
      !evt.altKey &&
      typeof options.onShortcut === "function"
    ) {
      const tag = document.activeElement ? document.activeElement.tagName.toLowerCase() : "";
      if (tag !== "input" && tag !== "textarea" && tag !== "select") {
        options.onShortcut(evt);
      }
    }
  });

  return { open, close, isOpen: () => isOpen };
}
