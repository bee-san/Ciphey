// A menu that opens at a button: what else can be done with a chat, say. The browser closes it
// with Escape or a press beside it (the Popover API), and the arrow keys move in it.

import { h, icon, type IconName } from "./dom";

export interface MenuItem {
  label: string;
  icon: IconName;
  /** It removes something. */
  danger?: boolean;
  /** Its keys, as the reader presses them. */
  keys?: string;
  act: () => void;
}

const GAP = 4;
/** The button whose menu was open when the pointer went down on it: that press only closes it. */
let closing: HTMLElement | null = null;

/** Makes `button` open a menu with what `items` returns then. */
export function menuButton(button: HTMLElement, label: string, items: () => MenuItem[]): void {
  button.setAttribute("aria-haspopup", "menu");
  button.setAttribute("aria-expanded", "false");
  button.addEventListener("pointerdown", () => {
    closing = button.getAttribute("aria-expanded") === "true" ? button : null;
  });
  button.addEventListener("click", (e) => {
    // (a click made by a key has no pointer before it)
    if (e.detail > 0 && closing === button) return void (closing = null);
    open(button, label, items());
  });
}

function open(button: HTMLElement, label: string, items: readonly MenuItem[]): void {
  const menu = h("div", { class: "menu", popover: "auto", role: "menu", "aria-label": label });
  const close = () => {
    if (menu.isConnected) menu.hidePopover();
  };
  menu.append(
    ...items.map((item) =>
      h(
        "button",
        {
          type: "button",
          role: "menuitem",
          class: "menu__item",
          tabindex: -1,
          onclick: () => {
            // The focus goes back to the button first, so that what the item does can move it
            close();
            item.act();
          },
        },
        icon(item.icon, item.danger ? "danger" : undefined),
        h("span", {}, item.label),
        item.keys ? h("kbd", {}, item.keys) : null,
      ),
    ),
  );
  menu.addEventListener("keydown", (e) => {
    const all = [...menu.children] as HTMLElement[];
    const at = all.indexOf(document.activeElement as HTMLElement);
    const next = { ArrowDown: (at + 1) % all.length, ArrowUp: (at - 1 + all.length) % all.length, Home: 0, End: all.length - 1 }[e.key];
    if (e.key === "Tab") close();
    if (next === undefined) return;
    e.preventDefault();
    all[next]?.focus();
  });
  menu.addEventListener("toggle", (e) => {
    const opened = (e as ToggleEvent).newState === "open";
    button.setAttribute("aria-expanded", String(opened));
    if (!opened) menu.remove();
  });
  button.after(menu);
  menu.showPopover();
  place(menu, button);
  (menu.firstElementChild as HTMLElement | null)?.focus();
}

/** Puts a popover under a button, or over it where there's no room, and inside the window. */
export function place(popover: HTMLElement, button: HTMLElement): void {
  const at = button.getBoundingClientRect();
  const { offsetWidth: width, offsetHeight: height } = popover;
  const { clientWidth, clientHeight } = document.documentElement;
  const left = at.left + width > clientWidth - GAP ? at.right - width : at.left;
  const top = at.bottom + GAP + height > clientHeight - GAP && at.top - GAP - height > GAP ? at.top - GAP - height : at.bottom + GAP;
  popover.style.left = `${Math.max(GAP, Math.min(left, clientWidth - width - GAP))}px`;
  popover.style.top = `${Math.max(GAP, top)}px`;
}
