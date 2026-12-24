// The sidebar: the chats in this browser, to open, find, pin, rename and delete. On a narrow
// window it's a drawer.

import { printable, byId, h, icon } from "../shell/dom";
import { menuButton } from "../shell/menu";
import { type Chat, CHATS_KEY, type Chats, grouped, titleOf } from "./chats";

const time = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });
const date = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short" });

export interface ChatActions {
  open: (chat: Chat) => void;
  rename: (chat: Chat, name: string | null) => void;
  pin: (chat: Chat) => void;
  export: (chat: Chat) => void;
  remove: (chat: Chat) => void;
}

export class ChatsView {
  private readonly query = byId<HTMLInputElement>("find");
  private readonly box = byId("chats-list");
  private readonly sidebar = byId("sidebar");
  private readonly toggle = byId("open-chats");
  private readonly rest = byId("stage");
  /** The chat whose name is being changed. */
  private naming: string | null = null;
  private current: string | null = null;

  constructor(
    private readonly chats: Chats,
    private readonly actions: ChatActions,
  ) {
    this.query.addEventListener("input", () => this.draw());
    // Another tab changed them
    window.addEventListener("storage", (e) => {
      if (e.key !== CHATS_KEY && e.key !== null) return;
      this.chats.refresh();
      this.draw();
    });
    this.toggle.addEventListener("click", () => this.drawer(true));
    byId("close-chats").addEventListener("click", () => this.drawer(false));
    byId("chats-backdrop").addEventListener("click", () => this.drawer(false));
    // A window that got wider has the sidebar beside the chat
    window.matchMedia("(max-width: 760px)").addEventListener("change", () => this.drawer(false, false));
  }

  get isOpen(): boolean {
    return this.sidebar.classList.contains("is-open");
  }

  /** Opens or closes the drawer. What is behind it can't be reached meanwhile. */
  drawer(open: boolean, focus = true): void {
    if (open === this.isOpen) return;
    this.sidebar.classList.toggle("is-open", open);
    byId("chats-backdrop").hidden = !open;
    this.toggle.setAttribute("aria-expanded", String(open));
    this.rest.inert = open;
    if (focus) (open ? byId("close-chats") : this.toggle).focus();
  }

  /** Marks the chat on the page. */
  mark(id: string | null): void {
    this.current = id;
    this.draw();
  }

  /** Puts a field in place of a chat's name. */
  startNaming(chat: Chat): void {
    this.naming = chat.id;
    this.draw();
    const field = this.box.querySelector<HTMLInputElement>(".chats__name");
    field?.focus();
    field?.select();
  }

  draw(): void {
    const { list } = this.chats;
    byId("chats-find").hidden = list.length === 0;
    if (!list.length) this.query.value = "";
    const groups = grouped(list, new Date(), this.query.value);
    this.box.replaceChildren(...groups.map(({ label, chats }) => h("section", { "aria-label": label }, h("h2", {}, label), h("ul", {}, ...chats.map((c) => this.row(c))))));
    if (!groups.length) this.box.append(h("p", { class: "muted" }, list.length ? "No matches." : "Chats are listed here, and kept in this browser only."));
  }

  private row(chat: Chat): HTMLElement {
    if (chat.id === this.naming) return h("li", { class: "history__item" }, this.nameField(chat));
    const { actions } = this;
    const name = printable(titleOf(chat));
    const at = new Date(chat.time);
    const today = at.toDateString() === new Date().toDateString();
    const more = h("button", { type: "button", class: "icon-button history__remove", "aria-label": `More for ${name}`, "data-tip": "More", "data-tip-at": "left" }, icon("more"));
    menuButton(more, name, () => [
      { label: chat.pinned ? "Unpin" : "Pin", icon: "pin", act: () => actions.pin(chat) },
      { label: "Rename…", icon: "edit", act: () => this.startNaming(chat) },
      { label: "Export as Markdown", icon: "download", act: () => actions.export(chat) },
      { label: "Delete", icon: "trash", danger: true, act: () => actions.remove(chat) },
    ]);
    return h(
      "li",
      { class: "history__item", "data-chat": chat.id },
      h(
        "button",
        {
          type: "button",
          class: "history__open",
          "aria-current": chat.id === this.current ? "true" : null,
          onclick: () => {
            this.drawer(false, false);
            actions.open(chat);
          },
        },
        h("span", { class: "history__title" }, name),
        h("span", { class: "history__meta" }, h("time", { datetime: at.toISOString(), title: at.toLocaleString() }, (today ? time : date).format(at))),
      ),
      more,
    );
  }

  private nameField(chat: Chat): HTMLElement {
    const field = h("input", { type: "text", class: "chats__name", "aria-label": "Name of the chat", maxlength: 200, autocomplete: "off" });
    field.value = titleOf(chat);
    const was = field.value;
    let done = false;
    const end = (keep: boolean) => {
      if (done) return;
      done = true;
      this.naming = null;
      const typed = field.value.trim();
      // Without one, it has its first message's again
      if (keep && typed !== was) this.actions.rename(chat, typed || null);
      this.draw();
      [...this.box.querySelectorAll<HTMLElement>("[data-chat]")].find((el) => el.dataset.chat === chat.id)?.querySelector<HTMLElement>(".history__open")?.focus();
    };
    field.addEventListener("keydown", (e) => {
      if (e.isComposing || (e.key !== "Enter" && e.key !== "Escape")) return;
      e.preventDefault();
      e.stopPropagation();
      end(e.key === "Enter");
    });
    field.addEventListener("blur", () => end(true));
    return field;
  }
}
