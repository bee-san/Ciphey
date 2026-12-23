// Download SVG and Copy SVG: the steps as a picture, made in the browser. They're over the
// steps and in the details dialog.

import { announce, button, copyButton, notify, saveFile } from "../shell/dom";

export interface PictureHost {
  /** Why there is no picture of what's on the page, or null if there is. */
  missing(): string | null;
  /** The name for its file. */
  name(): string;
  /** The SVG. It fails if it can't be drawn. */
  draw(): Promise<string>;
}

/** The two buttons; `look` is their class. */
export function pictureButtons(host: PictureHost, look = "button"): HTMLButtonElement[] {
  const download = button("Download SVG", "download", {
    class: look,
    "data-picture": "download",
    onclick: async () => {
      // The first picture waits for a worker to load
      if (download.ariaDisabled === "true") return;
      download.ariaDisabled = "true";
      const name = host.name();
      try {
        saveFile(name, await host.draw(), "image/svg+xml");
        announce("SVG downloaded");
      } catch {
        notify("Couldn’t draw the steps.");
      }
      download.ariaDisabled = null;
    },
  });
  const copy = copyButton("Copy SVG", () => host.draw(), { spoken: "SVG copied", icon: "picture" });
  copy.className = look;
  copy.dataset.picture = "copy";
  syncPictureButtons(host, [download, copy]);
  return [download, copy];
}

/** Turns the buttons on or off, with the reason as their tooltip. */
export function syncPictureButtons(host: PictureHost, buttons: Iterable<HTMLButtonElement> = document.querySelectorAll<HTMLButtonElement>("[data-picture]")): void {
  const missing = host.missing();
  for (const b of buttons) {
    b.disabled = missing !== null;
    if (missing === null) delete b.dataset.tip;
    else b.dataset.tip = missing;
  }
}
