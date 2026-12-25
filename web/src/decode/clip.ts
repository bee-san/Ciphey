// The first visit's clip under the box: 14 silent seconds that show what the page is for. It goes
// with the rest of the introduction once there is a history (app.css), and for good once it's hidden
// (localStorage, on this device only; public/theme.js applies that before the first paint).
//
// It never holds up the page: its picture comes after the page has loaded, and the clip itself
// once Ciphey is ready and the clip is in view.

import { forget, save } from "../lib/store";
import { announce, byId, icon, notify } from "../shell/dom";

const KEY = "ciphey-first-visit-clip";

export class Clip {
  private readonly video = byId<HTMLVideoElement>("clip-video");
  private readonly toggle = byId<HTMLButtonElement>("clip-toggle");
  private inView = false;
  /** Nothing moves on its own for who asked for less motion, or for less data. */
  private wanted = !matchMedia("(prefers-reduced-motion: reduce)").matches && !(navigator as Navigator & { connection?: { saveData?: boolean } }).connection?.saveData;

  constructor() {
    this.toggle.addEventListener("click", () => {
      this.wanted = this.video.paused;
      // Whoever presses Play sees it, also before Ciphey has loaded
      this.inView = true;
      this.sync();
    });
    byId("clip-hide").addEventListener("click", () => this.hide());
    for (const type of ["play", "pause"]) this.video.addEventListener(type, () => this.label());
    this.label();
    if (document.readyState === "complete") this.picture();
    else window.addEventListener("load", () => this.picture(), { once: true });
  }

  /** Called once Ciphey has loaded: from now on the clip plays while it's in view. */
  start(): void {
    new IntersectionObserver(([entry]) => {
      this.inView = entry?.isIntersecting ?? false;
      // After a shared link the clip comes into view with New
      this.picture();
      this.sync();
    }, { threshold: 0.5 }).observe(this.video);
  }

  /** Whether it's on the page. It isn't after the first visit, or once it was hidden. */
  private shown(): boolean {
    return this.video.getClientRects().length > 0;
  }

  private picture(): void {
    if (!this.video.poster && this.shown()) this.video.poster = new URL("./clip/first-visit.webp", import.meta.url).href;
  }

  private sync(): void {
    if (!this.wanted || !this.inView || !this.shown()) return this.video.pause();
    if (!this.video.childElementCount) {
      for (const [type, url] of [
        ["video/mp4", new URL("./clip/first-visit.mp4", import.meta.url)],
        ["video/webm", new URL("./clip/first-visit.webm", import.meta.url)],
      ] as const) {
        const source = document.createElement("source");
        source.type = type;
        source.src = url.href;
        this.video.append(source);
      }
    }
    // A browser that won't play it by itself leaves the picture, and the button says Play
    void this.video.play().catch(() => this.label());
  }

  private label(): void {
    const { paused } = this.video;
    this.toggle.replaceChildren(icon(paused ? "run" : "pause"), paused ? "Play" : "Pause");
  }

  private hide(): void {
    save(KEY, false);
    document.documentElement.classList.add("no-clip");
    this.video.pause();
    byId("main").focus({ preventScroll: true });
    notify("Clip hidden.", () => {
      forget(KEY);
      document.documentElement.classList.remove("no-clip");
      this.sync();
      announce("The clip is back.");
    });
  }
}
