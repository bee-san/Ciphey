import { initSounds } from "./sounds";
import { initThemeToggle } from "./theme";

/** What every page but the home page does first: the theme button, and the sound of its buttons. */
export function initPage(): void {
  initThemeToggle();
  initSounds();
}
