import { initKeySounds } from "./key-sounds";
import { initThemeToggle } from "./theme";

/** What every page but the home page does first: the theme button, and the sound of typing. */
export function initPage(): void {
  initThemeToggle();
  initKeySounds();
}
