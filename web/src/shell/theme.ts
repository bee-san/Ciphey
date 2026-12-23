// The colour theme: the device's, light, dark, one of the themes Ciphey's command line has, one
// of tron-ui's, one of the two Evangelion ones, the Hatsune Miku one, the Barbie one, or the Lumon
// one.
// The choice is remembered (localStorage, on this device only); public/theme.js applies it
// before the first paint.

const KEY = "ciphey-theme";

export const THEMES = [
  { id: "light", name: "Light" },
  { id: "dark", name: "Dark" },
  { id: "capptucin", name: "Capptucin" },
  { id: "darcula", name: "Darcula" },
  { id: "girly", name: "Girly Pop" },
  { id: "tron-legacy", name: "Tron Legacy" },
  { id: "tron-clu", name: "Tron CLU" },
  { id: "tron-encom", name: "Tron ENCOM" },
  { id: "evangelion", name: "Evangelion" },
  { id: "nerv", name: "NERV" },
  { id: "miku", name: "Hatsune Miku" },
  { id: "barbie", name: "Barbie" },
  { id: "lumon", name: "Lumon" },
] as const;
export type Theme = (typeof THEMES)[number]["id"];
/** The themes on a light background; the others are dark. */
export const LIGHT: readonly Theme[] = ["light", "barbie", "lumon"];

const system = window.matchMedia("(prefers-color-scheme: dark)");
export const systemTheme = (): Theme => (system.matches ? "dark" : "light");

/** The theme chosen, or null to match the device. */
export function chosenTheme(): Theme | null {
  const t = document.documentElement.getAttribute("data-theme");
  return THEMES.find((x) => x.id === t)?.id ?? null;
}

export function setTheme(theme: Theme | null): void {
  if (theme) document.documentElement.setAttribute("data-theme", theme);
  else document.documentElement.removeAttribute("data-theme");
  try {
    if (theme) localStorage.setItem(KEY, theme);
    else localStorage.removeItem(KEY);
  } catch {
    // Storage blocked: the choice lasts until the page is closed
  }
}

/**
 * The header's theme button on the pages without settings: dark or light. Switching back to
 * the device's theme forgets the choice, so the page follows the device again.
 */
export function initThemeToggle(): void {
  const button = document.getElementById("theme-toggle");
  if (!button) return;
  const dark = () => !LIGHT.includes(chosenTheme() ?? systemTheme());
  const sync = () => button.setAttribute("aria-pressed", String(dark()));
  button.addEventListener("click", () => {
    const next = dark() ? "light" : "dark";
    setTheme(next === systemTheme() ? null : next);
    sync();
  });
  system.addEventListener("change", sync);
  sync();
}
