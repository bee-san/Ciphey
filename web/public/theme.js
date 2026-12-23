// Applies a saved theme before the page is drawn, so it doesn't flash in the system theme
// first, and tells the home page's styles whether there is a history. A file of its own, not
// inline, because the CSP allows no inline scripts. src/shell/theme.ts writes the theme.
try {
  const theme = localStorage.getItem("ciphey-theme");
  if (["light", "dark", "capptucin", "darcula", "girly", "tron-legacy", "tron-clu", "tron-encom", "evangelion", "nerv", "miku", "barbie", "lumon"].includes(theme)) document.documentElement.setAttribute("data-theme", theme);
  if ((localStorage.getItem("ciphey-history") ?? "[]") !== "[]") document.documentElement.classList.add("has-history");
} catch {
  // Storage blocked: follow the system theme
}
