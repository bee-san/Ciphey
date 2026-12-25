// Applies a saved theme before the page is drawn, so it doesn't flash in the system theme
// first, and tells the home page's styles whether there is a history, and whether the first
// visit's clip was hidden (src/decode/clip.ts). A file of its own, not inline, because the CSP
// allows no inline scripts. src/shell/theme.ts writes the theme.
try {
  const theme = localStorage.getItem("ciphey-theme");
  if (["light", "dark", "capptucin", "darcula", "girly", "tron-legacy", "tron-clu", "tron-encom", "evangelion", "nerv", "miku", "barbie", "lumon"].includes(theme)) document.documentElement.setAttribute("data-theme", theme);
  if ((localStorage.getItem("ciphey-history") ?? "[]") !== "[]") document.documentElement.classList.add("has-history");
  if (localStorage.getItem("ciphey-first-visit-clip") === "false") document.documentElement.classList.add("no-clip");
} catch {
  // Storage blocked: follow the system theme
}
