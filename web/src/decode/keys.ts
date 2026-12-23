// Which key presses identify the text, kept apart from the DOM so they can be tested.

type Press = Pick<KeyboardEvent, "key" | "shiftKey" | "ctrlKey" | "metaKey" | "altKey" | "isComposing" | "keyCode">;

/**
 * Whether a press on the home page asks to identify the text: Enter in the box, or Ctrl+Enter
 * (⌘+Enter) anywhere. Shift+Enter in the box is a new line, as is ⌥+Enter on a Mac.
 */
export function identifies(e: Press, inBox: boolean): boolean {
  // An Enter that picks a word in an input method (Japanese, Chinese, ...) belongs to it.
  // Safari ends the composition before that press, and only its key code, 229, still says so
  if (e.key !== "Enter" || e.isComposing || e.keyCode === 229) return false;
  return e.ctrlKey || e.metaKey || (inBox && !e.shiftKey && !e.altKey);
}
