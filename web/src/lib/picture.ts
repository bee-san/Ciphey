// The steps as a picture to keep: what the renderer (src/graph_svg.rs, in Ciphey's module)
// needs to draw a session's tree, and what the file is called.

import { nameAlphabet } from "./alphabets";
import type { PictureNode } from "./protocol";
import { answerOf, type Session, type SessionNode, type Tree } from "./session";

/** Characters of a text in the picture: the renderer's own limit for a box's tooltip. */
const MAX_TEXT = 1000;
/** Characters of the answer in the file's name. */
const MAX_NAME = 40;

/** Why the steps can't be saved, or null if they can. */
export function noPicture(session: Session, searching: boolean): string | null {
  if (session.identity || session.answers.length || session.nodes.some((n) => n.byHand)) return null;
  return searching ? "No answer yet" : "No answer was found";
}

/** The texts from the input to the answer, or to the last one decoded by hand if there is none. */
export function mainPath(tree: Tree): SessionNode[] {
  const { session } = tree;
  const end = answerOf(session) ?? session.nodes.findLast((n) => n.onPath);
  return tree.pathTo(end?.id ?? 0);
}

/**
 * Every text of the session, for the renderer, which chooses what there is room for.
 * `checkerOf` names the checker that accepted a text, which the history doesn't keep.
 */
export function pictureOf(tree: Tree, checkerOf: (node: SessionNode) => string | null | undefined): PictureNode[] {
  const { session } = tree;
  const checker = (n: SessionNode): string | null => {
    if (n.plain !== undefined) return checkerOf(n) || "Ciphey";
    if (n.parent !== null || session.identity?.kind !== "sure") return null;
    return nameAlphabet(session.input) ? "Ciphey" : "pyWhat";
  };
  // The renderer takes the first answer it's given for the main one
  const first = new Set(answerOf(session) ? mainPath(tree) : []);
  return [...first, ...session.nodes.filter((n) => !first.has(n))].map((n) => ({
    id: n.id,
    parent: n.parent,
    decoder: n.decoder,
    key: n.key,
    text: Array.from(n.text).slice(0, MAX_TEXT).join(""),
    length: n.length,
    onPath: n.onPath === true,
    checker: checker(n),
  }));
}

/** `ciphey-hello-world.svg`, after the answer; or after the time, if no word of it can be in a name. */
export function pictureName(session: Session): string {
  const words = (answerOf(session)?.text ?? "").toLowerCase().match(/[\p{L}\p{M}\p{N}]+/gu) ?? [];
  let name = Array.from(words[0] ?? "").slice(0, MAX_NAME).join("");
  for (const word of words.slice(1)) {
    if (Array.from(`${name}-${word}`).length > MAX_NAME) break;
    name += `-${word}`;
  }
  // Swedish writes a time as 2026-12-23 09:30:00
  return `ciphey-${name || new Date(session.at).toLocaleString("sv").replace(/\D+/g, "-")}.svg`;
}
