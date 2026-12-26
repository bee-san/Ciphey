// The steps as a list, for a window too narrow for the tree: the way to a plaintext from top to
// bottom and numbered, then the other texts tried.

import type { Box } from "./layout";
import { decoderName } from "./names";

export interface Row {
  box: Box;
  /** The place of a step on the way to a plaintext. The input has none, and neither have the other texts. */
  number: number | null;
  /** Which text it was made from ("from step 2"), or null for a step made from the row above it. */
  from: string | null;
}

export function stepList(boxes: readonly Box[]): { path: Row[]; others: Row[] } {
  const at = new Map(boxes.map((b) => [b.key, b]));
  const numbers = new Map<string, number>();
  for (const b of boxes) if (b.onPath && b.parent !== null) numbers.set(b.key, numbers.size + 1);

  const madeFrom = (b: Box): string | null => {
    const parent = b.parent === null ? undefined : at.get(b.parent);
    if (!parent) return null;
    if (parent.parent === null) return "from the input";
    const n = numbers.get(parent.key);
    return `from ${n === undefined ? decoderName(parent.node?.decoder ?? "") : `step ${n}`}`;
  };
  const path = boxes.filter((b) => b.onPath);
  return {
    path: path.map((box, i) => ({ box, number: numbers.get(box.key) ?? null, from: box.parent === path[i - 1]?.key ? null : madeFrom(box) })),
    others: boxes.filter((b) => !b.onPath).map((box) => ({ box, number: null, from: madeFrom(box) })),
  };
}
