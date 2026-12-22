// Where the decoding path's boxes go. The input is at the left and each decoder is a column
// further right; a text's first child sits on its own row, so the way to a plaintext, which
// comes first, is one straight line.

import type { SessionNode, Tree } from "./session";

export const BOX = { width: 190, height: 66, gapX: 30, gapY: 16 } as const;
/** A parent's texts from one decoder (Caesar's 25 shifts) become one box from this many on. */
export const GROUP_AT = 3;

export interface Box {
  /** `n12` for a text, `g3:caesar` for a group. */
  key: string;
  x: number;
  y: number;
  parent: string | null;
  onPath: boolean;
  node: SessionNode | null;
  /** The decoder and the number of texts, for a group. */
  group: { decoder: string; count: number } | null;
}

export interface Layout {
  boxes: Box[];
  width: number;
  height: number;
  /** Texts the drawing leaves out because of `cap`. */
  left: number;
}

export interface LayoutOptions {
  /** Boxes to draw at most, besides the paths (what was decoded by hand is on one). */
  cap: number;
  pathOnly: boolean;
  /** Keys of the groups shown opened. */
  open: ReadonlySet<string>;
}

export const nodeKey = (id: number): string => `n${id}`;

export function layout(tree: Tree, root: number, options: LayoutOptions): Layout {
  const boxes: Box[] = [];
  let row = 0;
  let deepest = 0;
  let side = 0;
  let left = 0;

  // The cap goes to the texts tried first (nodes are in that order), wherever they are
  const allowed = new Set<number>();
  const folded = new Set<string>();
  const drawnGroups = new Set<string>();
  const members = new Map<string, SessionNode[]>();
  if (!options.pathOnly) {
    for (const n of tree.session.nodes) {
      if (n.parent === null || n.onPath) continue;
      const key = `g${n.parent}:${n.decoder ?? ""}`;
      const list = members.get(key);
      if (list) list.push(n);
      else members.set(key, [n]);
    }
    for (const [key, list] of members) if (list.length >= GROUP_AT && !options.open.has(key)) folded.add(key);
    for (const n of tree.session.nodes) {
      if (n.parent === null || n.onPath) continue;
      const parent = tree.get(n.parent);
      if (parent && parent.parent !== null && !parent.onPath && !allowed.has(parent.id)) continue;
      const key = `g${n.parent}:${n.decoder ?? ""}`;
      if (folded.has(key) && members.get(key)?.[0] !== n) continue;
      if (side >= options.cap) {
        left++;
        continue;
      }
      side++;
      if (!folded.has(key)) allowed.add(n.id);
      else drawnGroups.add(key);
    }
  }

  const place = (n: SessionNode, depth: number, parent: string | null) => {
    const key = nodeKey(n.id);
    deepest = Math.max(deepest, depth);
    boxes.push({ key, x: depth * (BOX.width + BOX.gapX), y: row * (BOX.height + BOX.gapY), parent, onPath: n.onPath === true, node: n, group: null });
    const kids = tree.children(n.id);
    let first = true;
    const nextRow = () => {
      if (!first) row++;
      first = false;
    };
    for (const k of kids) {
      if (!k.onPath) continue;
      nextRow();
      place(k, depth + 1, key);
    }
    if (options.pathOnly) return;
    for (const k of kids) {
      if (k.onPath) continue;
      const group = `g${n.id}:${k.decoder ?? ""}`;
      if (allowed.has(k.id)) {
        nextRow();
        place(k, depth + 1, key);
      } else if (drawnGroups.delete(group)) {
        nextRow();
        deepest = Math.max(deepest, depth + 1);
        boxes.push({
          key: group,
          x: (depth + 1) * (BOX.width + BOX.gapX),
          y: row * (BOX.height + BOX.gapY),
          parent: key,
          onPath: false,
          node: null,
          group: { decoder: k.decoder ?? "", count: members.get(group)?.length ?? 0 },
        });
      }
    }
  };
  const top = tree.get(root);
  if (top) place(top, 0, null);
  return {
    boxes,
    width: deepest * (BOX.width + BOX.gapX) + BOX.width,
    height: row * (BOX.height + BOX.gapY) + BOX.height,
    left,
  };
}

/** The lines between boxes as SVG paths: the way to a plaintext, and the others. */
export function edges(boxes: readonly Box[]): { onPath: string; other: string } {
  const at = new Map(boxes.map((b) => [b.key, b]));
  let onPath = "";
  let other = "";
  for (const b of boxes) {
    const a = b.parent === null ? undefined : at.get(b.parent);
    if (!a) continue;
    const x1 = a.x + BOX.width;
    const y1 = a.y + BOX.height / 2;
    const y2 = b.y + BOX.height / 2;
    const bend = x1 + BOX.gapX / 2;
    const line =
      y1 === y2
        ? `M${x1} ${y1}H${b.x}`
        : `M${x1} ${y1}H${bend - 8}Q${bend} ${y1} ${bend} ${y1 + 8}V${y2 - 8}Q${bend} ${y2} ${bend + 8} ${y2}H${b.x}`;
    if (b.onPath) onPath += line;
    else other += line;
  }
  return { onPath, other };
}
