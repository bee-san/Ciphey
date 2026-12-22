import { describe, expect, it } from "vitest";
import { showBlocks } from "../../src/shell/dom";

/** As much of an element as showBlocks() uses: these tests run without a DOM. */
class Block {
  children: Block[] = [];
  private parent: Block | null = null;
  constructor(readonly says = "") {}
  append(...blocks: Block[]): void {
    for (const b of blocks) {
      b.remove();
      b.parent = this;
      this.children.push(b);
    }
  }
  remove(): void {
    if (this.parent) this.parent.children = this.parent.children.filter((b) => b !== this);
    this.parent = null;
  }
  isEqualNode(other: Block): boolean {
    return this.says === other.says;
  }
}

describe("showBlocks", () => {
  const show = (box: Block, blocks: Block[], keep: boolean) => showBlocks(box as unknown as Element, blocks as unknown as Element[], keep);
  const drawn = (...says: string[]) => {
    const box = new Block();
    show(box, says.map((s) => new Block(s)), false);
    return box;
  };

  it("leaves nothing of the last session when another is drawn", () => {
    const box = drawn("A’s answer", "A’s other answers");
    show(box, [new Block("B’s answer")], false);
    expect(box.children.map((b) => b.says)).toEqual(["B’s answer"]);
    show(box, [], false);
    expect(box.children).toEqual([]);
  });
  it("draws another session’s block anew even if it says the same", () => {
    const box = drawn("hello");
    const other = new Block("hello");
    show(box, [other], false);
    expect(box.children).toHaveLength(1);
    expect(box.children[0]).toBe(other);
  });
  it("keeps the blocks that say the same when a session is drawn again", () => {
    const box = drawn("answer", "early", "inside");
    const [answer, early] = box.children;
    show(box, [new Block("answer"), new Block("others"), new Block("inside")], true);
    expect(box.children.map((b) => b.says)).toEqual(["answer", "others", "inside"]);
    expect(box.children[0]).toBe(answer);
    expect(box.children).not.toContain(early);
  });
});
