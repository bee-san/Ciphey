// The tags chat apps and social networks make a link's preview from, and their picture.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { social, type PageId } from "../../scripts/shell.ts";

const web = new URL("../../", import.meta.url).pathname;
const PAGES: Record<PageId, string> = { decode: "index.html", identify: "identify/index.html", language: "language/index.html", chat: "chat/index.html", ai: "ai/index.html", privacy: "privacy.html" };

describe("the tags for link previews", () => {
  it.each(Object.entries(PAGES))("are in the page %s, in its head", (_, file) => {
    const html = readFileSync(web + file, "utf8");
    expect(html.split("<!--shell:social-->")).toHaveLength(2);
    expect(html.indexOf("<!--shell:social-->")).toBeLessThan(html.indexOf("</head>"));
  });

  it("have the page's title, and a short description of its own", () => {
    const descriptions = (Object.keys(PAGES) as PageId[]).map((page) => {
      const tags = social(page, "A Title — Ciphey");
      expect(tags).toContain('<meta property="og:title" content="A Title — Ciphey">');
      expect(tags).toContain('<meta name="twitter:title" content="A Title — Ciphey">');
      return /og:description" content="([^"]+)"/.exec(tags)?.[1] ?? "";
    });
    expect(new Set(descriptions).size).toBe(6);
    for (const d of descriptions) expect(d.length, d).toBeLessThanOrEqual(125);
  });
});

describe("the social card", () => {
  const png = readFileSync(`${web}public/og.png`);

  it("is a PNG of 1200 x 630 px, as the tags say", () => {
    expect(png.subarray(1, 4).toString("latin1")).toBe("PNG");
    // IHDR, always the first chunk: the width and the height
    expect([png.readUInt32BE(16), png.readUInt32BE(20)]).toEqual([1200, 630]);
  });

  it("is a small file, so a preview shows at once", () => {
    expect(png.length).toBeLessThan(150_000);
  });

  it("shows a real decoding", () => {
    const card = readFileSync(`${web}design/social-card.html`, "utf8");
    const lines = [...card.matchAll(/<code>(.*)<\/code>/g)].map((m) => m[1] as string);
    expect(lines).toHaveLength(3);
    expect(Buffer.from(lines[0] as string, "base64").toString("latin1")).toBe(lines[1]);
    expect(Buffer.from(lines[1] as string, "hex").toString("latin1")).toBe(lines[2]);
  });
});
