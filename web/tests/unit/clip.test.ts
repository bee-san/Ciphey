// The first visit's clip: what its files weigh, and that its video can't make a sound or load early.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const web = new URL("../../", import.meta.url).pathname;
const file = (type: string) => readFileSync(`${web}src/decode/clip/first-visit.${type}`);

describe("the first visit's clip", () => {
  it("is small: under 400 KB in either format, and its picture under 50 KB", () => {
    for (const type of ["mp4", "webm"]) expect(file(type).length, type).toBeLessThan(400_000);
    expect(file("webp").length).toBeLessThan(50_000);
  });

  it("has no sound, and its index comes first, so that it starts before all of it is there", () => {
    const mp4 = file("mp4").toString("latin1");
    expect(mp4).toContain("vide");
    expect(mp4).not.toContain("soun");
    expect(mp4.indexOf("moov")).toBeLessThan(mp4.indexOf("mdat"));
    expect(file("webm").toString("latin1")).not.toMatch(/A_OPUS|A_VORBIS/);
  });

  it("is loaded by the page's code and not by its HTML, and is described", () => {
    const [video] = /<video[^>]*>/.exec(readFileSync(`${web}index.html`, "utf8")) ?? [""];
    for (const attribute of ["muted", "loop", "playsinline", 'preload="none"', "aria-label="]) expect(video).toContain(attribute);
    expect(video).not.toMatch(/autoplay|poster|src=/);
  });
});
