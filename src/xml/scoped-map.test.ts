import { describe, expect, test } from "vitest";
import { ScopedMap } from "./scoped-map.js";

describe("ScopedMap", () => {
  test("binds, re-binds and releases like a Map", () => {
    const m = new ScopedMap<string>([["xml", "urn:xml"]]);
    expect(m.size).toBe(1);
    m.set("p", "urn:a");
    m.set("p", "urn:b");
    expect(m.get("p")).toBe("urn:b");
    expect(m.size).toBe(2);
    expect(m.delete("p")).toBe(true);
    expect(m.delete("p")).toBe(false);
    expect(m.has("p")).toBe(false);
    expect(m.get("p")).toBeUndefined();
    expect(m.size).toBe(1);
    m.set("p", "urn:c");
    expect([...m]).toEqual([["xml", "urn:xml"], ["p", "urn:c"]]);
  });

  test("iteration skips released keys, and dead slots are swept", () => {
    const m = new ScopedMap<number>();
    for (let i = 0; i < 1000; i++) m.set(`k${i}`, i);
    for (let i = 0; i < 1000; i++) if (i % 10 !== 0) m.delete(`k${i}`);
    expect(m.size).toBe(100);
    expect([...m.values()]).toEqual(Array.from({ length: 100 }, (_, i) => i * 10));
    expect([...m.entries()].map(([k]) => k)).toEqual(Array.from({ length: 100 }, (_, i) => `k${i * 10}`));
  });
});
