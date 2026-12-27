import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TtlCache } from "./cache.js";

describe("TtlCache", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("returns undefined on miss", () => {
    const c = new TtlCache<string>(1000);
    expect(c.get("x")).toBeUndefined();
  });

  it("returns a set value before expiry", () => {
    const c = new TtlCache<string>(1000);
    c.set("x", "value");
    vi.advanceTimersByTime(500);
    expect(c.get("x")).toBe("value");
  });

  it("evicts expired entries", () => {
    const c = new TtlCache<string>(1000);
    c.set("x", "value");
    vi.advanceTimersByTime(1001);
    expect(c.get("x")).toBeUndefined();
    expect(c.size).toBe(0);
  });

  it("clear empties the cache", () => {
    const c = new TtlCache<string>(1000);
    c.set("a", "1");
    c.set("b", "2");
    c.clear();
    expect(c.size).toBe(0);
  });

  it("set updates expiry for existing key", () => {
    const c = new TtlCache<string>(1000);
    c.set("x", "old");
    vi.advanceTimersByTime(800);
    c.set("x", "new");
    vi.advanceTimersByTime(800);
    expect(c.get("x")).toBe("new");
  });

  it("never holds more than its limit: the entry set longest ago goes first", () => {
    const c = new TtlCache<string>(1000, 2);
    c.set("a", "1");
    c.set("b", "2");
    c.set("c", "3");
    expect(c.size).toBe(2);
    expect(c.get("a")).toBeUndefined();
    expect(c.get("b")).toBe("2");
    expect(c.get("c")).toBe("3");
  });

  it("setting a held key again does not push another entry out", () => {
    const c = new TtlCache<string>(1000, 2);
    c.set("a", "1");
    c.set("b", "2");
    c.set("a", "again");
    expect(c.size).toBe(2);
    // "a" is now the newest, so the next new key pushes "b" out.
    c.set("c", "3");
    expect(c.get("a")).toBe("again");
    expect(c.get("b")).toBeUndefined();
  });

  it("drops expired entries before live ones when it is full", () => {
    const c = new TtlCache<string>(1000, 2);
    c.set("old", "1");
    vi.advanceTimersByTime(600);
    c.set("live", "2");
    vi.advanceTimersByTime(600); // "old" has expired, "live" has not
    c.set("new", "3");
    expect(c.get("live")).toBe("2");
    expect(c.get("new")).toBe("3");
    expect(c.size).toBe(2);
  });
});
