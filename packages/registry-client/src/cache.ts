interface Entry<T> {
  expiresAt: number;
  value: T;
}

/**
 * An in-memory cache whose entries expire after `ttlMs` and that never holds
 * more than `maxEntries` entries. When a new key arrives at the limit, expired
 * entries are dropped first and then the entry that was set longest ago.
 */
export class TtlCache<T> {
  private readonly map = new Map<string, Entry<T>>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;

  constructor(ttlMs: number, maxEntries: number = Number.POSITIVE_INFINITY) {
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
  }

  get(key: string): T | undefined {
    const entry = this.map.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= Date.now()) {
      this.map.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key: string, value: T): void {
    // Deleting first moves a key that is set again to the newest position.
    this.map.delete(key);
    if (this.map.size >= this.maxEntries) this.makeRoom();
    if (this.maxEntries < 1) return;
    this.map.set(key, { value, expiresAt: Date.now() + this.ttlMs });
  }

  clear(): void {
    this.map.clear();
  }

  get size(): number {
    return this.map.size;
  }

  private makeRoom(): void {
    const now = Date.now();
    for (const [key, entry] of this.map) {
      if (entry.expiresAt <= now) this.map.delete(key);
    }
    // A Map lists its keys in the order they were set: the first is the oldest.
    for (const key of this.map.keys()) {
      if (this.map.size < this.maxEntries) break;
      this.map.delete(key);
    }
  }
}
