/**
 * A scope map that is bound and unbound in place as a tree walk goes down and back up (namespace
 * prefixes, inherited `xml:*` attributes).
 *
 * Why not a plain `Map` with `delete`: on V8 a key that is deleted from a large map and then
 * inserted again costs time proportional to the map's size, not O(1). A root with 20,000 in-scope
 * bindings and 10,000 children that each bind and release one new name took ~0.6 s instead of a few
 * ms, and grew quadratically. A bank response is parsed and canonicalised before its signature is
 * checked, so that was reachable from hostile input (QA on limits.test.ts, 2026-12-09).
 *
 * So a released key keeps its slot with the value `undefined` and is re-bound in place. Dead slots
 * are swept once they outnumber the live ones (plus a constant), so iteration stays O(live) amortised
 * and memory stays bounded by the number of distinct names seen.
 */
export class ScopedMap<V> {
  private map = new Map<string, V | undefined>();
  private live = 0;

  constructor(entries?: Iterable<readonly [string, V]>) {
    if (entries) for (const [k, v] of entries) this.set(k, v);
  }

  /** Number of bound keys. */
  get size(): number {
    return this.live;
  }

  get(key: string): V | undefined {
    return this.map.get(key);
  }

  has(key: string): boolean {
    return this.map.get(key) !== undefined;
  }

  set(key: string, value: V): this {
    if (this.map.get(key) === undefined) this.live++;
    this.map.set(key, value);
    return this;
  }

  /** Releases `key`; returns whether it was bound. */
  delete(key: string): boolean {
    if (this.map.get(key) === undefined) return false;
    this.map.set(key, undefined);
    this.live--;
    if (this.map.size > 2 * this.live + 64) this.sweep();
    return true;
  }

  *entries(): IterableIterator<[string, V]> {
    for (const [k, v] of this.map) if (v !== undefined) yield [k, v];
  }

  *values(): IterableIterator<V> {
    for (const v of this.map.values()) if (v !== undefined) yield v;
  }

  [Symbol.iterator](): IterableIterator<[string, V]> {
    return this.entries();
  }

  private sweep(): void {
    const next = new Map<string, V | undefined>();
    for (const [k, v] of this.map) if (v !== undefined) next.set(k, v);
    this.map = next;
  }
}
