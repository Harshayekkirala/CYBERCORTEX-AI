import type { SecurityEvent, Severity, TimeRange } from '@/types';

export const HOUR = 3_600_000;
export const RANGE_HOURS: Record<TimeRange, number> = { '24h': 24, '7d': 168, '30d': 720 };

/** `now` is the active dataset's anchor time (latest event), not the wall clock. */
export const inRange = (iso: string, range: TimeRange, now: number) => now - new Date(iso).getTime() <= RANGE_HOURS[range] * HOUR;

export interface Bucket {
  label: string;
  start: number;
  total: number;
  Critical: number;
  High: number;
  Medium: number;
  Low: number;
}

/** Client-side bucketing for small, already-loaded event lists (e.g. the replay view). */
export function bucketEvents(events: SecurityEvent[], range: TimeRange, now: number): Bucket[] {
  const size = range === '24h' ? HOUR : range === '7d' ? 6 * HOUR : 24 * HOUR;
  const count = Math.round((RANGE_HOURS[range] * HOUR) / size);
  const start = now - count * size;
  const buckets: Bucket[] = Array.from({ length: count }, (_, i) => {
    const d = new Date(start + (i + 1) * size);
    const label = range === '24h' ? `${String(d.getUTCHours()).padStart(2, '0')}:00` : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
    return { label, start: start + i * size, total: 0, Critical: 0, High: 0, Medium: 0, Low: 0 };
  });
  events.forEach((e) => {
    const t = new Date(e.timestamp).getTime();
    if (t < start || t > now) return;
    const idx = Math.min(count - 1, Math.floor((t - start) / size));
    buckets[idx].total++;
    buckets[idx][e.severity]++;
  });
  return buckets;
}

export function countBy<T, K extends string>(items: T[], key: (item: T) => K): Record<K, number> {
  return items.reduce(
    (acc, it) => {
      const k = key(it);
      acc[k] = (acc[k] ?? 0) + 1;
      return acc;
    },
    {} as Record<K, number>,
  );
}

export const severityCounts = (events: { severity: Severity }[]) => {
  const c = countBy(events, (e) => e.severity);
  return (['Critical', 'High', 'Medium', 'Low'] as Severity[]).map((s) => ({ name: s, value: c[s] ?? 0 }));
};
