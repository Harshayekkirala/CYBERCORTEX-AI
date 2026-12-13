import { useEffect, useMemo, useState } from 'react';

export type SortDir = 'asc' | 'desc';

/** Client-side sorting + pagination for any row type. Resets to page 1 when the row set changes. */
export function useTable<T>(rows: T[], opts: { pageSize: number; initialSort?: { key: keyof T; dir: SortDir } }) {
  const [sort, setSort] = useState<{ key: keyof T; dir: SortDir } | undefined>(opts.initialSort);
  const [page, setPage] = useState(1);

  const sorted = useMemo(() => {
    if (!sort) return rows;
    const { key, dir } = sort;
    return [...rows].sort((a, b) => {
      const av = a[key] as unknown;
      const bv = b[key] as unknown;
      const cmp = typeof av === 'number' && typeof bv === 'number' ? av - bv : String(av ?? '').localeCompare(String(bv ?? ''));
      return dir === 'asc' ? cmp : -cmp;
    });
  }, [rows, sort]);

  const pageCount = Math.max(1, Math.ceil(sorted.length / opts.pageSize));
  useEffect(() => setPage(1), [rows, opts.pageSize]);
  const current = Math.min(page, pageCount);
  const pageRows = sorted.slice((current - 1) * opts.pageSize, current * opts.pageSize);

  const toggleSort = (key: keyof T) =>
    setSort((s) => (s?.key === key ? { key, dir: s.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: 'desc' }));

  return { sorted, pageRows, page: current, pageCount, setPage, sort, toggleSort, total: sorted.length };
}
