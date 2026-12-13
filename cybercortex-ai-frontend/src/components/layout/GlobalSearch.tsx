import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { CornerDownLeft, Search } from 'lucide-react';
import { Modal } from '@/components/ui/Drawer';
import { SeverityBadge } from '@/components/ui/Badge';
import { useDebounce } from '@/hooks/useDebounce';
import { api } from '@/services';
import type { SearchResults, Severity } from '@/types';
import { cn } from '@/utils/cn';
import { ALL_NAV } from './nav';

interface Result {
  id: string;
  group: string;
  title: string;
  subtitle: string;
  to: string;
  severity?: Severity;
}

/** Pages are matched locally; incidents, detections, indicators, techniques and events come from GET /api/search. */
function toResults(q: string, r: SearchResults | undefined): Result[] {
  const s = q.trim().toLowerCase();
  const pages = ALL_NAV.filter((n) => !s || n.label.toLowerCase().includes(s)).map((n) => ({ id: n.path, group: 'Pages', title: n.label, subtitle: n.path, to: n.path }));
  if (!s || !r) return pages;
  const out: Result[] = [...pages];
  r.incidents.forEach((i) => out.push({ id: i.id, group: 'Incidents', title: `${i.id} · ${i.title}`, subtitle: `${i.category} · ${i.primaryAsset ?? '—'}`, to: `/incidents/${i.id}`, severity: i.severity }));
  r.threats.forEach((t) => out.push({ id: t.id, group: 'Detections', title: `${t.id} · ${t.title}`, subtitle: t.category, to: `/threats?focus=${t.id}`, severity: t.severity }));
  r.indicators.forEach((i) => out.push({ id: i.id, group: 'Indicators', title: i.value, subtitle: i.type, to: `/threat-intel?q=${encodeURIComponent(i.value)}`, severity: i.severity }));
  r.techniques.forEach((t) => out.push({ id: t.id, group: 'MITRE ATT&CK', title: `${t.id} · ${t.name}`, subtitle: t.tactic, to: `/threat-intel?q=${t.id}` }));
  r.events.forEach((e) => out.push({ id: e.id, group: 'Events', title: `${e.id} · ${e.eventType}`, subtitle: [e.device, e.username, e.sourceIp].filter(Boolean).join(' · '), to: `/events?q=${e.id}`, severity: e.severity }));
  return out.slice(0, 40);
}

export function GlobalSearch({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [q, setQ] = useState('');
  const [active, setActive] = useState(0);
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement>(null);
  const dq = useDebounce(q, 250);
  const remote = useQuery({ queryKey: ['search', dq], queryFn: () => api.search(dq), enabled: open && dq.trim().length >= 2 });
  const results = useMemo(() => toResults(dq, remote.data), [dq, remote.data]);

  useEffect(() => {
    if (open) {
      setQ('');
      setTimeout(() => inputRef.current?.focus(), 30);
    }
  }, [open]);
  useEffect(() => setActive(0), [q]);

  const go = (r: Result) => {
    navigate(r.to);
    onClose();
  };

  let lastGroup = '';
  return (
    <Modal open={open} onClose={onClose} title={null}>
      <div className="flex items-center gap-2 border-b border-line px-4">
        <Search size={17} className="text-subtle" />
        <input
          ref={inputRef}
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown') (e.preventDefault(), setActive((a) => Math.min(a + 1, results.length - 1)));
            if (e.key === 'ArrowUp') (e.preventDefault(), setActive((a) => Math.max(a - 1, 0)));
            if (e.key === 'Enter' && results[active]) go(results[active]);
          }}
          placeholder="Search incidents, events, IPs, users, hashes, techniques…"
          className="h-14 w-full bg-transparent text-sm outline-none placeholder:text-subtle"
          aria-label="Global search"
        />
        <kbd className="rounded border border-line px-1.5 py-0.5 text-[10px] text-subtle">ESC</kbd>
      </div>
      <ul className="p-2" role="listbox">
        {results.length === 0 && <li className="px-3 py-8 text-center text-sm text-subtle">No results for “{q}”</li>}
        {results.map((r, i) => {
          const header = r.group !== lastGroup ? r.group : null;
          lastGroup = r.group;
          return (
            <li key={`${r.group}-${r.id}`}>
              {header && <p className="label px-3 pb-1 pt-3">{header}</p>}
              <button
                role="option"
                aria-selected={i === active}
                onMouseEnter={() => setActive(i)}
                onClick={() => go(r)}
                className={cn('flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left', i === active ? 'bg-card-2' : '')}
              >
                <span className="min-w-0">
                  <span className="block truncate text-sm text-fg">{r.title}</span>
                  <span className="block truncate text-xs text-subtle">{r.subtitle}</span>
                </span>
                <span className="flex shrink-0 items-center gap-2">
                  {r.severity && <SeverityBadge severity={r.severity} />}
                  {i === active && <CornerDownLeft size={14} className="text-subtle" />}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    </Modal>
  );
}
