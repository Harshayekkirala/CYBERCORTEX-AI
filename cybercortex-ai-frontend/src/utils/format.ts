import { useAppStore } from '@/store/useAppStore';

const pad = (n: number) => String(n).padStart(2, '0');

function parts(iso: string, utc: boolean) {
  const d = new Date(iso);
  return utc
    ? { y: d.getUTCFullYear(), mo: d.getUTCMonth() + 1, d: d.getUTCDate(), h: d.getUTCHours(), mi: d.getUTCMinutes(), s: d.getUTCSeconds() }
    : { y: d.getFullYear(), mo: d.getMonth() + 1, d: d.getDate(), h: d.getHours(), mi: d.getMinutes(), s: d.getSeconds() };
}

const isUtc = () => useAppStore.getState().settings.timestampFormat === 'utc';

export function formatDateTime(iso: string) {
  const p = parts(iso, isUtc());
  return `${p.y}-${pad(p.mo)}-${pad(p.d)} ${pad(p.h)}:${pad(p.mi)}:${pad(p.s)}${isUtc() ? 'Z' : ''}`;
}

export function formatTime(iso: string) {
  const p = parts(iso, isUtc());
  return `${pad(p.h)}:${pad(p.mi)}:${pad(p.s)}`;
}

export function formatDate(iso: string) {
  const p = parts(iso, isUtc());
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return `${months[p.mo - 1]} ${p.d}, ${p.y}`;
}

export function timeAgo(iso: string, now = Date.now()) {
  const diff = Math.max(0, now - new Date(iso).getTime()) / 1000;
  if (diff < 60) return `${Math.floor(diff)}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export const formatNumber = (n: number) => n.toLocaleString('en-US');
