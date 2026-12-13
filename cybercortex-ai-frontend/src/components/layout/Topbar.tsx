import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import { Bell, CheckCheck, LogOut, Menu, Search, Settings, Trash2, UserRound } from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { useOverview } from '@/hooks/useApi';
import { timeAgo } from '@/utils/format';
import { severityColor } from '@/utils/severity';
import { cn } from '@/utils/cn';
import { Badge } from '@/components/ui/Badge';
import { GlobalSearch } from './GlobalSearch';
import { ALL_NAV } from './nav';

function useClickOutside(open: boolean, close: () => void) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const h = (e: MouseEvent) => ref.current && !ref.current.contains(e.target as Node) && close();
    const k = (e: KeyboardEvent) => e.key === 'Escape' && close();
    document.addEventListener('mousedown', h);
    document.addEventListener('keydown', k);
    return () => {
      document.removeEventListener('mousedown', h);
      document.removeEventListener('keydown', k);
    };
  }, [open, close]);
  return ref;
}

const Popover = ({ open, children, className }: { open: boolean; children: ReactNode; className?: string }) => (
  <AnimatePresence>
    {open && (
      <motion.div
        initial={{ opacity: 0, y: -6 }}
        animate={{ opacity: 1, y: 0 }}
        exit={{ opacity: 0, y: -6 }}
        transition={{ duration: 0.14 }}
        className={cn('absolute right-0 top-full z-40 mt-2 overflow-hidden rounded-xl border border-line bg-sidebar shadow-2xl', className)}
      >
        {children}
      </motion.div>
    )}
  </AnimatePresence>
);

function NotificationCenter() {
  const [open, setOpen] = useState(false);
  const ref = useClickOutside(open, () => setOpen(false));
  const notifications = useAppStore((s) => s.notifications);
  const markRead = useAppStore((s) => s.markNotificationRead);
  const markAll = useAppStore((s) => s.markAllRead);
  const clear = useAppStore((s) => s.clearNotifications);
  const navigate = useNavigate();
  const unread = notifications.filter((n) => !n.read).length;

  return (
    <div className="relative" ref={ref}>
      <button onClick={() => setOpen((o) => !o)} className="relative rounded-lg p-2 text-muted hover:bg-card-2 hover:text-fg" aria-label={`Notifications (${unread} unread)`} aria-expanded={open}>
        <Bell size={18} />
        {unread > 0 && <span className="absolute right-1 top-1 grid h-4 min-w-4 place-items-center rounded-full bg-crit px-1 text-[10px] font-semibold text-white">{unread > 9 ? '9+' : unread}</span>}
      </button>
      <Popover open={open} className="w-[min(92vw,380px)]">
        <div className="flex items-center justify-between border-b border-line px-4 py-3">
          <p className="text-sm font-semibold">Notifications</p>
          <div className="flex gap-1">
            <button onClick={markAll} className="rounded-md p-1.5 text-subtle hover:bg-card-2 hover:text-fg" title="Mark all read" aria-label="Mark all read">
              <CheckCheck size={15} />
            </button>
            <button onClick={clear} className="rounded-md p-1.5 text-subtle hover:bg-card-2 hover:text-fg" title="Clear all" aria-label="Clear all notifications">
              <Trash2 size={15} />
            </button>
          </div>
        </div>
        <ul className="max-h-96 overflow-y-auto">
          {notifications.length === 0 && <li className="px-4 py-10 text-center text-sm text-subtle">You're all caught up.</li>}
          {notifications.map((n) => (
            <li key={n.id}>
              <button
                onClick={() => {
                  markRead(n.id);
                  if (n.link) navigate(n.link);
                  setOpen(false);
                }}
                className={cn('flex w-full gap-3 border-b border-line/60 px-4 py-3 text-left hover:bg-card-2', !n.read && 'bg-accent/[0.04]')}
              >
                <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full" style={{ background: severityColor[n.severity] }} aria-label={n.severity} />
                <span className="min-w-0 flex-1">
                  <span className={cn('block text-sm', n.read ? 'text-muted' : 'font-medium text-fg')}>{n.title}</span>
                  <span className="block truncate text-xs text-subtle">{n.body}</span>
                  <span className="mt-0.5 block text-[11px] text-subtle">{timeAgo(n.createdAt)}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      </Popover>
    </div>
  );
}

function UserMenu() {
  const [open, setOpen] = useState(false);
  const ref = useClickOutside(open, () => setOpen(false));
  const settings = useAppStore((s) => s.settings);
  const initials = settings.analystName
    .split(/[\s.]+/)
    .filter(Boolean)
    .map((p) => p[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();
  return (
    <div className="relative" ref={ref}>
      <button onClick={() => setOpen((o) => !o)} className="flex items-center gap-2 rounded-lg p-1 pr-2 hover:bg-card-2" aria-label="User menu" aria-expanded={open}>
        <span className="grid h-8 w-8 place-items-center rounded-lg bg-gradient-to-br from-accent/80 to-accent-2/80 text-xs font-bold text-[#04121f]">{initials}</span>
        <span className="hidden text-left leading-tight md:block">
          <span className="block text-xs font-medium">{settings.analystName}</span>
          <span className="block text-[11px] text-subtle">{settings.analystRole}</span>
        </span>
      </button>
      <Popover open={open} className="w-60">
        <div className="border-b border-line px-4 py-3">
          <p className="text-sm font-medium">{settings.analystName}</p>
          <p className="truncate text-xs text-subtle">{settings.analystEmail}</p>
        </div>
        <div className="p-1.5 text-sm">
          <Link to="/settings" onClick={() => setOpen(false)} className="flex items-center gap-2 rounded-lg px-2.5 py-2 text-muted hover:bg-card-2 hover:text-fg">
            <UserRound size={15} /> Profile preferences
          </Link>
          <Link to="/settings" onClick={() => setOpen(false)} className="flex items-center gap-2 rounded-lg px-2.5 py-2 text-muted hover:bg-card-2 hover:text-fg">
            <Settings size={15} /> Settings
          </Link>
          <button disabled className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-subtle" title="Authentication is not implemented in the frontend demo">
            <LogOut size={15} /> Sign out <span className="ml-auto text-[10px]">(no auth: localhost demo)</span>
          </button>
        </div>
      </Popover>
    </div>
  );
}

export function Topbar() {
  const [searchOpen, setSearchOpen] = useState(false);
  const setMobile = useAppStore((s) => s.setMobileNav);
  const { pathname } = useLocation();
  const current = ALL_NAV.find((n) => (n.path === '/' ? pathname === '/' : pathname.startsWith(n.path)));

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, []);

  return (
    <header className="no-print glass sticky top-0 z-30 flex h-16 items-center gap-3 border-x-0 border-t-0 px-4 sm:px-6">
      <button onClick={() => setMobile(true)} className="rounded-lg p-2 text-muted hover:bg-card-2 lg:hidden" aria-label="Open navigation">
        <Menu size={19} />
      </button>
      <div className="hidden min-w-0 md:block">
        <p className="label">CyberCortex SOC</p>
        <p className="truncate text-sm font-medium">{current?.label ?? 'Incident detail'}</p>
      </div>
      <button
        onClick={() => setSearchOpen(true)}
        className="mx-auto flex h-9 min-w-0 max-w-md flex-1 items-center gap-2 rounded-lg border border-line bg-base px-3 text-sm text-subtle hover:border-line-strong"
        aria-label="Open global search"
      >
        <Search size={15} />
        <span className="truncate">Search incidents, IPs, users…</span>
        <kbd className="ml-auto hidden rounded border border-line px-1.5 py-0.5 text-[10px] sm:inline">Ctrl K</kbd>
      </button>
      <div className="flex shrink-0 items-center gap-1 sm:gap-2">
        <DatasetBadge />
        <NotificationCenter />
        <UserMenu />
      </div>
      <GlobalSearch open={searchOpen} onClose={() => setSearchOpen(false)} />
    </header>
  );
}

function DatasetBadge() {
  const o = useOverview();
  if (!o.data) return null;
  return (
    <span className="hidden sm:block" title={o.data.datasetName}>
      <Badge tone={o.data.datasetKind === 'synthetic' ? 'warn' : 'neutral'}>{o.data.datasetKind === 'synthetic' ? 'SYNTHETIC DATA' : o.data.datasetKind === 'public' ? 'PUBLIC DATASET' : 'UPLOADED DATA'}</Badge>
    </span>
  );
}
