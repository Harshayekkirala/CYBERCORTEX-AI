import { useEffect } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import { ChevronsLeft, ChevronsRight, ShieldHalf, X } from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { useOverview } from '@/hooks/useApi';
import { cn } from '@/utils/cn';
import { NAV_SECTIONS } from './nav';

function Brand({ collapsed }: { collapsed: boolean }) {
  return (
    <div className="flex h-16 items-center gap-2.5 px-4">
      <div className="grid h-9 w-9 shrink-0 place-items-center rounded-xl border border-accent/40 bg-accent/10 text-accent shadow-[0_0_20px_-6px_var(--cc-accent)]">
        <ShieldHalf size={19} />
      </div>
      {!collapsed && (
        <div className="min-w-0 leading-tight">
          <p className="truncate text-sm font-semibold tracking-tight">CyberCortex AI</p>
          <p className="truncate text-[11px] text-subtle">Cognitive Cyber Defense</p>
        </div>
      )}
    </div>
  );
}

function NavList({ collapsed, onNavigate }: { collapsed: boolean; onNavigate?: () => void }) {
  return (
    <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-3" aria-label="Main navigation">
      {NAV_SECTIONS.map((section) => (
        <div key={section.title}>
          {!collapsed && <p className="label mb-1.5 px-2.5">{section.title}</p>}
          <ul className="space-y-0.5">
            {section.items.map(({ path, label, icon: Icon }) => (
              <li key={path}>
                <NavLink
                  to={path}
                  end={path === '/'}
                  onClick={onNavigate}
                  title={collapsed ? label : undefined}
                  className={({ isActive }) =>
                    cn(
                      'group relative flex items-center gap-3 rounded-lg px-2.5 py-2 text-sm transition',
                      collapsed && 'justify-center',
                      isActive ? 'bg-accent/10 text-fg' : 'text-muted hover:bg-card-2 hover:text-fg',
                    )
                  }
                >
                  {({ isActive }) => (
                    <>
                      {isActive && <span className="absolute inset-y-1.5 left-0 w-0.5 rounded-full bg-accent" />}
                      <Icon size={17} className={cn('shrink-0', isActive ? 'text-accent' : 'text-subtle group-hover:text-fg')} />
                      {!collapsed && <span className="truncate">{label}</span>}
                    </>
                  )}
                </NavLink>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </nav>
  );
}

function Footer({ collapsed }: { collapsed: boolean }) {
  const o = useOverview();
  if (collapsed) return null;
  return (
    <div className="m-3 rounded-xl border border-line bg-card p-3 text-xs">
      {o.isError ? (
        <div className="flex items-center gap-2 text-red-300">
          <span className="inline-block h-2 w-2 rounded-full bg-current" /> API unreachable
        </div>
      ) : (
        <div className="flex items-center gap-2 text-emerald-300">
          <span className="live-dot" /> Backend connected
        </div>
      )}
      <p className="mt-1 truncate text-subtle" title={o.data?.datasetName}>
        {o.data ? `Dataset: ${o.data.datasetName}` : o.isError ? 'Start the API or load a dataset' : 'Loading dataset…'}
      </p>
    </div>
  );
}

export function Sidebar() {
  const collapsed = useAppStore((s) => s.sidebarCollapsed);
  const toggle = useAppStore((s) => s.toggleSidebar);
  const mobileOpen = useAppStore((s) => s.mobileNavOpen);
  const setMobile = useAppStore((s) => s.setMobileNav);
  const location = useLocation();

  useEffect(() => setMobile(false), [location.pathname, setMobile]);

  return (
    <>
      <aside className={cn('no-print sticky top-0 hidden h-screen shrink-0 flex-col border-r border-line bg-sidebar transition-[width] duration-200 lg:flex', collapsed ? 'w-[68px]' : 'w-64')}>
        <Brand collapsed={collapsed} />
        <NavList collapsed={collapsed} />
        <Footer collapsed={collapsed} />
        <button
          onClick={toggle}
          className="mx-3 mb-3 flex items-center justify-center gap-2 rounded-lg border border-line py-1.5 text-xs text-subtle hover:bg-card-2 hover:text-fg"
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <ChevronsRight size={15} /> : <><ChevronsLeft size={15} /> Collapse</>}
        </button>
      </aside>

      <AnimatePresence>
        {mobileOpen && (
          <div className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
            <motion.div className="absolute inset-0 bg-black/60" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={() => setMobile(false)} />
            <motion.aside
              className="absolute inset-y-0 left-0 flex w-72 flex-col border-r border-line bg-sidebar"
              initial={{ x: '-100%' }}
              animate={{ x: 0 }}
              exit={{ x: '-100%' }}
              transition={{ type: 'tween', duration: 0.2 }}
            >
              <div className="flex items-center justify-between pr-3">
                <Brand collapsed={false} />
                <button onClick={() => setMobile(false)} className="rounded-md p-1.5 text-muted hover:bg-card-2" aria-label="Close navigation">
                  <X size={18} />
                </button>
              </div>
              <NavList collapsed={false} onNavigate={() => setMobile(false)} />
              <Footer collapsed={false} />
            </motion.aside>
          </div>
        )}
      </AnimatePresence>
    </>
  );
}
