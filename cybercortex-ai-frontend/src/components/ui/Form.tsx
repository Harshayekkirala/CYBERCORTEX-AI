import type { ReactNode, SelectHTMLAttributes } from 'react';
import { Search } from 'lucide-react';
import { cn } from '@/utils/cn';

export function SearchInput({ value, onChange, placeholder = 'Search…', className, label }: { value: string; onChange: (v: string) => void; placeholder?: string; className?: string; label?: string }) {
  return (
    <label className={cn('relative block min-w-0', className)}>
      <span className="sr-only">{label ?? placeholder}</span>
      <Search size={15} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-subtle" aria-hidden />
      <input className="input pl-8" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} type="search" />
    </label>
  );
}

export function Select({ label, className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement> & { label: string; children: ReactNode }) {
  return (
    <label className={cn('block min-w-0', className)}>
      <span className="sr-only">{label}</span>
      <select className="input cursor-pointer pr-8" aria-label={label} {...rest}>
        {children}
      </select>
    </label>
  );
}

/** Multi-select chip group (toggle values on/off). */
export function ChipGroup<T extends string>({ options, selected, onToggle, label, render }: { options: readonly T[]; selected: T[]; onToggle: (v: T) => void; label: string; render?: (v: T) => ReactNode }) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap gap-1.5">
      {options.map((o) => {
        const on = selected.includes(o);
        return (
          <button
            key={o}
            aria-pressed={on}
            onClick={() => onToggle(o)}
            className={cn(
              'rounded-full border px-2.5 py-1 text-xs transition',
              on ? 'border-accent/50 bg-accent/10 text-fg' : 'border-line text-subtle hover:border-line-strong hover:text-fg',
            )}
          >
            {render ? render(o) : o}
          </button>
        );
      })}
    </div>
  );
}

export function Toggle({ checked, onChange, label, description }: { checked: boolean; onChange: (v: boolean) => void; label: string; description?: string }) {
  return (
    <div className="flex items-center justify-between gap-4 py-2.5">
      <div>
        <p className="text-sm text-fg">{label}</p>
        {description && <p className="text-xs text-subtle">{description}</p>}
      </div>
      <button
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={cn('relative h-5 w-9 shrink-0 rounded-full transition', checked ? 'bg-accent' : 'bg-line-strong')}
      >
        <span className={cn('absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all', checked ? 'left-[18px]' : 'left-0.5')} />
      </button>
    </div>
  );
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block">
      <span className="label mb-1.5 block">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-subtle">{hint}</span>}
    </label>
  );
}

export const toggleIn = <T,>(list: T[], v: T) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v]);
