import type { ReactNode } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  type TooltipProps,
} from 'recharts';
import type { Severity } from '@/types';
import type { Bucket as FullBucket } from '@/utils/analytics';

/** Works with client-side buckets and the API's /api/analytics/summary buckets. */
type Bucket = Pick<FullBucket, 'label' | 'total' | 'Critical' | 'High' | 'Medium' | 'Low'>;
import { CHART_COLORS, chartTheme, severityColor } from '@/utils/severity';

const axisProps = {
  stroke: chartTheme.axis,
  tick: { fill: chartTheme.axis, fontSize: 11 },
  tickLine: false,
  axisLine: { stroke: chartTheme.grid },
} as const;

/** Shared tooltip: values in text ink, the colored swatch carries identity. */
export function ChartTooltip({ active, payload, label }: TooltipProps<number, string>) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border px-3 py-2 text-xs shadow-xl" style={{ background: chartTheme.tooltipBg, borderColor: chartTheme.tooltipBorder }}>
      {label !== undefined && <p className="mb-1 font-medium text-fg">{label}</p>}
      {payload.map((p) => (
        <p key={String(p.dataKey ?? p.name)} className="flex items-center gap-2 text-muted">
          <span className="inline-block h-2 w-2 rounded-sm" style={{ background: (p.payload?.fill as string) ?? p.color }} />
          {p.name}: <span className="font-mono text-fg">{Number(p.value).toLocaleString()}</span>
        </p>
      ))}
    </div>
  );
}

function legendText(value: ReactNode) {
  return <span style={{ color: '#A3B3C9', fontSize: 12 }}>{value}</span>;
}

/** Event volume over time split into total vs. high+critical. */
export function EventTimelineChart({ data, height = 260 }: { data: Bucket[]; height?: number }) {
  const rows = data.map((b) => ({ label: b.label, 'All events': b.total, 'High + Critical': b.High + b.Critical }));
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={rows} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
        <defs>
          <linearGradient id="gAll" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={CHART_COLORS[0]} stopOpacity={0.35} />
            <stop offset="100%" stopColor={CHART_COLORS[0]} stopOpacity={0} />
          </linearGradient>
          <linearGradient id="gHigh" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={severityColor.Critical} stopOpacity={0.3} />
            <stop offset="100%" stopColor={severityColor.Critical} stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid stroke={chartTheme.grid} strokeDasharray="3 3" vertical={false} />
        <XAxis dataKey="label" {...axisProps} minTickGap={24} />
        <YAxis {...axisProps} allowDecimals={false} />
        <Tooltip content={<ChartTooltip />} cursor={{ stroke: chartTheme.tooltipBorder }} />
        <Legend formatter={legendText} iconType="plainline" wrapperStyle={{ paddingTop: 4 }} />
        <Area type="monotone" dataKey="All events" stroke={CHART_COLORS[0]} strokeWidth={2} fill="url(#gAll)" activeDot={{ r: 4 }} isAnimationActive={false} />
        <Area type="monotone" dataKey="High + Critical" stroke={severityColor.Critical} strokeWidth={2} fill="url(#gHigh)" activeDot={{ r: 4 }} isAnimationActive={false} />
      </AreaChart>
    </ResponsiveContainer>
  );
}

/** Stacked bar of events by severity per bucket. */
export function SeverityStackChart({ data, height = 260 }: { data: Bucket[]; height?: number }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
        <CartesianGrid stroke={chartTheme.grid} strokeDasharray="3 3" vertical={false} />
        <XAxis dataKey="label" {...axisProps} minTickGap={20} />
        <YAxis {...axisProps} allowDecimals={false} />
        <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
        <Legend formatter={legendText} iconType="square" />
        {(['Low', 'Medium', 'High', 'Critical'] as Severity[]).map((s, i, arr) => (
          <Bar key={s} dataKey={s} stackId="sev" fill={severityColor[s]} stroke="#111E32" strokeWidth={1} radius={i === arr.length - 1 ? [4, 4, 0, 0] : 0} isAnimationActive={false} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  );
}

/** Donut with direct-labeled legend list beside it (identity never color-alone). */
export function SeverityDonut({ data: raw, height = 200 }: { data: { name: string; value: number }[]; height?: number }) {
  const data = raw as { name: Severity; value: number }[];
  const total = data.reduce((s, d) => s + d.value, 0);
  return (
    <div className="flex flex-col items-center gap-4">
      <div className="relative w-full max-w-[200px]" style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie data={data} dataKey="value" nameKey="name" innerRadius="62%" outerRadius="92%" paddingAngle={2} stroke="#111E32" strokeWidth={2} isAnimationActive={false}>
              {data.map((d) => (
                <Cell key={d.name} fill={severityColor[d.name]} />
              ))}
            </Pie>
            <Tooltip content={<ChartTooltip />} />
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 grid place-items-center text-center">
          <div>
            <p className="font-mono text-xl font-semibold">{total.toLocaleString()}</p>
            <p className="text-[11px] text-subtle">total</p>
          </div>
        </div>
      </div>
      <ul className="grid w-full grid-cols-2 gap-x-5 gap-y-2">
        {data.map((d) => (
          <li key={d.name} className="flex items-center justify-between gap-2 whitespace-nowrap text-sm">
            <span className="flex items-center gap-2 text-muted">
              <span className="h-2.5 w-2.5 rounded-sm" style={{ background: severityColor[d.name] }} />
              {d.name}
            </span>
            <span className="font-mono text-fg">
              {d.value.toLocaleString()} <span className="text-subtle">({total ? Math.round((d.value / total) * 100) : 0}%)</span>
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Horizontal bars for ranked categories (techniques, sources, assets). Single series, no legend. */
export function RankedBarChart({
  data,
  height,
  color = CHART_COLORS[2],
  colorBy,
  valueLabel = 'Count',
}: {
  data: { name: string; value: number }[];
  height?: number;
  color?: string;
  colorBy?: (name: string) => string;
  valueLabel?: string;
}) {
  const rows = data.map((d) => ({ name: d.name, [valueLabel]: d.value }));
  return (
    <ResponsiveContainer width="100%" height={height ?? Math.max(160, data.length * 34)}>
      <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 16, left: 0, bottom: 0 }} barCategoryGap={6}>
        <CartesianGrid stroke={chartTheme.grid} strokeDasharray="3 3" horizontal={false} />
        <XAxis type="number" {...axisProps} allowDecimals={false} />
        <YAxis type="category" dataKey="name" {...axisProps} width={128} tick={{ fill: '#A3B3C9', fontSize: 11 }} />
        <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
        <Bar dataKey={valueLabel} radius={[0, 4, 4, 0]} isAnimationActive={false} maxBarSize={18}>
          {data.map((d) => (
            <Cell key={d.name} fill={colorBy ? colorBy(d.name) : color} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}

/** Vertical bars for a handful of categories with fixed categorical colours. */
export function CategoryBarChart({ data, height = 240, colors }: { data: { name: string; value: number }[]; height?: number; colors?: string[] }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
        <CartesianGrid stroke={chartTheme.grid} strokeDasharray="3 3" vertical={false} />
        <XAxis dataKey="name" {...axisProps} interval={0} tick={{ fill: chartTheme.axis, fontSize: 11 }} />
        <YAxis {...axisProps} allowDecimals={false} />
        <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
        <Bar dataKey="value" name="Count" radius={[4, 4, 0, 0]} maxBarSize={44} isAnimationActive={false}>
          {data.map((d, i) => (
            <Cell key={d.name} fill={(colors ?? CHART_COLORS)[i % (colors ?? CHART_COLORS).length]} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}
