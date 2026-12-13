import {
  Activity,
  BarChart3,
  BrainCircuit,
  Database,
  FileText,
  FlaskConical,
  FlaskRound,
  HardDriveUpload,
  GitBranch,
  Globe2,
  LayoutDashboard,
  Network,
  Radio,
  Settings,
  ShieldAlert,
  Siren,
  Sparkles,
  type LucideIcon,
} from 'lucide-react';

export interface NavItem {
  path: string;
  label: string;
  icon: LucideIcon;
}

export const NAV_SECTIONS: { title: string; items: NavItem[] }[] = [
  {
    title: 'Operations',
    items: [
      { path: '/', label: 'Overview Dashboard', icon: LayoutDashboard },
      { path: '/data-sources', label: 'Data Sources & Imports', icon: HardDriveUpload },
      { path: '/monitoring', label: 'Event Replay Monitoring', icon: Radio },
      { path: '/events', label: 'Security Events & Logs', icon: Database },
      { path: '/threats', label: 'Threat Detection', icon: ShieldAlert },
      { path: '/incidents', label: 'Incident Management', icon: Siren },
    ],
  },
  {
    title: 'Intelligence',
    items: [
      { path: '/agents', label: 'Multi-Agent AI Center', icon: BrainCircuit },
      { path: '/knowledge-graph', label: 'Knowledge Graph', icon: Network },
      { path: '/attack-paths', label: 'Attack Path Analysis', icon: GitBranch },
      { path: '/threat-intel', label: 'Threat Intelligence', icon: Globe2 },
      { path: '/explainable-ai', label: 'Explainable AI', icon: Sparkles },
    ],
  },
  {
    title: 'Reporting',
    items: [
      { path: '/reports', label: 'Investigation Reports', icon: FileText },
      { path: '/analytics', label: 'Analytics', icon: BarChart3 },
      { path: '/evaluation', label: 'Research Evaluation', icon: FlaskRound },
      { path: '/case-study', label: 'Case Study Walkthrough', icon: FlaskConical },
      { path: '/settings', label: 'Settings', icon: Settings },
    ],
  },
];

export const ALL_NAV = NAV_SECTIONS.flatMap((s) => s.items);
export const PAGE_ICON_FALLBACK = Activity;
