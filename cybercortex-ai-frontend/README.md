# CyberCortex AI — Frontend

**CyberCortex AI: A Cognitive Multi-Agent Framework for Predictive and Explainable Cyber Defense**

An enterprise-style Security Operations Center (SOC) frontend built with React, TypeScript and Vite. Every page reads from the CyberCortex FastAPI backend (`../cybercortex-ai-backend`); there is no bundled or mock dataset.

## Quick start

Requires Node.js 20+ and the backend running on `127.0.0.1:8000` (see the backend README: `cybercortex demo` then `cybercortex serve`).

```bash
npm ci
npm run dev        # http://localhost:5173
npm run build      # type-check + production build
npm run preview    # serve the production build
```

Copy `.env.example` to `.env` to change configuration:

```env
VITE_API_BASE_URL=http://127.0.0.1:8000
```

If the backend is unreachable, pages show an error state with a retry button; the sidebar shows the connection status and the active dataset.

## Tech stack

React 18 · TypeScript · Vite · Tailwind CSS v4 · React Router · TanStack Query · Zustand · Axios · Recharts · React Flow (`@xyflow/react`) · Cytoscape.js · Framer Motion · jsPDF · Lucide icons

## Modules

| Route | Module | Highlights |
|---|---|---|
| `/` | Overview Dashboard | 6 KPI cards, threat timeline (24h/7d/30d), severity donut, live events, agent activity, recent incidents, ATT&CK overview |
| `/data-sources` | Data Sources & Imports | Datasets with provenance and file hashes, synthetic generation, CIC-IDS2017 import, MSCAD registration, CSV/JSON upload with column mapping, import jobs and rejected rows |
| `/monitoring` | Event Replay Monitoring | Chronological replay of stored backend events (not live capture), pause/resume, filters, event drawer |
| `/events` | Security Events & Logs | Advanced search (`user:` `ip:` `device:` `incident:` `mitre:` `type:`), sorting, pagination, raw + normalized JSON, related incidents, CSV export, pipeline stages |
| `/threats` | Threat Detection | 9 threat categories, confidence & risk, ATT&CK mappings, evidence and investigation panel |
| `/incidents`, `/incidents/:id` | Incident Management | Status tabs, filters, 7 detail tabs (Overview, Timeline, Evidence, Related Entities, AI Agent Findings, Attack Path, Recommendations), editable status/assignee, analyst notes |
| `/agents` | Multi-Agent AI Center | 6 agents, React Flow workflow, recorded agent runs; **Run Investigation** calls `POST /api/agents/investigate` and steps through the recorded outputs |
| `/knowledge-graph` | Knowledge Graph | Cytoscape graph with incident / entity-type / relationship / time filters; clicking a node or edge shows its evidence events, method and provenance |
| `/attack-paths` | Attack Path Analysis | Time-ordered path; transitions marked observed / inferred; hypothetical next stages only where the topology allows them |
| `/threat-intel` | Threat Intelligence | IOC search, type/source/confidence filters, ATT&CK technique panel, linked incidents |
| `/explainable-ai` | Explainable AI | Observations, inferences and benign context kept separate; template engine by default, optional validated LLM; analyst rubric reviews |
| `/reports` | Investigation Reports | Backend-generated reports, JSON and printable HTML export, PDF export |
| `/analytics` | Analytics | 8 chart families with range/source/severity filters, data export |
| `/case-study` | Case Study Simulation | Steps built from the flagship synthetic incident as the backend reconstructed it; risk per step from prefix replay |
| `/evaluation` | Research Evaluation | Stored evaluation runs (synthetic A/B/C + ablations, CIC-IDS2017, MSCAD) with config, hashes and environment |
| `/settings` | Settings | Profile, theme & accent, notifications, log display, replay speed, backend/dataset information |

Global features: collapsible sidebar, mobile navigation, `Ctrl/⌘ + K` global search, notification center, user menu, loading skeletons, empty and error states.

## Project structure

```text
src/
├── components/
│   ├── agents/       Agent workflow graph and metadata
│   ├── charts/       Recharts wrappers (shared palette + tooltip)
│   ├── events/       Event table columns and detail drawer
│   ├── graphs/       Cytoscape knowledge graph, React Flow attack path
│   ├── incidents/    Incident timeline
│   ├── layout/       App shell: sidebar, top bar, search, notifications
│   └── ui/           Card, Badge, Button, DataTable, Drawer/Modal, Tabs, form controls, states
├── hooks/            TanStack Query hooks for every endpoint (useApi.ts), table state, agent-run playback
├── pages/            One file per route
├── services/         HTTP client (api.ts) and the typed `api` object (index.ts)
├── store/            Zustand store for UI-only state (settings, notifications); incidents, notes, reviews and reports live in the backend
├── types/            Domain interfaces
└── utils/            Formatting, analytics, CSV/JSON download, PDF export, report builder
```

## Backend integration

All requests go through `src/services/api.ts` to `VITE_API_BASE_URL`. Server state is cached with TanStack Query (`src/hooks/useApi.ts`) and invalidated after mutations (status changes, notes, analysis runs, imports). Response shapes are defined in `src/types/index.ts`; the full endpoint list is in the backend's `docs/API.md` and at `http://127.0.0.1:8000/docs`. No API keys or secrets are stored in the frontend.

## Data and honesty notes

- The default dataset is **synthetic** (fictional Northwind Health Services; RFC 1918 / RFC 5737 addresses; `.example` domains). A yellow banner marks synthetic data on every page.
- Agents are deterministic analysis code in the backend. No LLM is called unless one is configured on the backend and selected on the Explainable AI page; LLM output is validated and falls back to the template.
- Contribution weights are finding-confidence shares (a documented heuristic), not SHAP or LIME attributions.
- Hypothetical next stages come from the asset topology and an ATT&CK compatibility table; they are labelled hypothetical and never shown as observed.
- The case study is *inspired by* the publicly reported 2024 Change Healthcare incident. Its events are generated, not historical records.
- Incident edits, notes, reviews and reports are stored in the backend database (SQLite). *Settings → Clear local UI state* clears only browser-side notifications and playback state.
