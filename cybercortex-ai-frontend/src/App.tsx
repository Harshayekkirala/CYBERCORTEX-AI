import { lazy } from 'react';
import { Link, Route, Routes } from 'react-router-dom';
import { AppLayout } from '@/components/layout/AppLayout';
import { EmptyState } from '@/components/ui/States';
import { Button } from '@/components/ui/Button';

const Dashboard = lazy(() => import('@/pages/Dashboard'));
const LiveMonitoring = lazy(() => import('@/pages/LiveMonitoring'));
const SecurityEvents = lazy(() => import('@/pages/SecurityEvents'));
const ThreatDetection = lazy(() => import('@/pages/ThreatDetection'));
const Incidents = lazy(() => import('@/pages/Incidents'));
const IncidentDetail = lazy(() => import('@/pages/IncidentDetail'));
const AgentCenter = lazy(() => import('@/pages/AgentCenter'));
const KnowledgeGraph = lazy(() => import('@/pages/KnowledgeGraph'));
const AttackPaths = lazy(() => import('@/pages/AttackPaths'));
const ThreatIntelligence = lazy(() => import('@/pages/ThreatIntelligence'));
const ExplainableAI = lazy(() => import('@/pages/ExplainableAI'));
const Reports = lazy(() => import('@/pages/Reports'));
const Analytics = lazy(() => import('@/pages/Analytics'));
const CaseStudy = lazy(() => import('@/pages/CaseStudy'));
const Settings = lazy(() => import('@/pages/Settings'));
const DataSources = lazy(() => import('@/pages/DataSources'));
const Evaluation = lazy(() => import('@/pages/Evaluation'));

function NotFound() {
  return (
    <div className="card mx-auto mt-10 max-w-lg">
      <EmptyState
        title="Page not found"
        hint="The page you requested does not exist in CyberCortex AI."
        action={
          <Link to="/">
            <Button variant="primary" size="sm" className="mt-2">
              Back to dashboard
            </Button>
          </Link>
        }
      />
    </div>
  );
}

export default function App() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route index element={<Dashboard />} />
        <Route path="monitoring" element={<LiveMonitoring />} />
        <Route path="events" element={<SecurityEvents />} />
        <Route path="threats" element={<ThreatDetection />} />
        <Route path="incidents" element={<Incidents />} />
        <Route path="incidents/:id" element={<IncidentDetail />} />
        <Route path="agents" element={<AgentCenter />} />
        <Route path="knowledge-graph" element={<KnowledgeGraph />} />
        <Route path="attack-paths" element={<AttackPaths />} />
        <Route path="threat-intel" element={<ThreatIntelligence />} />
        <Route path="explainable-ai" element={<ExplainableAI />} />
        <Route path="reports" element={<Reports />} />
        <Route path="analytics" element={<Analytics />} />
        <Route path="case-study" element={<CaseStudy />} />
        <Route path="data-sources" element={<DataSources />} />
        <Route path="evaluation" element={<Evaluation />} />
        <Route path="settings" element={<Settings />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
