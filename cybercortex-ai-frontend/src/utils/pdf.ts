import type { InvestigationReport } from './report';
import { formatDateTime } from './format';

/** Client-side PDF export (jsPDF + autotable), loaded on demand to keep the main bundle small. */
export async function exportReportPdf(r: InvestigationReport) {
  const [{ jsPDF }, { default: autoTable }] = await Promise.all([import('jspdf'), import('jspdf-autotable')]);
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const W = doc.internal.pageSize.getWidth();
  const M = 40;
  let y = 0;

  const header = () => {
    doc.setFillColor(8, 15, 30);
    doc.rect(0, 0, W, 64, 'F');
    doc.setTextColor(0, 217, 255);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(15);
    doc.text('CyberCortex AI — Investigation Report', M, 30);
    doc.setFontSize(9);
    doc.setTextColor(200, 210, 225);
    doc.setFont('helvetica', 'normal');
    doc.text(`${r.reportId} · ${r.incidentId} · generated ${formatDateTime(r.generatedAt)} · ${r.dataClassification}`, M, 48);
    y = 90;
  };

  const ensure = (h: number) => {
    if (y + h > doc.internal.pageSize.getHeight() - 50) {
      doc.addPage();
      y = 50;
    }
  };

  const section = (title: string) => {
    ensure(40);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(20, 30, 50);
    doc.text(title, M, y);
    doc.setDrawColor(0, 170, 210);
    doc.line(M, y + 4, W - M, y + 4);
    y += 20;
  };

  const para = (text: string) => {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.setTextColor(40, 45, 60);
    const lines = doc.splitTextToSize(text, W - 2 * M) as string[];
    lines.forEach((l) => {
      ensure(14);
      doc.text(l, M, y);
      y += 13;
    });
    y += 6;
  };

  const table = (head: string[], body: (string | number)[][]) => {
    autoTable(doc, {
      startY: y,
      head: [head],
      body,
      margin: { left: M, right: M },
      styles: { fontSize: 8, cellPadding: 4, overflow: 'linebreak' },
      headStyles: { fillColor: [17, 30, 50], textColor: [0, 217, 255] },
      alternateRowStyles: { fillColor: [244, 247, 251] },
    });
    y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 16;
  };

  header();
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  doc.setTextColor(20, 30, 50);
  (doc.splitTextToSize(r.title, W - 2 * M) as string[]).forEach((l) => {
    doc.text(l, M, y);
    y += 16;
  });
  y += 4;
  table(['Incident ID', 'Severity', 'Risk score', 'Detection time', 'Status', 'Author'], [[r.incidentId, r.severity, r.riskScore, formatDateTime(r.detectionTime), r.status, r.author]]);

  section('Executive Summary');
  para(r.executiveSummary);
  section('Affected Assets');
  para(r.affectedAssets.join(', '));
  section('Correlated Events');
  table(['Event', 'Time', 'Source', 'Type', 'Severity', 'Device'], r.correlatedEvents.map((e) => [e.id, formatDateTime(e.timestamp), e.source, e.type, e.severity, e.device]));
  section('Investigation Timeline');
  table(['Time', 'Entry', 'Detail'], r.timeline.map((t) => [formatDateTime(t.time), t.title, t.detail]));
  section('Agent Findings (simulated)');
  table(['Agent', 'Finding', 'Conf.'], r.agentFindings.map((f) => [f.agent, f.finding, `${f.confidence}%`]));
  section('MITRE ATT&CK Mapping');
  table(['Technique', 'Name', 'Tactic'], r.mitre.map((m) => [m.id, m.name, m.tactic]));
  section('Attack Path');
  table(['#', 'Tactic', 'Status', 'Techniques'], r.attackPath.map((s, i) => [i + 1, s.tactic, s.observed ? 'Observed' : 'Hypothesised', s.techniques.join(', ') || '—']));
  section('Evidence');
  table(['Evidence', 'Detail', 'Event', 'Weight'], r.evidence.map((e) => [e.title, e.detail, e.eventId ?? '—', `${Math.round(e.weight * 100)}%`]));
  section('Risk Assessment');
  table(['Factor', 'Score (0-10)', 'Detail'], r.riskAssessment.map((f) => [f.factor, f.score.toFixed(1), f.detail]));
  section('Recommended Actions');
  table(['Priority', 'Action', 'Rationale'], r.recommendations.map((x) => [x.priority, x.action, x.rationale]));
  section('Analyst Notes');
  if (r.analystNotes.length) table(['Author', 'Time', 'Note'], r.analystNotes.map((n) => [n.author, formatDateTime(n.createdAt), n.text]));
  else para('No analyst notes recorded.');

  const pages = doc.getNumberOfPages();
  for (let i = 1; i <= pages; i++) {
    doc.setPage(i);
    doc.setFontSize(8);
    doc.setTextColor(120, 130, 150);
    doc.text(`Synthetic demonstration data — not real incident telemetry · page ${i}/${pages}`, M, doc.internal.pageSize.getHeight() - 24);
  }
  doc.save(`${r.reportId}_${r.incidentId}.pdf`);
}
