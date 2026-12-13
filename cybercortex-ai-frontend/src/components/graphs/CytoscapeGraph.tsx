import { forwardRef, useEffect, useImperativeHandle, useRef } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';
import { Bell, Bug, Crosshair, FileSearch, Globe, Monitor, Server, Siren, UserRound, type LucideIcon } from 'lucide-react';
import type { GraphEdge, GraphNode, GraphNodeType } from '@/types';

export const NODE_STYLE: Record<GraphNodeType, { color: string; shape: cytoscape.Css.NodeShape; icon: LucideIcon; size: number }> = {
  User: { color: '#0891B2', shape: 'ellipse', icon: UserRound, size: 34 },
  Device: { color: '#3B82F6', shape: 'round-rectangle', icon: Monitor, size: 34 },
  IP: { color: '#D97706', shape: 'diamond', icon: Globe, size: 34 },
  Event: { color: '#475569', shape: 'ellipse', icon: Bug, size: 24 },
  Alert: { color: '#F97316', shape: 'round-triangle', icon: Bell, size: 32 },
  Finding: { color: '#14B8A6', shape: 'round-tag', icon: FileSearch, size: 30 },
  Incident: { color: '#EF4444', shape: 'round-octagon', icon: Siren, size: 46 },
  Asset: { color: '#059669', shape: 'barrel', icon: Server, size: 34 },
  Technique: { color: '#8B5CF6', shape: 'round-hexagon', icon: Crosshair, size: 32 },
};

const iconUri = (Icon: LucideIcon) =>
  `data:image/svg+xml;utf8,${encodeURIComponent(renderToStaticMarkup(<Icon color="#ffffff" size={24} strokeWidth={2} xmlns="http://www.w3.org/2000/svg" />))}`;
const ICONS = Object.fromEntries(Object.entries(NODE_STYLE).map(([k, v]) => [k, iconUri(v.icon)])) as Record<GraphNodeType, string>;

export interface GraphHandle {
  zoomIn: () => void;
  zoomOut: () => void;
  fit: () => void;
  focus: (id: string) => void;
  relayout: () => void;
}

interface Props {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedId: string | null;
  selectedEdgeId?: string | null;
  highlightNeighbors: boolean;
  showEdgeLabels: boolean;
  onSelect: (id: string | null) => void;
  onSelectEdge?: (id: string | null) => void;
}

export const CytoscapeGraph = forwardRef<GraphHandle, Props>(function CytoscapeGraph({ nodes, edges, selectedId, selectedEdgeId, highlightNeighbors, showEdgeLabels, onSelect, onSelectEdge }, ref) {
  const container = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  const onSelectRef = useRef(onSelect);
  onSelectRef.current = onSelect;
  const onSelectEdgeRef = useRef(onSelectEdge);
  onSelectEdgeRef.current = onSelectEdge;

  const runLayout = () =>
    cy.current
      ?.layout({ name: 'cose', animate: false, padding: 30, nodeRepulsion: () => 14000, idealEdgeLength: () => 85, gravity: 0.35, numIter: 1500, randomize: false } as cytoscape.LayoutOptions)
      .run();

  useEffect(() => {
    const instance = cytoscape({
      container: container.current,
      minZoom: 0.2,
      maxZoom: 3,
      wheelSensitivity: 0.25,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(color)',
            shape: 'data(shape)' as never,
            width: 'data(size)',
            height: 'data(size)',
            'background-image': 'data(icon)',
            'background-width': '55%',
            'background-height': '55%',
            label: 'data(label)',
            color: '#CBD5E1',
            'font-size': 11,
            'text-valign': 'bottom',
            'text-margin-y': 4,
            'text-max-width': '110px',
            'text-wrap': 'ellipsis',
            'border-width': 2,
            'border-color': '#0D1729',
            'text-background-color': '#080F1E',
            'text-background-opacity': 0.7,
            'text-background-padding': '1px',
          },
        },
        {
          selector: 'edge',
          style: {
            width: 1.4,
            'line-color': '#2B4066',
            'target-arrow-color': '#2B4066',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 0.8,
            'curve-style': 'bezier',
            'font-size': 8,
            color: '#7488A6',
            'text-rotation': 'autorotate',
            'text-background-color': '#080F1E',
            'text-background-opacity': 0.85,
            'text-background-padding': '1px',
          },
        },
        { selector: 'edge.labeled', style: { label: 'data(label)' } },
        { selector: 'edge.inferred', style: { 'line-style': 'dashed', 'line-color': '#6D5BB0', 'target-arrow-color': '#6D5BB0' } },
        { selector: 'edge.inventory', style: { 'line-style': 'dotted' } },
        { selector: 'edge.edge-selected', style: { 'line-color': '#00D9FF', 'target-arrow-color': '#00D9FF', width: 3, label: 'data(label)', color: '#A5F3FC' } },
        { selector: 'node.selected', style: { 'border-color': '#00D9FF', 'border-width': 4, 'underlay-color': '#00D9FF', 'underlay-opacity': 0.25, 'underlay-padding': 6 } as never },
        { selector: 'node.neighbor', style: { 'border-color': '#7DD3FC', 'border-width': 3 } },
        { selector: 'edge.neighbor', style: { 'line-color': '#00D9FF', 'target-arrow-color': '#00D9FF', width: 2.2, label: 'data(label)', color: '#A5F3FC' } },
        { selector: '.faded', style: { opacity: 0.12 } },
      ],
    });
    instance.on('tap', 'node', (e) => {
      onSelectEdgeRef.current?.(null);
      onSelectRef.current(e.target.id());
    });
    instance.on('tap', 'edge', (e) => {
      onSelectRef.current(null);
      onSelectEdgeRef.current?.(e.target.id());
    });
    instance.on('tap', (e) => {
      if (e.target !== instance) return;
      onSelectRef.current(null);
      onSelectEdgeRef.current?.(null);
    });
    cy.current = instance;
    return () => instance.destroy();
  }, []);

  // Replace elements whenever the filtered set changes.
  useEffect(() => {
    const c = cy.current;
    if (!c) return;
    const els: ElementDefinition[] = [
      ...nodes.map((n) => ({ data: { id: n.id, label: n.label, color: NODE_STYLE[n.type].color, shape: NODE_STYLE[n.type].shape, size: NODE_STYLE[n.type].size, icon: ICONS[n.type] } })),
      ...edges.map((e) => ({ data: { id: e.id, source: e.source, target: e.target, label: e.label }, classes: e.basis === 'inferred' || e.basis === 'agent' ? 'inferred' : e.basis === 'inventory' ? 'inventory' : '' })),
    ];
    c.batch(() => {
      c.elements().remove();
      c.add(els);
    });
    runLayout();
    c.fit(undefined, 30);
  }, [nodes, edges]);

  useEffect(() => {
    const c = cy.current;
    if (!c) return;
    c.batch(() => {
      c.edges().toggleClass('labeled', showEdgeLabels);
      c.elements().removeClass('selected neighbor faded edge-selected');
      if (selectedEdgeId) c.getElementById(selectedEdgeId).addClass('edge-selected');
      if (!selectedId) return;
      const n = c.getElementById(selectedId);
      if (n.empty()) return;
      n.addClass('selected');
      if (highlightNeighbors) {
        const hood = n.closedNeighborhood();
        hood.not(n).addClass('neighbor');
        c.elements().not(hood).addClass('faded');
      }
    });
  }, [selectedId, selectedEdgeId, highlightNeighbors, showEdgeLabels, nodes, edges]);

  useImperativeHandle(ref, () => ({
    zoomIn: () => cy.current?.zoom({ level: cy.current.zoom() * 1.25, renderedPosition: { x: cy.current.width() / 2, y: cy.current.height() / 2 } }),
    zoomOut: () => cy.current?.zoom({ level: cy.current.zoom() / 1.25, renderedPosition: { x: cy.current.width() / 2, y: cy.current.height() / 2 } }),
    fit: () => cy.current?.fit(undefined, 30),
    focus: (id: string) => {
      const n = cy.current?.getElementById(id);
      if (n && n.nonempty()) cy.current?.animate({ center: { eles: n }, zoom: 1.4 }, { duration: 300 });
    },
    relayout: () => {
      runLayout();
      cy.current?.fit(undefined, 30);
    },
  }));

  return <div ref={container} className="grid-bg h-full w-full" role="img" aria-label="Cybersecurity knowledge graph. Use the entity list and search to navigate with a keyboard." />;
});
