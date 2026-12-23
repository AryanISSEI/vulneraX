import React, { useEffect, useState, useCallback } from 'react';
import {
  ReactFlow,
  MiniMap,
  Controls,
  Background,
  useNodesState,
  useEdgesState,
  MarkerType,
  Panel,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import dagre from '@dagrejs/dagre';
import { motion, AnimatePresence } from 'framer-motion';
import { ShieldAlert, Wifi, Lock, Globe, X, AlertTriangle, ShieldCheck } from 'lucide-react';

const NODE_WIDTH = 180;
const NODE_HEIGHT = 70;
const HIGH_RISK_PORTS = [21, 23, 445, 1433, 3306, 3389, 5432, 6379, 27017];

function getLayoutedElements(nodes, edges, direction = 'TB') {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir: direction, nodesep: 60, ranksep: 100, edgesep: 30 });

  nodes.forEach((node) => {
    g.setNode(node.id, { width: node.width || NODE_WIDTH, height: node.height || NODE_HEIGHT });
  });

  edges.forEach((edge) => {
    g.setEdge(edge.source, edge.target);
  });

  dagre.layout(g);

  const layoutedNodes = nodes.map((node) => {
    const nodeWithPosition = g.node(node.id);
    return {
      ...node,
      position: {
        x: nodeWithPosition.x - (node.width || NODE_WIDTH) / 2,
        y: nodeWithPosition.y - (node.height || NODE_HEIGHT) / 2,
      },
    };
  });

  return { nodes: layoutedNodes, edges };
}

function normalizeHeaders(headers) {
  if (Array.isArray(headers)) {
    return {
      present: headers.filter((h) => h.present).map((h) => h.name),
      missing: headers.filter((h) => !h.present).map((h) => h.name),
    };
  }
  if (headers && typeof headers === 'object') {
    const keys = Object.keys(headers);
    const criticalHeaders = ['Content-Security-Policy', 'X-Frame-Options', 'Strict-Transport-Security', 'X-Content-Type-Options'];
    const missing = criticalHeaders.filter((h) => !keys.some((k) => k.toLowerCase() === h.toLowerCase()));
    return { present: keys, missing };
  }
  return { present: [], missing: [] };
}

export default function AttackGraph({ scanResult }) {
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [selectedNode, setSelectedNode] = useState(null);

  useEffect(() => {
    if (!scanResult) {
      setNodes([]);
      setEdges([]);
      return;
    }

    const newNodes = [];
    const newEdges = [];

    // ── Target Node (Root) ──
    newNodes.push({
      id: 'target',
      data: {
        label: (
          <div className="text-center font-bold px-3 py-1">
            <div className="text-xs uppercase tracking-widest text-rose-300 font-mono">TARGET APEX</div>
            <div className="text-sm font-black text-white">{scanResult.target}</div>
          </div>
        ),
        nodeType: 'target',
        details: { target: scanResult.target },
      },
      style: {
        background: 'linear-gradient(135deg, rgba(244, 63, 94, 0.35), rgba(139, 92, 246, 0.35))',
        border: '2px solid rgba(244, 63, 94, 0.6)',
        borderRadius: '16px',
        padding: '12px',
        color: '#fff',
        boxShadow: '0 0 25px rgba(244, 63, 94, 0.35)',
      },
    });

    // ── Header Security Node ──
    if (scanResult.headers && (Array.isArray(scanResult.headers) ? scanResult.headers.length > 0 : Object.keys(scanResult.headers).length > 0)) {
      const { present, missing } = normalizeHeaders(scanResult.headers);
      const headerColor = missing.length === 0 ? '#10b981' : missing.length <= 2 ? '#f59e0b' : '#ef4444';

      newNodes.push({
        id: 'headers',
        data: {
          label: (
            <div className="text-center">
              <div className="text-[10px] font-bold uppercase tracking-wider" style={{ color: headerColor }}>Headers</div>
              <div className="text-xs text-white">{present.length} present</div>
              {missing.length > 0 && (
                <div className="text-[10px] text-amber-400">{missing.length} missing</div>
              )}
            </div>
          ),
          nodeType: 'headers',
          details: { present, missing },
        },
        style: {
          background: `${headerColor}10`,
          border: `1px solid ${headerColor}66`,
          borderRadius: '12px',
          padding: '10px',
          color: '#fff',
          width: 140,
        },
        width: 140,
      });

      newEdges.push({
        id: 'e-target-headers',
        source: 'target',
        target: 'headers',
        style: { stroke: headerColor },
        markerEnd: { type: MarkerType.ArrowClosed, color: headerColor },
      });
    }

    // ── SSL/TLS Node ──
    if (scanResult.ssl && (scanResult.ssl.tls_version || scanResult.ssl.issues?.length > 0)) {
      const hasIssues = Boolean(scanResult.ssl.issues?.length > 0 || scanResult.ssl.weak_cipher);
      const sslColor = scanResult.ssl.tls_version && !hasIssues ? '#10b981' : hasIssues ? '#f59e0b' : '#ef4444';

      newNodes.push({
        id: 'ssl',
        data: {
          label: (
            <div className="text-center">
              <div className="text-[10px] font-bold uppercase tracking-wider" style={{ color: sslColor }}>SSL/TLS</div>
              <div className="text-xs text-white">{scanResult.ssl.tls_version || 'No TLS'}</div>
              {hasIssues && (
                <div className="text-[10px] text-amber-400">{scanResult.ssl.issues?.length || 1} issue(s)</div>
              )}
            </div>
          ),
          nodeType: 'ssl',
          details: scanResult.ssl,
        },
        style: {
          background: `${sslColor}10`,
          border: `1px solid ${sslColor}66`,
          borderRadius: '12px',
          padding: '10px',
          color: '#fff',
          width: 140,
        },
        width: 140,
      });

      newEdges.push({
        id: 'e-target-ssl',
        source: 'target',
        target: 'ssl',
        style: { stroke: sslColor },
        markerEnd: { type: MarkerType.ArrowClosed, color: sslColor },
      });
    }

    // ── Port Nodes ──
    if (scanResult.ports?.length > 0) {
      newNodes.push({
        id: 'ports-cluster',
        data: {
          label: (
            <div className="text-center">
              <div className="text-[10px] font-bold uppercase tracking-wider text-cyan-400">Open Ports</div>
              <div className="text-xs text-white">{scanResult.ports.length} discovered</div>
            </div>
          ),
          nodeType: 'cluster',
        },
        style: {
          background: 'rgba(6, 182, 212, 0.05)',
          border: '1px solid rgba(6, 182, 212, 0.3)',
          borderRadius: '12px',
          padding: '10px',
          color: '#fff',
          width: 140,
        },
        width: 140,
      });

      newEdges.push({
        id: 'e-target-ports',
        source: 'target',
        target: 'ports-cluster',
        style: { stroke: 'rgba(6, 182, 212, 0.4)' },
        markerEnd: { type: MarkerType.ArrowClosed, color: '#06b6d4' },
      });

      scanResult.ports.forEach((port, index) => {
        const isRisky = HIGH_RISK_PORTS.includes(port.port);
        const portColor = isRisky ? '#ef4444' : '#8b5cf6';
        const portNodeId = `port-${index}`;

        newNodes.push({
          id: portNodeId,
          data: {
            label: (
              <div className="text-center text-xs">
                <div className="font-bold text-white">Port {port.port}</div>
                <div className="text-[10px] font-mono" style={{ color: isRisky ? '#fca5a5' : '#c4b5fd' }}>
                  {port.service || 'open'}
                </div>
              </div>
            ),
            nodeType: 'port',
            details: port,
          },
          style: {
            background: `${portColor}22`,
            border: `1.5px solid ${portColor}88`,
            borderRadius: '50%',
            padding: '12px',
            color: '#fff',
            width: 82,
            height: 82,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            boxShadow: `0 0 15px ${portColor}40`,
          },
          width: 82,
          height: 82,
        });

        newEdges.push({
          id: `e-ports-${portNodeId}`,
          source: 'ports-cluster',
          target: portNodeId,
          style: { stroke: `${portColor}88`, strokeWidth: 1.5 },
        });
      });
    }

    // ── Vulnerability Nodes ──
    if (scanResult.vulnerabilities?.length > 0) {
      newNodes.push({
        id: 'vulns-cluster',
        data: {
          label: (
            <div className="text-center">
              <div className="text-[10px] font-bold uppercase tracking-wider text-red-400">Vulnerabilities</div>
              <div className="text-xs text-white">{scanResult.vulnerabilities.length} found</div>
            </div>
          ),
          nodeType: 'cluster',
        },
        style: {
          background: 'rgba(239, 68, 68, 0.05)',
          border: '1px solid rgba(239, 68, 68, 0.3)',
          borderRadius: '12px',
          padding: '10px',
          color: '#fff',
          width: 140,
        },
        width: 140,
      });

      newEdges.push({
        id: 'e-target-vulns',
        source: 'target',
        target: 'vulns-cluster',
        style: { stroke: '#ef4444' },
        markerEnd: { type: MarkerType.ArrowClosed, color: '#ef4444' },
        animated: true,
      });

      scanResult.vulnerabilities.forEach((vuln, index) => {
        const vulnNodeId = `vuln-${index}`;
        const sev = vuln.severity?.toLowerCase() || 'info';
        let color = '#3b82f6';
        if (sev === 'high') color = '#fb923c';
        if (sev === 'medium') color = '#d946ef';
        if (sev === 'critical') color = '#f43f5e';
        if (sev === 'info') color = '#6b7280';

        newNodes.push({
          id: vulnNodeId,
          data: {
            label: (
              <div className="text-center">
                <div className="font-semibold text-[10px] uppercase tracking-wider" style={{ color }}>{sev}</div>
                <div className="text-xs truncate max-w-[140px] text-white">{vuln.name}</div>
              </div>
            ),
            nodeType: 'vulnerability',
            details: vuln,
          },
          style: {
            background: `${color}15`,
            border: `1px solid ${color}60`,
            borderRadius: '10px',
            padding: '10px',
            color: '#fff',
            width: 165,
          },
          width: 165,
        });

        newEdges.push({
          id: `e-vulns-${vulnNodeId}`,
          source: 'vulns-cluster',
          target: vulnNodeId,
          style: { stroke: color },
          animated: sev === 'critical' || sev === 'high',
          markerEnd: { type: MarkerType.ArrowClosed, color },
        });
      });
    }

    const { nodes: layoutedNodes, edges: layoutedEdges } = getLayoutedElements(newNodes, newEdges, 'TB');
    setNodes(layoutedNodes);
    setEdges(layoutedEdges);
  }, [scanResult, setNodes, setEdges]);

  const onNodeClick = useCallback((_event, node) => {
    if (node.data.nodeType !== 'cluster') {
      setSelectedNode(node);
    }
  }, []);

  if (!scanResult) {
    return (
      <div className="flex h-full items-center justify-center text-muted-foreground font-mono text-xs uppercase tracking-wider">
        No telemetry available for attack graph
      </div>
    );
  }

  return (
    <div style={{ width: '100%', height: '100%' }} className="relative">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={onNodeClick}
        fitView
        colorMode="dark"
        minZoom={0.3}
        maxZoom={2}
      >
        <Controls />
        <MiniMap nodeStrokeWidth={3} zoomable pannable className="!bg-background/80 !border-border !rounded-lg" />
        <Background variant="dots" gap={16} size={1.2} color="rgba(244, 63, 94, 0.2)" />

        {/* Legend */}
        <Panel position="top-right">
          <div className="bg-background/90 backdrop-blur-md border border-border rounded-xl p-3 text-xs space-y-1.5 shadow-lg">
            <div className="font-bold text-foreground mb-2 text-[10px] uppercase tracking-wider">Legend</div>
            <div className="flex items-center gap-2">
              <span className="w-3 h-3 rounded-full bg-cyan-500/30 border border-cyan-500"></span>
              <span className="text-muted-foreground">Target / Ports</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-3 h-3 rounded-full bg-red-500/30 border border-red-500"></span>
              <span className="text-muted-foreground">Vulnerabilities / Risk</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-3 h-3 rounded-full bg-emerald-500/30 border border-emerald-500"></span>
              <span className="text-muted-foreground">Secure / Safe</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-3 h-3 rounded-full bg-amber-500/30 border border-amber-500"></span>
              <span className="text-muted-foreground">Warning</span>
            </div>
          </div>
        </Panel>
      </ReactFlow>

      {/* Node Detail Sidebar */}
      <AnimatePresence>
        {selectedNode && (
          <motion.div
            initial={{ opacity: 0, x: 20 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: 20 }}
            className="absolute top-2 right-2 w-72 bg-background/95 backdrop-blur-md border border-border rounded-xl shadow-2xl z-50 overflow-hidden"
          >
            <div className="p-4">
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-sm font-bold text-foreground capitalize flex items-center gap-2">
                  {selectedNode.data.nodeType === 'vulnerability' && <ShieldAlert className="h-4 w-4 text-red-400" />}
                  {selectedNode.data.nodeType === 'port' && <Wifi className="h-4 w-4 text-cyan-400" />}
                  {selectedNode.data.nodeType === 'ssl' && <Lock className="h-4 w-4 text-amber-400" />}
                  {selectedNode.data.nodeType === 'headers' && <Globe className="h-4 w-4 text-blue-400" />}
                  {selectedNode.data.nodeType === 'target' && <Globe className="h-4 w-4 text-cyan-400" />}
                  {selectedNode.data.nodeType}
                </h3>
                <button onClick={() => setSelectedNode(null)} className="p-1 rounded-md hover:bg-foreground/10 transition-colors">
                  <X className="h-4 w-4 text-muted-foreground" />
                </button>
              </div>
              <div className="space-y-2 text-xs">
                {selectedNode.data.nodeType === 'target' && (
                  <div className="p-2 rounded-lg bg-foreground/5 border border-border">
                    <span className="font-mono text-foreground">{selectedNode.data.details.target}</span>
                  </div>
                )}
                {selectedNode.data.nodeType === 'port' && (
                  <>
                    <div className="flex justify-between p-2 rounded-lg bg-foreground/5 border border-border">
                      <span className="text-muted-foreground">Port</span>
                      <span className="font-mono font-bold text-foreground">{selectedNode.data.details.port}</span>
                    </div>
                    <div className="flex justify-between p-2 rounded-lg bg-foreground/5 border border-border">
                      <span className="text-muted-foreground">Service</span>
                      <span className="font-mono text-foreground">{selectedNode.data.details.service || 'unknown'}</span>
                    </div>
                    <div className="flex justify-between p-2 rounded-lg bg-foreground/5 border border-border">
                      <span className="text-muted-foreground">State</span>
                      <span className="text-emerald-500 font-semibold">{selectedNode.data.details.state || 'open'}</span>
                    </div>
                    {selectedNode.data.details.banner && (
                      <div className="p-2 rounded-lg bg-foreground/5 border border-border">
                        <span className="text-muted-foreground block mb-1">Banner</span>
                        <span className="font-mono text-foreground text-[10px] break-all">{selectedNode.data.details.banner}</span>
                      </div>
                    )}
                  </>
                )}
                {selectedNode.data.nodeType === 'vulnerability' && (
                  <>
                    <div className="p-2 rounded-lg bg-foreground/5 border border-border">
                      <span className="font-semibold text-foreground">{selectedNode.data.details.name}</span>
                    </div>
                    <div className="flex justify-between p-2 rounded-lg bg-foreground/5 border border-border">
                      <span className="text-muted-foreground">Severity</span>
                      <span className={`font-bold uppercase ${
                        selectedNode.data.details.severity?.toLowerCase() === 'critical' ? 'text-rose-500' :
                        selectedNode.data.details.severity?.toLowerCase() === 'high' ? 'text-orange-400' :
                        selectedNode.data.details.severity?.toLowerCase() === 'medium' ? 'text-fuchsia-400' : 'text-blue-400'
                      }`}>{selectedNode.data.details.severity}</span>
                    </div>
                    {selectedNode.data.details.description && (
                      <div className="p-2 rounded-lg bg-foreground/5 border border-border">
                        <span className="text-muted-foreground block mb-1">Description</span>
                        <span className="text-foreground/80 text-[11px] leading-relaxed">{selectedNode.data.details.description}</span>
                      </div>
                    )}
                  </>
                )}
                {selectedNode.data.nodeType === 'ssl' && (
                  <>
                    <div className="flex justify-between p-2 rounded-lg bg-foreground/5 border border-border">
                      <span className="text-muted-foreground">TLS Version</span>
                      <span className="font-mono text-foreground">{selectedNode.data.details.tls_version || 'None'}</span>
                    </div>
                    {selectedNode.data.details.days_remaining !== undefined && selectedNode.data.details.days_remaining !== 0 && (
                      <div className="flex justify-between p-2 rounded-lg bg-foreground/5 border border-border">
                        <span className="text-muted-foreground">Cert Expiry</span>
                        <span className={`font-bold ${selectedNode.data.details.days_remaining > 30 ? 'text-emerald-500' : 'text-amber-500'}`}>
                          {selectedNode.data.details.days_remaining} days
                        </span>
                      </div>
                    )}
                    {selectedNode.data.details.issues?.length > 0 && (
                      <div className="p-2 rounded-lg bg-destructive/5 border border-destructive/10">
                        <span className="text-destructive font-bold block mb-1">Issues</span>
                        {selectedNode.data.details.issues.map((issue, i) => (
                          <div key={i} className="flex items-start gap-1.5 text-[10px] text-foreground/80 mt-1">
                            <AlertTriangle className="h-3 w-3 text-amber-500 shrink-0 mt-0.5" />
                            {typeof issue === 'string' ? issue : issue.description || JSON.stringify(issue)}
                          </div>
                        ))}
                      </div>
                    )}
                  </>
                )}
                {selectedNode.data.nodeType === 'headers' && (
                  <>
                    {selectedNode.data.details.missing?.length > 0 && (
                      <div className="p-2 rounded-lg bg-amber-500/5 border border-amber-500/10">
                        <span className="text-amber-500 font-bold block mb-1">Missing Headers</span>
                        {selectedNode.data.details.missing.map((h, i) => (
                          <div key={i} className="flex items-center gap-1.5 text-[10px] text-foreground/80 mt-1">
                            <AlertTriangle className="h-3 w-3 text-amber-500 shrink-0" />
                            {h}
                          </div>
                        ))}
                      </div>
                    )}
                    <div className="p-2 rounded-lg bg-foreground/5 border border-border">
                      <span className="text-muted-foreground block mb-1">Present Headers</span>
                      <div className="space-y-0.5 max-h-32 overflow-y-auto">
                        {(selectedNode.data.details.present || []).length === 0 ? (
                          <span className="text-[10px] text-muted-foreground">None</span>
                        ) : (
                          selectedNode.data.details.present.map((h, i) => (
                            <div key={i} className="flex items-center gap-1.5 text-[10px] text-foreground/80">
                              <ShieldCheck className="h-3 w-3 text-emerald-500 shrink-0" />
                              {h}
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  </>
                )}
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
