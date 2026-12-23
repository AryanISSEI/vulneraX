import React, { useState } from 'react';
import { Network, Wifi, ShieldAlert, ShieldCheck, Search, LayoutGrid, List, Sparkles, Loader2, ChevronDown, ChevronUp, AlertTriangle, CheckCircle2 } from 'lucide-react';
import GlassCard from './ui/GlassCard';
import SectionHeader from './ui/SectionHeader';
import { motion, AnimatePresence } from 'framer-motion';
import { analyzePortsAI } from '../api/client';

const HIGH_RISK_PORTS = [21, 23, 445, 1433, 3306, 3389, 5432, 6379, 27017];

export default function PortTable({ ports = [], scanId }) {
  const [filter, setFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [viewMode, setViewMode] = useState('grid'); // 'grid' or 'table'
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [aiError, setAiError] = useState(null);
  const [expandedPort, setExpandedPort] = useState(null);

  const filteredPorts = ports.filter((p) => {
    const isRisky = HIGH_RISK_PORTS.includes(p.port);
    const isWeb = [80, 443, 8080, 8443, 3000].includes(p.port);

    if (filter === 'risky' && !isRisky) return false;
    if (filter === 'web' && !isWeb) return false;
    if (filter === 'infra' && (isWeb || isRisky)) return false;

    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      return (
        p.port.toString().includes(q) ||
        (p.service || '').toLowerCase().includes(q) ||
        (p.banner || '').toLowerCase().includes(q)
      );
    }

    return true;
  });

  const riskyCount = ports.filter(p => HIGH_RISK_PORTS.includes(p.port)).length;
  const webCount = ports.filter(p => [80, 443, 8080, 8443, 3000].includes(p.port)).length;

  const handleAIAnalysis = async () => {
    if (!scanId || ports.length === 0) return;
    setIsAnalyzing(true);
    setAiError(null);
    try {
      const { data } = await analyzePortsAI(scanId, ports);
      setAiAnalysis(data.analysis);
    } catch (err) {
      setAiError(err.response?.data?.detail || 'Failed to analyze ports. Ensure your API key is set.');
    } finally {
      setIsAnalyzing(false);
    }
  };

  const getPortAnalysis = (portNum) => {
    if (!aiAnalysis?.port_analyses) return null;
    return aiAnalysis.port_analyses.find(a => a.port === portNum);
  };

  const getRiskColor = (level) => {
    switch (level) {
      case 'critical': return 'text-red-500 bg-red-500/10 border-red-500/20';
      case 'high': return 'text-orange-500 bg-orange-500/10 border-orange-500/20';
      case 'medium': return 'text-amber-500 bg-amber-500/10 border-amber-500/20';
      default: return 'text-emerald-500 bg-emerald-500/10 border-emerald-500/20';
    }
  };

  return (
    <div className="space-y-6">
      <GlassCard className="relative overflow-hidden p-6">
        <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 border-b border-rose-500/20 pb-4">
          <SectionHeader
            title="Discovered Ports & Services"
            subtitle={`${ports.length} network entry-points mapped on target`}
            icon={Network}
            color="rose"
          />

          <div className="flex flex-wrap items-center gap-2">
            {/* AI Analysis Button */}
            <button
              onClick={handleAIAnalysis}
              disabled={isAnalyzing || ports.length === 0 || !scanId}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-all border bg-violet-500/10 text-violet-400 border-violet-500/20 hover:bg-violet-500/20 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {isAnalyzing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Sparkles className="w-3.5 h-3.5" />}
              {isAnalyzing ? 'Analyzing...' : aiAnalysis ? 'Re-Analyze' : 'AI Analysis'}
            </button>
            <div className="flex bg-white/5 rounded-xl p-1 border border-rose-500/20">
              <button
                onClick={() => setViewMode('grid')}
                className={`p-1.5 rounded-lg flex items-center transition-colors ${viewMode === 'grid' ? 'bg-rose-500/20 text-rose-300 shadow-sm' : 'text-muted-foreground hover:text-foreground'}`}
              >
                <LayoutGrid className="w-4 h-4" />
              </button>
              <button
                onClick={() => setViewMode('table')}
                className={`p-1.5 rounded-lg flex items-center transition-colors ${viewMode === 'table' ? 'bg-rose-500/20 text-rose-300 shadow-sm' : 'text-muted-foreground hover:text-foreground'}`}
              >
                <List className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>

        {/* AI Error */}
        {aiError && (
          <div className="mt-4 p-3 rounded-xl bg-destructive/10 border border-destructive/20 text-destructive text-xs font-medium">
            {aiError}
          </div>
        )}

        {/* AI Overall Summary */}
        <AnimatePresence>
          {aiAnalysis && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              exit={{ opacity: 0, height: 0 }}
              className="mt-4 p-4 rounded-xl bg-violet-500/5 border border-violet-500/20"
            >
              <div className="flex items-center gap-2 mb-2">
                <Sparkles className="h-4 w-4 text-violet-400" />
                <span className="text-xs font-bold uppercase tracking-wider text-violet-400">AI Security Summary</span>
              </div>
              <p className="text-sm text-foreground/80 leading-relaxed">{aiAnalysis.overall_summary}</p>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Filter Pills */}
        <div className="flex flex-wrap items-center justify-between gap-3 mt-4">
          <div className="flex items-center gap-2">
            {[
              { id: 'all', label: `All (${ports.length})` },
              { id: 'risky', label: `High Risk (${riskyCount})` },
              { id: 'web', label: `Web (${webCount})` },
              { id: 'infra', label: 'Infrastructure' },
            ].map(({ id, label }) => (
              <button
                key={id}
                onClick={() => setFilter(id)}
                className={`px-3.5 py-1.5 rounded-xl text-xs font-mono font-bold transition-all border ${
                  filter === id
                    ? 'btn-cyber-primary text-white shadow-sm'
                    : 'bg-white/5 text-muted-foreground border-rose-500/15 hover:bg-white/10 hover:text-foreground'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="relative w-56">
            <Search className="absolute left-3 top-2.5 h-3.5 w-3.5 text-rose-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search port or service..."
              className="w-full h-9 pl-9 pr-3 bg-white/5 border border-rose-500/20 focus:border-rose-500 rounded-xl text-xs text-foreground placeholder:text-muted-foreground outline-none transition-colors font-mono"
            />
          </div>
        </div>

        {/* Dynamic View: Grid or Table */}
        <div className="mt-6">
          <AnimatePresence mode="wait">
            {viewMode === 'grid' ? (
              <motion.div
                key="grid"
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -10 }}
                className="space-y-4"
              >
                <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 gap-4">
                  {filteredPorts.length === 0 ? (
                    <div className="col-span-full py-12 text-center text-xs font-mono text-muted-foreground border border-dashed border-rose-500/20 rounded-2xl">
                      No ports match active filter parameters.
                    </div>
                  ) : (
                    filteredPorts.map((port, i) => {
                      const isRisky = HIGH_RISK_PORTS.includes(port.port);
                      const analysis = getPortAnalysis(port.port);
                      return (
                        <div
                          key={`${port.port}-${i}`}
                          onClick={() => analysis && setExpandedPort(expandedPort === port.port ? null : port.port)}
                          className={`p-4 rounded-2xl border transition-all hover:-translate-y-1 flex flex-col items-center text-center gap-2 ${
                            analysis ? 'cursor-pointer' : ''
                          } ${
                            expandedPort === port.port ? 'ring-2 ring-violet-400' : ''
                          } ${
                            isRisky ? 'bg-destructive/10 border-destructive/30 hover:shadow-[0_0_20px_rgba(244,63,94,0.3)]' : 'bg-white/5 border-rose-500/20 hover:border-purple-500/50 hover:shadow-[0_0_20px_rgba(139,92,246,0.2)]'
                          }`}
                        >
                          <div className={`p-3 rounded-2xl ${isRisky ? 'bg-destructive/15 text-rose-400' : 'bg-purple-500/15 text-purple-300'}`}>
                            {isRisky ? <ShieldAlert className="w-5 h-5" /> : <Wifi className="w-5 h-5" />}
                          </div>
                          <h4 className="font-mono text-xl font-black text-foreground">{port.port}</h4>
                          <div className="text-xs font-mono font-bold text-rose-300 uppercase tracking-wider">{port.service || 'unknown'}</div>
                          {analysis ? (
                            <div className={`text-[9px] font-mono font-bold uppercase tracking-widest px-2.5 py-0.5 rounded-full border ${getRiskColor(analysis.risk_level)}`}>
                              {analysis.is_safe ? '✓ Safe' : `⚠ ${analysis.risk_level}`}
                            </div>
                          ) : (
                            <div className={`text-[9px] font-mono font-bold uppercase tracking-widest px-2.5 py-0.5 rounded-full ${isRisky ? 'bg-destructive/20 text-rose-300 border border-destructive/30' : 'bg-purple-500/15 text-purple-300 border border-purple-500/30'}`}>
                              {isRisky ? 'High Risk' : 'Standard'}
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>

                {/* Expanded AI Analysis Detail for Grid View */}
                <AnimatePresence>
                  {expandedPort !== null && getPortAnalysis(expandedPort) && (() => {
                    const analysis = getPortAnalysis(expandedPort);
                    return (
                      <motion.div
                        initial={{ opacity: 0, height: 0 }}
                        animate={{ opacity: 1, height: 'auto' }}
                        exit={{ opacity: 0, height: 0 }}
                        className="p-4 rounded-2xl bg-white/5 border border-violet-500/30"
                      >
                        <div className="flex items-center justify-between mb-3">
                          <span className="text-xs font-mono font-bold uppercase tracking-wider text-violet-300">
                            AI Analysis — Port {analysis.port} ({analysis.service})
                          </span>
                          <button
                            onClick={() => setExpandedPort(null)}
                            className="text-[10px] font-mono text-muted-foreground hover:text-foreground"
                          >
                            Close
                          </button>
                        </div>
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                          <div className="p-3 rounded-lg bg-black/20 border border-white/5">
                            <h5 className="text-[10px] font-mono font-bold uppercase tracking-wider text-rose-300 mb-2">Description</h5>
                            <p className="text-xs text-foreground/80 leading-relaxed font-mono">{analysis.description}</p>
                          </div>
                          <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/20">
                            <h5 className="text-[10px] font-mono font-bold uppercase tracking-wider text-destructive mb-2 flex items-center gap-1">
                              <AlertTriangle className="h-3 w-3" /> How Hackers Exploit It
                            </h5>
                            <p className="text-xs text-foreground/80 leading-relaxed font-mono">{analysis.how_hackers_exploit}</p>
                          </div>
                          <div className="p-3 rounded-lg bg-purple-500/10 border border-purple-500/20">
                            <h5 className="text-[10px] font-mono font-bold uppercase tracking-wider text-purple-300 mb-2 flex items-center gap-1">
                              <ShieldCheck className="h-3 w-3" /> How to Close / Secure
                            </h5>
                            <p className="text-xs text-foreground/80 leading-relaxed font-mono">{analysis.how_to_close}</p>
                          </div>
                        </div>
                      </motion.div>
                    );
                  })()}
                </AnimatePresence>
              </motion.div>
            ) : (
              <motion.div 
                key="table"
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -10 }}
                className="overflow-x-auto rounded-2xl border border-rose-500/20"
              >
                <table className="w-full text-sm">
                  <thead className="bg-white/5 border-b border-rose-500/20">
                    <tr className="text-left">
                      <th className="px-4 py-3 font-mono font-bold text-rose-300 text-[10px] uppercase tracking-wider">Port</th>
                      <th className="px-4 py-3 font-mono font-bold text-rose-300 text-[10px] uppercase tracking-wider">Service</th>
                      <th className="px-4 py-3 font-mono font-bold text-rose-300 text-[10px] uppercase tracking-wider">Risk Level</th>
                      <th className="px-4 py-3 font-mono font-bold text-rose-300 text-[10px] uppercase tracking-wider">State</th>
                      <th className="px-4 py-3 font-mono font-bold text-rose-300 text-[10px] uppercase tracking-wider">Banner</th>
                      {aiAnalysis && <th className="px-4 py-3 font-mono font-bold text-rose-300 text-[10px] uppercase tracking-wider">AI Verdict</th>}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5">
                    {filteredPorts.length === 0 ? (
                      <tr>
                        <td colSpan={aiAnalysis ? 6 : 5} className="py-12 text-center text-xs font-mono text-muted-foreground">
                          No ports match active search query.
                        </td>
                      </tr>
                    ) : (
                      filteredPorts.map((port, i) => {
                        const isRisky = HIGH_RISK_PORTS.includes(port.port);
                        const analysis = getPortAnalysis(port.port);
                        const isExpanded = expandedPort === port.port;
                        return (
                          <React.Fragment key={`${port.port}-${i}`}>
                            <tr 
                              className={`hover:bg-white/5 transition-colors ${analysis ? 'cursor-pointer' : ''}`}
                              onClick={() => analysis && setExpandedPort(isExpanded ? null : port.port)}
                            >
                              <td className="px-4 py-3.5 font-mono font-black text-rose-400 flex items-center gap-2">
                                <span className={`w-2 h-2 rounded-full ${isRisky ? 'bg-rose-500 animate-pulse' : 'bg-purple-400'}`} />
                                {port.port}
                                {analysis && (isExpanded ? <ChevronUp className="h-3.5 w-3.5 text-rose-300" /> : <ChevronDown className="h-3.5 w-3.5 text-rose-300" />)}
                              </td>
                              <td className="px-4 py-3.5 font-mono text-xs text-foreground">
                                {port.service || 'unknown'}
                              </td>
                              <td className="px-4 py-3.5">
                                {analysis ? (
                                  <span className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold uppercase border ${getRiskColor(analysis.risk_level)}`}>
                                    {analysis.risk_level}
                                  </span>
                                ) : isRisky ? (
                                  <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold uppercase bg-destructive/15 text-rose-300 border border-destructive/30">
                                    <ShieldAlert className="h-3 w-3" /> High Risk
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold uppercase bg-purple-500/15 text-purple-300 border border-purple-500/30">
                                    <ShieldCheck className="h-3 w-3" /> Standard
                                  </span>
                                )}
                              </td>
                              <td className="px-4 py-3.5">
                                <span className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[10px] font-mono font-bold uppercase border bg-purple-500/15 text-purple-300 border border-purple-500/30">
                                  <span className="h-1.5 w-1.5 rounded-full bg-purple-400 animate-pulse" />
                                  {port.state || 'open'}
                                </span>
                              </td>
                              <td className="px-4 py-3.5 font-mono text-xs text-muted-foreground truncate max-w-[240px]" title={port.banner}>
                                {port.banner || '—'}
                              </td>
                              {aiAnalysis && (
                                <td className="px-4 py-3.5">
                                  {analysis ? (
                                    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-bold uppercase border ${analysis.is_safe ? 'bg-emerald-500/10 text-emerald-500 border-emerald-500/20' : 'bg-destructive/10 text-destructive border-destructive/20'}`}>
                                      {analysis.is_safe ? <CheckCircle2 className="h-3 w-3" /> : <AlertTriangle className="h-3 w-3" />}
                                      {analysis.is_safe ? 'Safe' : 'Unsafe'}
                                    </span>
                                  ) : (
                                    <span className="text-[10px] text-muted-foreground">—</span>
                                  )}
                                </td>
                              )}
                            </tr>
                            {/* Expanded AI Analysis Detail */}
                            <AnimatePresence>
                              {isExpanded && analysis && (
                                <tr>
                                  <td colSpan={aiAnalysis ? 6 : 5} className="p-0">
                                    <motion.div
                                      initial={{ opacity: 0, height: 0 }}
                                      animate={{ opacity: 1, height: 'auto' }}
                                      exit={{ opacity: 0, height: 0 }}
                                      className="px-6 py-4 bg-white/5 border-t border-rose-500/20"
                                    >
                                      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                                        <div className="p-3 rounded-lg bg-black/20 border border-white/5">
                                          <h5 className="text-[10px] font-mono font-bold uppercase tracking-wider text-rose-300 mb-2">Description</h5>
                                          <p className="text-xs text-foreground/80 leading-relaxed font-mono">{analysis.description}</p>
                                        </div>
                                        <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/20">
                                          <h5 className="text-[10px] font-mono font-bold uppercase tracking-wider text-destructive mb-2 flex items-center gap-1">
                                            <AlertTriangle className="h-3 w-3" /> How Hackers Exploit It
                                          </h5>
                                          <p className="text-xs text-foreground/80 leading-relaxed font-mono">{analysis.how_hackers_exploit}</p>
                                        </div>
                                        <div className="p-3 rounded-lg bg-purple-500/10 border border-purple-500/20">
                                          <h5 className="text-[10px] font-mono font-bold uppercase tracking-wider text-purple-300 mb-2 flex items-center gap-1">
                                            <ShieldCheck className="h-3 w-3" /> How to Close / Secure
                                          </h5>
                                          <p className="text-xs text-foreground/80 leading-relaxed font-mono">{analysis.how_to_close}</p>
                                        </div>
                                      </div>
                                    </motion.div>
                                  </td>
                                </tr>
                              )}
                            </AnimatePresence>
                          </React.Fragment>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </GlassCard>
    </div>
  );
}
