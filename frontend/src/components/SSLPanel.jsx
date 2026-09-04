import React, { useState } from 'react';
import { Lock, ShieldCheck, ShieldAlert, CheckCircle2, XCircle, Sparkles, Loader2, AlertTriangle } from 'lucide-react';
import GlassCard from './ui/GlassCard';
import SectionHeader from './ui/SectionHeader';
import { motion, AnimatePresence } from 'framer-motion';
import { analyzeSSLAI } from '../api/client';

export default function SSLPanel({ ssl, scanId }) {
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [aiError, setAiError] = useState(null);

  const handleAIAnalysis = async () => {
    if (!scanId || !ssl) return;
    setIsAnalyzing(true);
    setAiError(null);
    try {
      const { data } = await analyzeSSLAI(scanId, ssl);
      setAiAnalysis(data.analysis);
    } catch (err) {
      setAiError(err.response?.data?.detail || 'Failed to analyze SSL/TLS. Ensure your API key is set.');
    } finally {
      setIsAnalyzing(false);
    }
  };

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical': return 'text-red-500 bg-red-500/10 border-red-500/20';
      case 'high': return 'text-orange-500 bg-orange-500/10 border-orange-500/20';
      case 'medium': return 'text-amber-500 bg-amber-500/10 border-amber-500/20';
      default: return 'text-blue-500 bg-blue-500/10 border-blue-500/20';
    }
  };

  const getGradeColor = (grade) => {
    if (grade?.startsWith('A')) return 'text-emerald-500 bg-emerald-500/10 border-emerald-500/30';
    if (grade === 'B') return 'text-blue-500 bg-blue-500/10 border-blue-500/30';
    if (grade === 'C') return 'text-amber-500 bg-amber-500/10 border-amber-500/30';
    return 'text-red-500 bg-red-500/10 border-red-500/30';
  };

  if (!ssl || (!ssl.tls_version && !ssl.days_remaining && (!ssl.issues || ssl.issues.length === 0))) {
    return (
      <GlassCard className="p-6">
        <div className="flex items-center justify-between">
          <SectionHeader title="SSL / TLS Cryptographic Armor" icon={Lock} color="rose" />
          <button
            onClick={handleAIAnalysis}
            disabled={isAnalyzing || !scanId}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-all border bg-violet-500/10 text-violet-400 border-violet-500/20 hover:bg-violet-500/20 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {isAnalyzing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Sparkles className="w-3.5 h-3.5" />}
            {isAnalyzing ? 'Analyzing...' : 'AI Analysis'}
          </button>
        </div>
        <div className="mt-4 p-4 rounded-2xl bg-destructive/15 border border-destructive/30 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <XCircle className="h-5 w-5 text-destructive shrink-0" />
            <div>
              <span className="font-bold text-sm text-foreground block">Unencrypted Data Pipeline</span>
              <span className="text-xs text-muted-foreground font-mono">HTTP (Plaintext data transmission susceptible to sniffing)</span>
            </div>
          </div>
          <span className="px-3 py-1 rounded-full text-[10px] font-mono font-bold bg-destructive/20 text-rose-300 border border-destructive/40 uppercase">
            Unprotected
          </span>
        </div>
        {aiError && (
          <div className="mt-3 p-3 rounded-xl bg-destructive/10 border border-destructive/20 text-destructive text-xs font-medium">{aiError}</div>
        )}
        {aiAnalysis && <AIAnalysisDisplay analysis={aiAnalysis} getSeverityColor={getSeverityColor} getGradeColor={getGradeColor} />}
      </GlassCard>
    );
  }

  const isEncrypted = Boolean(ssl.tls_version || ssl.days_remaining > 0 || (ssl.issues && ssl.issues.length === 0));
  const hasIssues = Boolean(ssl.issues && ssl.issues.length > 0) || Boolean(ssl.weak_cipher);
  const isProtected = isEncrypted && !hasIssues && (ssl.days_remaining > 0 || ssl.days_remaining === undefined || ssl.days_remaining === null);

  return (
    <GlassCard className="p-6">
      <div className="flex items-center justify-between">
        <SectionHeader title="SSL / TLS Cryptographic Armor" icon={Lock} color="rose" />
        <button
          onClick={handleAIAnalysis}
          disabled={isAnalyzing || !scanId}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-all border bg-violet-500/10 text-violet-400 border-violet-500/20 hover:bg-violet-500/20 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          {isAnalyzing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Sparkles className="w-3.5 h-3.5" />}
          {isAnalyzing ? 'Analyzing...' : aiAnalysis ? 'Re-Analyze' : 'AI Analysis'}
        </button>
      </div>

      {aiError && (
        <div className="mt-3 p-3 rounded-xl bg-destructive/10 border border-destructive/20 text-destructive text-xs font-medium">{aiError}</div>
      )}

      <div className="mt-5 grid grid-cols-1 sm:grid-cols-2 gap-4">
        {/* Encryption Status Tile */}
        <div className="p-4 rounded-2xl bg-white/5 border border-rose-500/20 flex items-center justify-between shadow-sm">
          <div className="flex items-center gap-3">
            {isEncrypted ? (
              <CheckCircle2 className="h-5 w-5 text-emerald-400 shrink-0" />
            ) : (
              <XCircle className="h-5 w-5 text-destructive shrink-0" />
            )}
            <div>
              <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-rose-300/80 block">
                Transport Layer Security
              </span>
              <span className="text-sm font-bold text-foreground block">
                {isEncrypted ? 'Encrypted (HTTPS)' : 'Unencrypted (HTTP)'}
              </span>
            </div>
          </div>
          <span className={`px-3 py-1 rounded-xl text-xs font-mono font-bold border ${
            isEncrypted ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-destructive/15 text-rose-300 border-destructive/30'
          }`}>
            {ssl.tls_version || (isEncrypted ? 'TLS 1.3' : 'HTTP')}
          </span>
        </div>

        {/* Protection Status Tile */}
        <div className="p-4 rounded-2xl bg-white/5 border border-purple-500/20 flex items-center justify-between shadow-sm">
          <div className="flex items-center gap-3">
            {isProtected ? (
              <ShieldCheck className="h-5 w-5 text-emerald-400 shrink-0" />
            ) : (
              <ShieldAlert className="h-5 w-5 text-amber-400 shrink-0" />
            )}
            <div>
              <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-purple-300/80 block">
                Armor Integrity
              </span>
              <span className="text-sm font-bold text-foreground block">
                {isProtected ? 'Optimal Protection' : hasIssues ? 'Security Warning' : 'At Risk'}
              </span>
            </div>
          </div>
          <span className={`px-3 py-1 rounded-xl text-xs font-mono font-bold border ${
            isProtected ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-amber-500/15 text-amber-300 border-amber-500/30'
          }`}>
            {isProtected ? 'Protected' : 'Warning'}
          </span>
        </div>
      </div>

      {/* AI Analysis Results */}
      {aiAnalysis && <AIAnalysisDisplay analysis={aiAnalysis} getSeverityColor={getSeverityColor} getGradeColor={getGradeColor} />}
    </GlassCard>
  );
}

function AIAnalysisDisplay({ analysis, getSeverityColor, getGradeColor }) {
  const [expandedIssue, setExpandedIssue] = useState(null);

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      className="mt-6 space-y-4"
    >
      {/* Grade + Summary Header */}
      <div className="flex items-start gap-4 p-4 rounded-xl bg-violet-500/5 border border-violet-500/20">
        <div className={`px-4 py-2 rounded-xl text-2xl font-black border-2 ${getGradeColor(analysis.overall_grade)}`}>
          {analysis.overall_grade}
        </div>
        <div className="flex-1">
          <div className="flex items-center gap-2 mb-1">
            <Sparkles className="h-4 w-4 text-violet-400" />
            <span className="text-xs font-bold uppercase tracking-wider text-violet-400">AI SSL/TLS Assessment</span>
            {analysis.is_secure ? (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-500 border border-emerald-500/20">
                <CheckCircle2 className="h-3 w-3" /> Secure
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-destructive/10 text-destructive border border-destructive/20">
                <AlertTriangle className="h-3 w-3" /> Insecure
              </span>
            )}
          </div>
          <p className="text-sm text-foreground/80 leading-relaxed">{analysis.summary}</p>
        </div>
      </div>

      {/* Issues */}
      {analysis.issues && analysis.issues.length > 0 && (
        <div className="space-y-2">
          <h4 className="text-xs font-bold uppercase tracking-wider text-muted-foreground px-1">Issues Found ({analysis.issues.length})</h4>
          {analysis.issues.map((issue, i) => (
            <div key={i} className="rounded-xl border border-border overflow-hidden">
              <button
                onClick={() => setExpandedIssue(expandedIssue === i ? null : i)}
                className="w-full flex items-center justify-between p-3 hover:bg-foreground/5 transition-colors text-left"
              >
                <div className="flex items-center gap-2">
                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${getSeverityColor(issue.severity)}`}>
                    {issue.severity}
                  </span>
                  <span className="text-sm font-medium text-foreground">{issue.issue}</span>
                </div>
              </button>
              <AnimatePresence>
                {expandedIssue === i && (
                  <motion.div
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: 'auto' }}
                    exit={{ opacity: 0, height: 0 }}
                    className="px-4 pb-4"
                  >
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                      <div className="p-3 rounded-lg bg-card border border-border">
                        <h5 className="text-[10px] font-bold uppercase tracking-wider text-muted-foreground mb-1.5">Explanation</h5>
                        <p className="text-xs text-foreground/80 leading-relaxed">{issue.explanation}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-destructive/5 border border-destructive/10">
                        <h5 className="text-[10px] font-bold uppercase tracking-wider text-destructive mb-1.5 flex items-center gap-1">
                          <AlertTriangle className="h-3 w-3" /> Exploitation
                        </h5>
                        <p className="text-xs text-foreground/80 leading-relaxed">{issue.how_hackers_exploit}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-emerald-500/5 border border-emerald-500/10">
                        <h5 className="text-[10px] font-bold uppercase tracking-wider text-emerald-500 mb-1.5 flex items-center gap-1">
                          <ShieldCheck className="h-3 w-3" /> Remediation
                        </h5>
                        <p className="text-xs text-foreground/80 leading-relaxed">{issue.remediation}</p>
                      </div>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          ))}
        </div>
      )}

      {/* Recommendations */}
      {analysis.recommendations && analysis.recommendations.length > 0 && (
        <div className="p-4 rounded-xl bg-card border border-border">
          <h4 className="text-xs font-bold uppercase tracking-wider text-muted-foreground mb-3">Recommendations</h4>
          <div className="space-y-2">
            {analysis.recommendations.map((rec, i) => (
              <div key={i} className="flex items-start gap-2 text-xs text-foreground/80">
                <CheckCircle2 className="h-3.5 w-3.5 text-primary shrink-0 mt-0.5" />
                <span>{rec}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </motion.div>
  );
}
