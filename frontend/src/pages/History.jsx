import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { History as HistoryIcon, Search, Shield, ExternalLink, Loader2, RefreshCw, Trash2, Sparkles, Download, X, Code, CheckCircle, AlertTriangle, ArrowRight } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';
import { getScanHistory, deleteScan, getScanResults, getReport, getScanStatus } from '../api/client';
import { formatTimestamp, riskScoreColor } from '../utils/helpers';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table';

function extractNumericRiskScore(val) {
  if (val && typeof val === 'object') {
    return typeof val.overall === 'number' ? val.overall : 0;
  }
  return typeof val === 'number' ? val : 0;
}

export default function History() {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedScanReport, setSelectedScanReport] = useState(null);
  const [reportLoadingId, setReportLoadingId] = useState(null);
  const navigate = useNavigate();

  const fetchHistory = useCallback(async () => {
    setLoading(true);
    try {
      const { data } = await getScanHistory();
      setScans(data.scans || []);
    } catch (err) {
      console.error('Failed to fetch history:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  const handleDelete = async (scanId) => {
    if (!window.confirm('Are you sure you want to delete this scan history?')) return;
    try {
      await deleteScan(scanId);
      setScans((prev) => prev.filter((s) => s.scan_id !== scanId));
      if (selectedScanReport?.scan_id === scanId) {
        setSelectedScanReport(null);
      }
    } catch (err) {
      console.error('Failed to delete scan:', err);
      alert('Failed to delete scan. Please try again.');
    }
  };

  const handleViewDashboard = async (scan) => {
    try {
      const { data: statusData } = await getScanStatus(scan.scan_id).catch(() => ({ data: {} }));
      const { data: results } = await getScanResults(scan.scan_id).catch(() => ({ data: null }));
      const activeStatus = statusData.status || results?.status || scan.status;
      localStorage.setItem('vulnerax_active_scan', JSON.stringify({
        target: scan.target,
        scanId: scan.scan_id,
        scanStatus: activeStatus,
        currentPhase: statusData.current_phase || 'In Progress',
        scanResult: results,
      }));
    } catch (err) {
      console.error('Error loading scan for dashboard:', err);
    }
    navigate(`/scanner?scan=${scan.scan_id}`);
  };

  const handleOpenAIReport = async (scan) => {
    setReportLoadingId(scan.scan_id);
    try {
      const { data: results } = await getScanResults(scan.scan_id);
      setSelectedScanReport({
        ...scan,
        results,
      });
    } catch (err) {
      console.error('Failed to load scan report:', err);
      alert('Failed to load report data.');
    } finally {
      setReportLoadingId(null);
    }
  };

  const handleDownloadReport = async (scanId, format, target) => {
    try {
      const response = await getReport(scanId, format);
      const filename = `VulneraX_AI_Report_${target.replace(/[^a-zA-Z0-9]/g, '_')}`;

      let blob;
      if (format === 'json') {
        blob = new Blob([JSON.stringify(response.data, null, 2)], { type: 'application/json' });
      } else if (format === 'pdf') {
        blob = new Blob([response.data], { type: 'application/pdf' });
      } else if (format === 'csv') {
        blob = new Blob([response.data], { type: 'text/csv' });
      } else {
        blob = new Blob([response.data], { type: 'text/html' });
      }

      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${filename}.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      console.error('Failed to download report:', err);
      alert('Failed to download report file. Make sure the backend server is active.');
    }
  };

  useEffect(() => {
    fetchHistory();
  }, [fetchHistory]);

  const filtered = scans.filter((s) =>
    s.target.toLowerCase().includes(searchQuery.toLowerCase())
  );

  const container = {
    hidden: { opacity: 0 },
    show: {
      opacity: 1,
      transition: { staggerChildren: 0.05 },
    },
  };

  const item = {
    hidden: { opacity: 0, y: 10 },
    show: { opacity: 1, y: 0, transition: { type: 'spring', stiffness: 300, damping: 24 } },
  };

  const activeReportId = selectedScanReport?.scan_id;
  const activeReportStatus = selectedScanReport?.results?.status || selectedScanReport?.status;

  useEffect(() => {
    if (!activeReportId) return undefined;
    if (activeReportStatus !== 'running' && activeReportStatus !== 'pending') return undefined;

    const interval = setInterval(async () => {
      try {
        const { data: results } = await getScanResults(activeReportId);
        if (results) {
          setSelectedScanReport((prev) =>
            prev
              ? {
                  ...prev,
                  status: results.status || prev.status,
                  risk_score: extractNumericRiskScore(results.risk_score ?? prev.risk_score),
                  results,
                }
              : null
          );
          if (results.status === 'completed' || results.status === 'aborted' || results.status === 'error') {
            fetchHistory();
          }
        }
      } catch {
        // Keep polling gracefully on transient error
      }
    }, 2000);

    return () => clearInterval(interval);
  }, [activeReportId, activeReportStatus, fetchHistory]);

  // Build AI Exploit Chain & Reasoning from canonical ScanResult schema
  const buildAIReasoning = (results, status) => {
    const effectiveStatus = results?.status || status;
    if (effectiveStatus === 'aborted') {
      return 'This security scan was aborted by the user before completion. Complete vulnerability detection and AI exploit reasoning could not be conducted for this target.';
    }
    if (effectiveStatus === 'running' || effectiveStatus === 'pending') {
      return 'Security scan is currently in progress. AI threat intelligence, vulnerability detection, and exploit reasoning are actively running and will be dynamically finalized once the assessment completes.';
    }
    if (effectiveStatus === 'error') {
      return 'Security scan encountered an error during execution. Vulnerability detection could not be completed for this target.';
    }
    if (!results) return 'Scan results pending or uninitialized.';

    const vulns = Array.isArray(results.vulnerabilities) ? results.vulnerabilities : [];
    const vulnText = (v) => `${v.category || ''} ${v.name || ''}`.toLowerCase();
    const headersList = Array.isArray(results.headers) ? results.headers : [];
    const missingHeaders = headersList.filter((h) => !h.present).map((h) => h.name);
    const sslIssues = results.ssl?.issues || [];

    const reasoning = [];
    if (vulns.some((v) => vulnText(v).includes('sqli') || vulnText(v).includes('sql'))) {
      reasoning.push('Critical SQL Injection flaws detected. Unauthenticated threat actors can manipulate backend database queries to bypass authentication and exfiltrate databases.');
    }
    if (vulns.some((v) => vulnText(v).includes('command_injection') || vulnText(v).includes('command injection'))) {
      reasoning.push('Command Injection exposure enables attackers to execute arbitrary OS commands on the host server.');
    }
    if (vulns.some((v) => vulnText(v).includes('xss'))) {
      reasoning.push('Cross-Site Scripting (XSS) vectors allow malicious script execution within user browsers to hijack sessions.');
    }
    if (vulns.some((v) => vulnText(v).includes('ssrf'))) {
      reasoning.push('Server-Side Request Forgery (SSRF) lets attackers pivot through the backend to probe internal services or cloud metadata endpoints.');
    }
    if (vulns.some((v) => vulnText(v).includes('traversal'))) {
      reasoning.push('Path Traversal vulnerabilities allow attackers to break directory boundaries and inspect restricted configuration files.');
    }
    if (vulns.some((v) => vulnText(v).includes('idor'))) {
      reasoning.push('Broken Access Control (IDOR) allows unauthorized enumeration or modification of other users’ records.');
    }
    if (vulns.some((v) => vulnText(v).includes('file_upload') || vulnText(v).includes('upload'))) {
      reasoning.push('Unrestricted file upload increases the risk of executable payloads or malicious content being hosted on the server.');
    }
    if (vulns.some((v) => vulnText(v).includes('csrf'))) {
      reasoning.push('Missing CSRF protections allow third-party origins to trigger authenticated state-changing requests.');
    }
    if (vulns.some((v) => vulnText(v).includes('jwt'))) {
      reasoning.push('JWT validation weaknesses may permit token forgery or privilege escalation.');
    }
    if (vulns.some((v) => vulnText(v).includes('cors'))) {
      reasoning.push('Overly permissive CORS headers expose authenticated API responses to untrusted origins.');
    }
    if (missingHeaders.length > 0) {
      reasoning.push(`Missing HTTP security headers (${missingHeaders.slice(0, 3).join(', ')}) expose client sessions to clickjacking, XSS, and MIME-type sniffing.`);
    }
    if (sslIssues.length > 0) {
      reasoning.push(`SSL/TLS issues detected (${sslIssues[0]}), which may permit downgrade or Man-in-the-Middle (MITM) interception.`);
    }
    if (reasoning.length === 0) {
      reasoning.push('Target system demonstrated strong adherence to security baselines. Periodic reassessment is recommended.');
    }

    return reasoning.join(' ');
  };

  // Code / config patch snippets across all 15 scanner categories
  const getPatchSnippet = (vuln) => {
    const t = `${vuln?.category || ''} ${vuln?.name || ''}`.toLowerCase();
    if (t.includes('xss')) {
      return `// 1. Set Content-Security-Policy header:\nHeader set Content-Security-Policy "default-src 'self'; script-src 'self';"\n\n// 2. Sanitize HTML outputs:\nconst cleanHTML = DOMPurify.sanitize(userSubmittedInput);`;
    }
    if (t.includes('sqli') || t.includes('sql')) {
      return `// Python SQLAlchemy Parameterized Query:\nstmt = select(User).where(User.username == bindparam('username'))\n\n// Node.js PG Prepared Statement:\nconst res = await client.query('SELECT * FROM users WHERE id = $1', [userId]);`;
    }
    if (t.includes('command')) {
      return `# Avoid shell=True and pass argument arrays:\nimport subprocess\nsubprocess.run(["ping", "-c", "1", validated_host], shell=False, check=True)`;
    }
    if (t.includes('traversal')) {
      return `# Python Secure Path Sanitization:\nimport os\nbase_dir = os.path.abspath("/var/www/uploads")\ntarget_path = os.path.abspath(os.path.join(base_dir, requested_file))\nif not target_path.startswith(base_dir + os.sep):\n    raise PermissionError("Access Denied")`;
    }
    if (t.includes('ssrf')) {
      return `# Allowlist target hostnames and block private/loopback IP ranges\n# before issuing any outbound HTTP request from the server.`;
    }
    if (t.includes('idor')) {
      return `# Enforce object-level authorization on every request:\nif resource.owner_id != current_user.id:\n    raise HTTPException(status_code=403, detail="Forbidden")`;
    }
    if (t.includes('upload')) {
      return `# Validate extension allowlist, MIME magic bytes, size limit,\n# generate random UUID filenames, and store outside the web root.`;
    }
    if (t.includes('csrf')) {
      return `# Issue cryptographically random anti-CSRF tokens per session\n# and set SameSite=Lax or SameSite=Strict on authentication cookies.`;
    }
    if (t.includes('redirect')) {
      return `const allowedHosts = ['example.com'];\nconst parsed = new URL(nextUrl, window.location.origin);\nif (!allowedHosts.includes(parsed.hostname)) throw new Error('Blocked redirect');`;
    }
    if (t.includes('cors')) {
      return `# Replace wildcard origins with an explicit allowlist:\nallow_origins=["https://app.example.com"], allow_credentials=True`;
    }
    if (t.includes('jwt')) {
      return `# Explicitly pin allowed signing algorithms (e.g. algorithms=["HS256"] or ["RS256"]),\n# reject alg=none, and use a strong random secret stored in a secrets manager.`;
    }
    if (t.includes('crlf')) {
      return `# Strip CR (\\r) and LF (\\n) characters from any user-controlled values\n# before inserting them into HTTP response headers.`;
    }
    if (t.includes('smuggling')) {
      return `# Normalize HTTP/1.1 framing at the reverse proxy and reject ambiguous\n# requests containing both Content-Length and Transfer-Encoding headers.`;
    }
    if (t.includes('takeover')) {
      return `# Remove dangling DNS CNAME/A records pointing to unclaimed third-party\n# services or reclaim the external resource immediately.`;
    }
    if (t.includes('sensitive')) {
      return `# Deny direct web access to dotfiles and backup artifacts:\nlocation ~ /\\.(env|git|htaccess|config) { deny all; return 404; }`;
    }
    if (t.includes('port')) {
      return `# Restrict exposed management/database services via firewall rules,\n# bind internal services to 127.0.0.1, and place access behind a VPN.`;
    }
    return `// Recommended Remediation:\n// Enforce strict input validation, least-privilege permissions, and HTTPS TLS 1.3 encryption.`;
  };

  return (
    <div className="w-full h-full p-4 md:p-8 flex flex-col space-y-6 relative overflow-hidden">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 shrink-0">
        <div>
          <h1 className="text-3xl font-bold tracking-tight flex items-center gap-3">
            <Sparkles className="h-8 w-8 text-primary animate-pulse" />
            AI Reports & Threat Intelligence
          </h1>
          <p className="text-muted-foreground mt-1">
            Explore past security assessments with AI exploit reasoning, threat analysis & code patches
          </p>
        </div>
      </div>

      <Card className="flex-1 flex flex-col overflow-hidden">
        <CardHeader className="flex flex-row items-center justify-between border-b bg-muted/20 pb-4">
          <CardTitle className="text-lg flex items-center gap-2">
            <HistoryIcon className="h-5 w-5 text-muted-foreground" />
            Assessment History ({scans.length})
          </CardTitle>
          <div className="flex items-center gap-2">
            <div className="relative w-64">
              <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by target..."
                className="pl-9"
              />
            </div>
            <Button variant="outline" size="icon" onClick={fetchHistory} title="Refresh">
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            </Button>
          </div>
        </CardHeader>

        <CardContent className="flex-1 p-0 overflow-auto">
          {loading ? (
            <div className="flex items-center justify-center py-16">
              <Loader2 className="h-8 w-8 text-primary animate-spin" />
            </div>
          ) : filtered.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-16 text-center">
              <Shield className="h-12 w-12 text-muted-foreground mb-3 opacity-30" />
              <p className="text-muted-foreground text-sm">
                {searchQuery ? 'No scans match your search.' : 'No security reports yet. Run your first scan from the Dashboard.'}
              </p>
            </div>
          ) : (
            <Table>
              <TableHeader className="sticky top-0 bg-background/95 backdrop-blur z-10 shadow-sm">
                <TableRow>
                  <TableHead className="w-[280px]">Target Domain</TableHead>
                  <TableHead>Date</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Risk Score</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody as={motion.tbody} variants={container} initial="hidden" animate="show">
                {filtered.map((scan) => {
                  const isRunning = scan.status === 'running' || scan.status === 'pending';
                  const numericScore = extractNumericRiskScore(scan.risk_score);
                  const scoreInfo = riskScoreColor(numericScore, scan.status);
                  const isLoadingReport = reportLoadingId === scan.scan_id;
                  return (
                    <TableRow key={scan.scan_id} as={motion.tr} variants={item} className="hover:bg-secondary/40 transition-colors">
                      <TableCell className="font-medium font-mono text-primary flex items-center gap-2">
                        <Shield className="h-4 w-4 text-primary shrink-0" />
                        {scan.target}
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs">
                        {formatTimestamp(scan.timestamp)}
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant={scan.status === 'error' ? 'destructive' : 'outline'}
                          className={
                            scan.status === 'completed'
                              ? 'bg-emerald-500/10 text-emerald-500 border-none'
                              : scan.status === 'aborted'
                              ? 'bg-rose-500/10 text-rose-400 border-rose-500/30'
                              : scan.status === 'error'
                              ? 'bg-destructive/10 text-destructive border-none'
                              : 'bg-amber-500/10 text-amber-400 border-amber-500/30 animate-pulse'
                          }
                        >
                          <span className={`mr-1.5 h-1.5 w-1.5 rounded-full ${
                            scan.status === 'completed'
                              ? 'bg-emerald-500'
                              : scan.status === 'aborted'
                              ? 'bg-rose-500'
                              : scan.status === 'error'
                              ? 'bg-destructive'
                              : 'bg-amber-500 animate-pulse'
                          }`} />
                          {scan.status}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <span className="text-sm font-bold" style={{ color: isRunning ? '#f59e0b' : scoreInfo.color }}>
                            {isRunning ? 'Scanning...' : scan.status === 'aborted' ? 'Aborted' : scan.status === 'error' ? 'N/A' : `${numericScore}/100`}
                          </span>
                          <span className="text-[10px] text-muted-foreground">
                            ({isRunning ? 'In Progress' : scoreInfo.label})
                          </span>
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex justify-end items-center gap-2">
                          <Button
                            variant="default"
                            size="sm"
                            disabled={isLoadingReport}
                            className="h-8 gap-1.5 bg-primary/20 hover:bg-primary/30 text-primary border border-primary/30 font-semibold text-xs rounded-lg"
                            onClick={() => handleOpenAIReport(scan)}
                          >
                            {isLoadingReport ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5" />}
                            AI Report
                          </Button>

                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-8 gap-1 text-foreground hover:text-primary hover:bg-primary/10 rounded-lg text-xs"
                            onClick={() => handleViewDashboard(scan)}
                            title="View full results on Dashboard"
                          >
                            View Dashboard
                            <ExternalLink className="h-3 w-3" />
                          </Button>

                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-8 w-8 p-0 text-muted-foreground hover:text-destructive hover:bg-destructive/10 rounded-lg"
                            onClick={() => handleDelete(scan.scan_id)}
                            title="Delete report"
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* AI Threat Analysis & Report Modal */}
      <AnimatePresence>
        {selectedScanReport && (() => {
          const modalStatus = selectedScanReport.results?.status || selectedScanReport.status;
          const isModalScanRunning = modalStatus === 'running' || modalStatus === 'pending';
          const modalScore = extractNumericRiskScore(selectedScanReport.results?.risk_score ?? selectedScanReport.risk_score);
          const vulns = Array.isArray(selectedScanReport.results?.vulnerabilities)
            ? selectedScanReport.results.vulnerabilities
            : [];
          return (
            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-background/80 backdrop-blur-md">
              <motion.div
                initial={{ opacity: 0, scale: 0.95 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0, scale: 0.95 }}
                className="w-full max-w-4xl max-h-[85vh] bg-card border border-border rounded-2xl shadow-2xl flex flex-col overflow-hidden"
              >
                {/* Modal Header */}
                <div className="p-6 border-b border-border flex items-center justify-between bg-secondary/30">
                  <div className="flex items-center gap-3">
                    <div className="p-3 rounded-xl bg-primary/10 text-primary border border-primary/20">
                      <Sparkles className="h-6 w-6 animate-pulse" />
                    </div>
                    <div>
                      <h2 className="text-xl font-bold text-foreground flex items-center gap-2">
                        AI Security Threat Report
                      </h2>
                      <p className="text-xs text-muted-foreground font-mono">
                        Target: <strong className="text-primary">{selectedScanReport.target}</strong> ({formatTimestamp(selectedScanReport.timestamp)})
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-9 gap-1.5 text-xs font-semibold"
                      disabled={isModalScanRunning}
                      title={isModalScanRunning ? 'Scan in progress... PDF export available after completion' : 'Download PDF report'}
                      onClick={() => handleDownloadReport(selectedScanReport.scan_id, 'pdf', selectedScanReport.target)}
                    >
                      <Download className="h-3.5 w-3.5 text-red-400" />
                      PDF
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-9 gap-1.5 text-xs font-semibold"
                      disabled={isModalScanRunning}
                      title={isModalScanRunning ? 'Scan in progress... HTML export available after completion' : 'Download HTML report'}
                      onClick={() => handleDownloadReport(selectedScanReport.scan_id, 'html', selectedScanReport.target)}
                    >
                      <Download className="h-3.5 w-3.5 text-blue-400" />
                      HTML
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-9 gap-1.5 text-xs font-semibold"
                      disabled={isModalScanRunning}
                      title={isModalScanRunning ? 'Scan in progress... CSV export available after completion' : 'Download CSV report'}
                      onClick={() => handleDownloadReport(selectedScanReport.scan_id, 'csv', selectedScanReport.target)}
                    >
                      <Download className="h-3.5 w-3.5 text-emerald-400" />
                      CSV
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-9 gap-1.5 text-xs font-semibold"
                      disabled={isModalScanRunning}
                      title={isModalScanRunning ? 'Scan in progress... JSON export available after completion' : 'Download JSON report'}
                      onClick={() => handleDownloadReport(selectedScanReport.scan_id, 'json', selectedScanReport.target)}
                    >
                      <Download className="h-3.5 w-3.5 text-amber-400" />
                      JSON
                    </Button>

                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-9 w-9 rounded-lg ml-2"
                      onClick={() => setSelectedScanReport(null)}
                    >
                      <X className="h-5 w-5" />
                    </Button>
                  </div>
                </div>

                {/* Modal Body */}
                <div className="p-6 flex-1 overflow-y-auto space-y-6">
                  {/* AI Executive Reasoning Card */}
                  <div className="p-5 rounded-xl bg-primary/5 border border-primary/20 space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold uppercase tracking-wider text-primary flex items-center gap-2">
                        <Sparkles className="h-4 w-4" />
                        AI Threat Chain & Exploit Reasoning
                      </span>
                      <Badge variant="outline" className="font-bold text-xs">
                        {isModalScanRunning
                          ? 'Status: Scan in Progress'
                          : modalStatus === 'aborted'
                          ? 'Status: Aborted'
                          : modalStatus === 'error'
                          ? 'Status: Scan Error'
                          : `Risk Score: ${modalScore}/100`}
                      </Badge>
                    </div>
                    <p className="text-sm leading-relaxed text-foreground">
                      {buildAIReasoning(selectedScanReport.results, selectedScanReport.status)}
                    </p>
                  </div>

                  {/* Vulnerability & Code Patch Details */}
                  <div className="space-y-4">
                    <h3 className="text-lg font-bold text-foreground flex items-center gap-2">
                      <Shield className="h-5 w-5 text-primary" />
                      Detected Findings & Concrete Patch Suggestions
                    </h3>

                    {modalStatus === 'aborted' ? (
                      <div className="p-6 rounded-xl bg-rose-500/10 border border-rose-500/20 text-center text-sm text-rose-500 dark:text-rose-300">
                        <AlertTriangle className="h-8 w-8 text-rose-500 mx-auto mb-2" />
                        This scan was aborted by the user before vulnerability testing could be completed.
                      </div>
                    ) : isModalScanRunning ? (
                      <div className="p-6 rounded-xl bg-amber-500/10 border border-amber-500/20 text-center text-sm text-amber-600 dark:text-amber-300 flex flex-col items-center justify-center py-10">
                        <Loader2 className="h-8 w-8 text-amber-500 mx-auto mb-2 animate-spin" />
                        <p className="font-bold text-base text-foreground">Security Scan in Progress</p>
                        <p className="text-xs text-muted-foreground mt-1 max-w-md text-center">
                          Automated vulnerability scanning modules are actively auditing this target. Detailed findings and AI remediation code patches will be generated as soon as testing finishes.
                        </p>
                      </div>
                    ) : vulns.length === 0 ? (
                      <div className="p-6 rounded-xl bg-card border border-border text-center text-sm text-muted-foreground">
                        <CheckCircle className="h-8 w-8 text-emerald-500 mx-auto mb-2" />
                        No critical vulnerabilities detected on this target.
                      </div>
                    ) : (
                      vulns.map((v, i) => {
                        const sev = (v.severity || 'medium').toLowerCase();
                        const sevLabel = sev.charAt(0).toUpperCase() + sev.slice(1);
                        return (
                          <div key={i} className="p-5 rounded-xl bg-card/80 border border-border space-y-3">
                            <div className="flex items-center justify-between gap-3">
                              <span className="font-bold text-base text-foreground flex items-center gap-2">
                                <AlertTriangle className={`h-4 w-4 shrink-0 ${
                                  sev === 'high' || sev === 'critical' ? 'text-destructive' : 'text-amber-500'
                                }`} />
                                {v.name || v.category || 'Security Finding'}
                              </span>
                              <Badge className={
                                sev === 'critical' ? 'bg-red-500 text-white' :
                                sev === 'high' ? 'bg-orange-500 text-white' :
                                sev === 'medium' ? 'bg-amber-500 text-black' :
                                'bg-blue-500 text-white'
                              }>
                                {sevLabel} Severity
                              </Badge>
                            </div>

                            <p className="text-xs text-muted-foreground">
                              {v.description || 'Automated check flagged security misconfiguration.'}
                            </p>

                            <div className="p-3 rounded-lg bg-secondary/50 border border-border/50 text-xs font-mono">
                              <span className="text-muted-foreground uppercase tracking-wider text-[10px] block mb-1">
                                Target Endpoint:
                              </span>
                              <span className="text-primary break-all">{v.url || selectedScanReport.target}</span>
                            </div>

                            {v.recommendation && (
                              <p className="text-xs text-emerald-400/90 leading-relaxed">
                                <strong className="font-semibold">Recommendation:</strong> {v.recommendation}
                              </p>
                            )}

                            <div className="space-y-1.5 pt-2">
                              <span className="text-xs font-bold text-emerald-400 flex items-center gap-1.5">
                                <Code className="h-4 w-4" />
                                Remediation & Code Patch Suggestion:
                              </span>
                              <pre className="p-4 rounded-xl bg-background/90 text-emerald-400 font-mono text-xs overflow-x-auto border border-emerald-500/20 leading-relaxed">
                                <code>{getPatchSnippet(v)}</code>
                              </pre>
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>

                {/* Modal Footer */}
                <div className="p-4 border-t border-border flex items-center justify-between bg-secondary/20">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => handleViewDashboard(selectedScanReport)}
                    className="gap-2 text-xs font-semibold"
                  >
                    Inspect Full Dashboard
                    <ArrowRight className="h-4 w-4" />
                  </Button>

                  <Button
                    variant="default"
                    size="sm"
                    onClick={() => setSelectedScanReport(null)}
                    className="text-xs font-semibold"
                  >
                    Close Report
                  </Button>
                </div>
              </motion.div>
            </div>
          );
        })()}
      </AnimatePresence>
    </div>
  );
}
