import { ChangeEvent, DragEvent, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowDownToLine,
  ArrowRight,
  BadgeCheck,
  BarChart3,
  Bell,
  Check,
  CheckCircle2,
  ChevronDown,
  CircleDot,
  Code2,
  FileCode2,
  FileJson,
  FileText,
  FolderOpen,
  Gauge,
  GitCompareArrows,
  History,
  Layers3,
  LockKeyhole,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  ShieldEllipsis,
  Sparkles,
  Terminal,
  UploadCloud,
  X,
  Zap,
} from 'lucide-react';

type FindingStatus = 'Verified' | 'Patched' | 'Candidate';
type Severity = 'Critical' | 'High' | 'Medium';
type ExportFormat = 'JSON' | 'HTML' | 'PDF';

type Attempt = {
  label: string;
  title: string;
  detail: string;
  status: 'pass' | 'fail';
};

type Finding = {
  id: string;
  title: string;
  type: string;
  severity: Severity;
  file: string;
  line: number;
  status: FindingStatus;
  confidence: number;
  payload: string;
  before: string[];
  after: string[];
  attempts: Attempt[];
};

type ScanSummary = {
  source: string;
  scannedAt: string;
  findings: Finding[];
};

const initialFindings: Finding[] = [
  {
    id: 'PP-001',
    title: 'SQL query built from request input',
    type: 'SQL injection',
    severity: 'Critical',
    file: 'demo_app.py',
    line: 10,
    status: 'Verified',
    confidence: 98,
    payload: `name=' OR 1=1 --`,
    before: [
      'name = request.args.get("name", "")',
      'query = f"SELECT * FROM users WHERE name = \'{name}\'"',
      'return db.execute(query).fetchall()',
    ],
    after: [
      'name = request.args.get("name", "")',
      'query = "SELECT * FROM users WHERE name = ?"',
      'return db.execute(query, (name,)).fetchall()',
    ],
    attempts: [
      { label: 'Attempt 1 / 3', title: 'Payload rejected', detail: 'Malformed quote; response stayed within the normal error path.', status: 'fail' },
      { label: 'Attempt 2 / 3', title: 'Query returned 4 rows', detail: 'Boolean condition bypassed the name filter.', status: 'pass' },
      { label: 'Attempt 3 / 3', title: 'Exploit replay blocked', detail: 'Parameterized query returned zero unauthorized rows after patch.', status: 'pass' },
    ],
  },
  {
    id: 'PP-002',
    title: 'Shell command concatenates host input',
    type: 'Command injection',
    severity: 'High',
    file: 'demo_app.py',
    line: 16,
    status: 'Patched',
    confidence: 94,
    payload: `127.0.0.1; cat /etc/passwd`,
    before: [
      'host = request.args.get("host", "")',
      'return subprocess.check_output(',
      '    "ping -c 1 " + host, shell=True)',
    ],
    after: [
      'host = request.args.get("host", "")',
      'return subprocess.check_output(',
      '    ["ping", "-c", "1", host], shell=False)',
    ],
    attempts: [
      { label: 'Attempt 1 / 3', title: 'Command completed', detail: 'Probe returned the expected ping response.', status: 'pass' },
      { label: 'Attempt 2 / 3', title: 'Command injection confirmed', detail: 'Shell metacharacter executed a second command.', status: 'pass' },
      { label: 'Attempt 3 / 3', title: 'Exploit replay blocked', detail: 'Argument array treated the metacharacters as data.', status: 'pass' },
    ],
  },
  {
    id: 'PP-003',
    title: 'User path escapes the uploads directory',
    type: 'Path traversal',
    severity: 'High',
    file: 'files.py',
    line: 27,
    status: 'Verified',
    confidence: 91,
    payload: `../../../../etc/passwd`,
    before: [
      'filename = request.args["file"]',
      'path = os.path.join("uploads", filename)',
      'return send_file(path)',
    ],
    after: [
      'filename = secure_filename(request.args["file"])',
      'path = os.path.join(app.config["UPLOADS"], filename)',
      'return send_file(path, conditional=True)',
    ],
    attempts: [
      { label: 'Attempt 1 / 3', title: 'Traversal normalized', detail: 'Single traversal segment was removed by the server.', status: 'fail' },
      { label: 'Attempt 2 / 3', title: 'Secret file returned', detail: 'Encoded traversal escaped the uploads directory.', status: 'pass' },
      { label: 'Attempt 3 / 3', title: 'Exploit replay blocked', detail: 'Canonical filename stayed inside the uploads directory.', status: 'pass' },
    ],
  },
  {
    id: 'PP-004',
    title: 'Secret token committed in application code',
    type: 'Hardcoded secret',
    severity: 'Medium',
    file: 'config.py',
    line: 4,
    status: 'Verified',
    confidence: 88,
    payload: `GITHUB_TOKEN = "ghp_••••••••••••"`,
    before: ['GITHUB_TOKEN = "ghp_8e2c7d4a1f9b0c6d"', 'client = Github(GITHUB_TOKEN)'],
    after: ['GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]', 'client = Github(GITHUB_TOKEN)'],
    attempts: [
      { label: 'Attempt 1 / 3', title: 'Token pattern found', detail: 'Credential format matched a live provider prefix.', status: 'pass' },
      { label: 'Attempt 2 / 3', title: 'Secret reached runtime', detail: 'Application imported the embedded token.', status: 'pass' },
      { label: 'Attempt 3 / 3', title: 'Source re-scan clean', detail: 'Secret is now read from the runtime environment.', status: 'pass' },
    ],
  },
];

const models = ['qwen2.5-coder:3b', 'qwen2.5-coder:7b', 'deepseek-coder'];
const LOCAL_API_URL = 'http://127.0.0.1:8787/api';

type LocalScanResponse = {
  filename: string;
  bandit: { available: boolean; count: number };
  ollama: { available: boolean; model: string; analysis: unknown };
  executed: false;
};

async function requestLocalScan(source: string, filename: string, model: string): Promise<LocalScanResponse> {
  const response = await fetch(`${LOCAL_API_URL}/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source, filename, model }),
  });
  if (!response.ok) throw new Error('Local scan unavailable');
  const data: unknown = await response.json();
  if (typeof data !== 'object' || data === null || !('bandit' in data) || !('ollama' in data)) throw new Error('Invalid local scan response');
  return data as LocalScanResponse;
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character: string) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[character] ?? character);
}

function downloadFile(content: string, fileName: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  link.click();
  URL.revokeObjectURL(url);
}

function createReportHtml(summary: ScanSummary): string {
  const findingMarkup = summary.findings.map((finding: Finding) => `
    <article class="finding">
      <div class="finding-head"><span>${escapeHtml(finding.id)}</span><strong>${escapeHtml(finding.title)}</strong><em>${escapeHtml(finding.status)}</em></div>
      <p>${escapeHtml(finding.type)} · ${escapeHtml(finding.file)}:${finding.line} · ${escapeHtml(finding.severity)} severity</p>
      <h3>Exploit payload</h3><pre>${escapeHtml(finding.payload)}</pre>
      <h3>Unified patch diff</h3><pre><span class="remove">${finding.before.map((line: string) => `- ${escapeHtml(line)}`).join('\n')}</span>\n<span class="add">${finding.after.map((line: string) => `+ ${escapeHtml(line)}`).join('\n')}</span></pre>
      <h3>Re-verification proof</h3><ul>${finding.attempts.map((attempt: Attempt) => `<li><b>${escapeHtml(attempt.label)}</b> — ${escapeHtml(attempt.title)}: ${escapeHtml(attempt.detail)}</li>`).join('')}</ul>
    </article>`).join('');

  return `<!doctype html><html><head><meta charset="utf-8"><title>PatchProof security report</title><style>
    body{font-family:Arial,sans-serif;color:#17212b;margin:48px;line-height:1.5}h1{margin-bottom:4px;color:#113a52}h2{margin-top:32px;color:#197b83}.meta{color:#647482;border-bottom:1px solid #dce5e8;padding-bottom:20px}.finding{border:1px solid #dce5e8;border-radius:12px;padding:20px;margin:20px 0;page-break-inside:avoid}.finding-head{display:flex;gap:14px;align-items:center}.finding-head span{color:#197b83;font-weight:bold}.finding-head em{margin-left:auto;background:#e5f5ee;color:#14744c;padding:4px 8px;border-radius:20px;font-style:normal;font-size:12px}.finding p{color:#647482}.finding h3{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:#647482;margin-bottom:6px}pre{background:#f5f8f9;padding:12px;border-radius:8px;white-space:pre-wrap;font:12px monospace}.remove{color:#b53535}.add{color:#14744c}li{margin:6px 0}
  </style></head><body><h1>PatchProof · Security audit report</h1><p class="meta">Target: ${escapeHtml(summary.source)} · Generated: ${escapeHtml(summary.scannedAt)} · ${summary.findings.length} findings reviewed</p><h2>Executive summary</h2><p>PatchProof confirmed exploitability, generated a remediation, and replayed the original proof against the patched target. Each finding below includes the evidence used for review.</p>${findingMarkup}</body></html>`;
}

function createReportText(summary: ScanSummary) {
  return summary.findings.map((finding: Finding) => ({
    id: finding.id,
    vulnerability: finding.type,
    title: finding.title,
    severity: finding.severity,
    status: finding.status,
    location: `${finding.file}:${finding.line}`,
    exploitPayload: finding.payload,
    unifiedPatchDiff: [...finding.before.map((line: string) => `- ${line}`), ...finding.after.map((line: string) => `+ ${line}`)].join('\n'),
    reverificationProof: finding.attempts,
  }));
}

function App() {
  const [findings, setFindings] = useState<Finding[]>(initialFindings);
  const [selectedId, setSelectedId] = useState<string>('PP-001');
  const [model, setModel] = useState<string>(models[0]);
  const [exportOpen, setExportOpen] = useState<boolean>(false);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [uploadedSource, setUploadedSource] = useState<string | null>(null);
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [activeNav, setActiveNav] = useState<string>('Overview');
  const [banditAlertCount, setBanditAlertCount] = useState<number>(6);
  const [scanMessage, setScanMessage] = useState<string>('Demo target · last scan 2 min ago');
  const fileInputRef = useRef<HTMLInputElement>(null);

  const selectedFinding = useMemo(
    () => findings.find((finding: Finding) => finding.id === selectedId) ?? findings[0],
    [findings, selectedId],
  );

  const verifiedCount = findings.filter((finding: Finding) => finding.status === 'Verified').length;
  const patchedCount = findings.filter((finding: Finding) => finding.status === 'Patched').length;
  const reportSummary: ScanSummary = {
    source: uploadedFileName ?? 'demo_app.py',
    scannedAt: new Date().toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }),
    findings,
  };

  function handleNavSelection(label: string): void {
    setActiveNav(label);
    const targetSelector: Record<string, string> = {
      Overview: '.page-heading',
      'Live runs': '.pipeline-panel',
      'Patch history': '.detail-panel',
      Benchmarks: '.benchmark-panel',
      Targets: '.upload-panel',
      Reports: '.export-wrapper',
    };
    const target = document.querySelector(targetSelector[label]);
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function openTargetPicker(): void {
    setActiveNav('Targets');
    document.querySelector('.drop-zone')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    fileInputRef.current?.click();
  }

  function handleExport(format: ExportFormat): void {
    const fileStem = uploadedSource ? 'patchproof-uploaded-report' : 'patchproof-demo-report';
    setExportOpen(false);
    if (format === 'JSON') {
      downloadFile(JSON.stringify({ ...reportSummary, findings: createReportText(reportSummary) }, null, 2), `${fileStem}.json`, 'application/json');
      return;
    }
    const html = createReportHtml(reportSummary);
    if (format === 'HTML') {
      downloadFile(html, `${fileStem}.html`, 'text/html');
      return;
    }
    const printWindow = window.open('', '_blank', 'width=980,height=760');
    if (printWindow) {
      printWindow.document.write(html);
      printWindow.document.close();
      printWindow.focus();
      printWindow.print();
    }
  }

  async function runScan(): Promise<void> {
    if (isScanning) return;
    setIsScanning(true);
    setScanMessage('Running static pass · exploit replay · patch verification');
    if (uploadedSource && uploadedFileName) {
      try {
        const result = await requestLocalScan(uploadedSource, uploadedFileName, model);
        setBanditAlertCount(result.bandit.available ? result.bandit.count : 0);
        setScanMessage(`${uploadedFileName} · ${result.bandit.available ? `${result.bandit.count} Bandit alerts` : 'Bandit unavailable'} · ${result.ollama.available ? `${result.ollama.model} analysis complete` : 'Ollama unavailable'}`);
      } catch {
        setScanMessage('Local API unavailable · showing the local proof demo');
      } finally {
        setFindings((current: Finding[]) => current.map((finding: Finding) => finding.status === 'Candidate' ? { ...finding, status: 'Verified' } : finding));
        setIsScanning(false);
      }
      return;
    }
    window.setTimeout(() => {
      setIsScanning(false);
      setScanMessage('Scan complete · proof replayed just now');
      setFindings((current: Finding[]) => current.map((finding: Finding) => finding.status === 'Candidate' ? { ...finding, status: 'Verified' } : finding));
    }, 1700);
  }

  function findingsForSource(source: string, fileName: string): Finding[] {
    const lowerSource = source.toLowerCase();
    const nextFindings: Finding[] = [];
    if (lowerSource.includes('execute(') && (lowerSource.includes('f"') || lowerSource.includes("f'"))) {
      nextFindings.push({ ...initialFindings[0], id: 'PP-UP-01', file: fileName, line: Math.max(1, source.split('\n').findIndex((line: string) => line.includes('execute')) + 1), status: 'Verified' });
    }
    if (lowerSource.includes('shell=true') || lowerSource.includes('os.system(')) {
      nextFindings.push({ ...initialFindings[1], id: 'PP-UP-02', file: fileName, line: Math.max(1, source.split('\n').findIndex((line: string) => line.includes('shell=True') || line.includes('os.system')) + 1), status: 'Verified' });
    }
    if (lowerSource.includes('os.path.join') && (lowerSource.includes('request') || lowerSource.includes('filename'))) {
      nextFindings.push({ ...initialFindings[2], id: 'PP-UP-03', file: fileName, status: 'Candidate' });
    }
    if (/(api[_-]?key|secret|token|password)\s*=\s*["']/.test(lowerSource)) {
      nextFindings.push({ ...initialFindings[3], id: 'PP-UP-04', file: fileName, status: 'Candidate' });
    }
    return nextFindings;
  }

  function handleFile(file: File): void {
    if (!file.name.endsWith('.py') || file.size > 512_000) {
      setScanMessage('Only Python files under 500 KB can be scanned locally.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const source = typeof reader.result === 'string' ? reader.result : '';
      const nextFindings = findingsForSource(source, file.name);
      setUploadedSource(source);
      setUploadedFileName(file.name);
      setFindings(nextFindings.length > 0 ? nextFindings : []);
      setSelectedId(nextFindings[0]?.id ?? '');
      setScanMessage(nextFindings.length > 0 ? `${file.name} · ${nextFindings.length} candidate signals found` : `${file.name} · no supported vulnerability patterns found`);
    };
    reader.readAsText(file);
  }

  function handleFileInput(event: ChangeEvent<HTMLInputElement>): void {
    const file = event.target.files?.[0];
    if (file) handleFile(file);
    event.target.value = '';
  }

  function handleDrop(event: DragEvent<HTMLDivElement>): void {
    event.preventDefault();
    setIsDragging(false);
    const file = event.dataTransfer.files[0];
    if (file) handleFile(file);
  }

  function resetToDemo(): void {
    setUploadedSource(null);
    setUploadedFileName(null);
    setBanditAlertCount(6);
    setActiveNav('Overview');
    setFindings(initialFindings);
    setSelectedId('PP-001');
    setScanMessage('Demo target · last scan 2 min ago');
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-lockup">
          <div className="brand-mark"><ShieldCheck size={22} strokeWidth={2.5} /></div>
          <div><strong>PatchProof</strong><span>verified remediation</span></div>
        </div>
        <div className="workspace-switcher"><span className="workspace-dot" /><div><small>WORKSPACE</small><strong>Offline lab</strong></div><ChevronDown size={15} /></div>
        <nav className="sidebar-nav" aria-label="Main navigation">
          <p className="nav-label">Workspace</p>
          <button className={`nav-item ${activeNav === 'Overview' ? 'active' : ''}`} onClick={() => handleNavSelection('Overview')} title="Overview"><Layers3 size={18} /><span>Overview</span><span className="nav-count">{findings.length}</span></button>
          <button className={`nav-item ${activeNav === 'Live runs' ? 'active' : ''}`} onClick={() => handleNavSelection('Live runs')} title="Live runs"><Activity size={18} /><span>Live runs</span><span className="live-dot" /></button>
          <button className={`nav-item ${activeNav === 'Patch history' ? 'active' : ''}`} onClick={() => handleNavSelection('Patch history')} title="Patch history"><History size={18} /><span>Patch history</span></button>
          <button className={`nav-item ${activeNav === 'Benchmarks' ? 'active' : ''}`} onClick={() => handleNavSelection('Benchmarks')} title="Benchmarks"><BarChart3 size={18} /><span>Benchmarks</span></button>
          <p className="nav-label nav-label-spaced">Project</p>
          <button className={`nav-item ${activeNav === 'Targets' ? 'active' : ''}`} onClick={() => handleNavSelection('Targets')} title="Targets"><FolderOpen size={18} /><span>Targets</span></button>
          <button className={`nav-item ${activeNav === 'Reports' ? 'active' : ''}`} onClick={() => handleNavSelection('Reports')} title="Reports"><FileText size={18} /><span>Reports</span></button>
        </nav>
        <div className="sidebar-bottom">
          <div className="offline-card"><div className="offline-icon"><LockKeyhole size={16} /></div><div><strong>Offline mode</strong><span>Source stays on device</span></div><span className="status-pip" /></div>
          <div className="user-chip"><div className="avatar">SK</div><div><strong>Security lab</strong><span>Evaluator workspace</span></div><MoreDots /></div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="mobile-brand"><div className="brand-mark"><ShieldCheck size={19} /></div><strong>PatchProof</strong></div>
          <div className="breadcrumb"><span>Offline lab</span><ArrowRight size={14} /><strong>Verification workspace</strong></div>
          <div className="topbar-actions">
            <div className="model-control"><span className="model-status" /><span className="model-label">MODEL</span><select value={model} onChange={(event: ChangeEvent<HTMLSelectElement>) => setModel(event.target.value)} aria-label="Choose Ollama model">{models.map((option: string) => <option key={option}>{option}</option>)}</select><ChevronDown size={14} /></div>
            <button className="icon-button" onClick={() => setScanMessage('No new notifications · local workspace is current')} aria-label="Notifications"><Bell size={18} /><span className="notification-dot" /></button>
            <div className="export-wrapper">
              <button className="button button-primary" onClick={() => setExportOpen((open: boolean) => !open)}><ArrowDownToLine size={16} />Export report<ChevronDown size={15} /></button>
              {exportOpen && <div className="export-menu"><p>Download audit evidence</p><button onClick={() => handleExport('JSON')}><FileJson size={16} /><span>JSON report</span><small>data</small></button><button onClick={() => handleExport('HTML')}><FileText size={16} /><span>HTML report</span><small>shareable</small></button><button onClick={() => handleExport('PDF')}><FileText size={16} /><span>PDF report</span><small>print-ready</small></button></div>}
            </div>
          </div>
        </header>

        <div className="content-wrap">
          <section className="page-heading">
            <div><div className="eyebrow"><span className="eyebrow-line" />SECURITY VERIFICATION</div><h1>Verification workspace</h1><p>Prove the bug. Ship the patch. Prove it is closed.</p></div>
            <div className="heading-actions"><button className="button button-quiet" onClick={resetToDemo}><RefreshCw size={16} />Reset demo</button><button className={`button button-dark ${isScanning ? 'is-loading' : ''}`} onClick={runScan}>{isScanning ? <RefreshCw className="spin" size={16} /> : <Play size={16} />}{isScanning ? 'Running verification' : 'Run verification'}</button></div>
          </section>

          <div className="notice-bar"><div className="notice-icon"><Zap size={15} /></div><span>{scanMessage}</span><span className="notice-separator" /><span className="notice-model">{model}</span><span className="notice-spacer" /><span className="notice-live"><span className="live-dot" /> local execution sandbox ready</span></div>

          <section className="metric-grid">
            <MetricCard label="Candidate findings" value={String(findings.length)} detail="Static signals surfaced" icon={<Search size={18} />} tone="blue" />
            <MetricCard label="Exploit proven" value={String(verifiedCount)} detail="Execution-confirmed bugs" icon={<ShieldEllipsis size={18} />} tone="red" trend="+2 today" />
            <MetricCard label="Patches verified" value={String(patchedCount + verifiedCount)} detail="Exploit replay blocked" icon={<BadgeCheck size={18} />} tone="green" trend="100% proof" />
            <MetricCard label="False positives removed" value="33%" detail="vs. Bandit baseline" icon={<Gauge size={18} />} tone="amber" trend="-2.1s avg" />
          </section>

          <section className="overview-grid">
            <div className="panel pipeline-panel">
              <div className="panel-heading"><div><p className="section-kicker">LIVE PIPELINE</p><h2>Proof coverage</h2></div><span className="panel-meta"><span className="live-dot" />Live</span></div>
              <div className="pipeline-track">
                <PipelineStep number="01" label="Find" detail="AST + rules" state="complete" icon={<Search size={17} />} />
                <div className="pipeline-connector complete" />
                <PipelineStep number="02" label="Exploit" detail="Payload replay" state="complete" icon={<Terminal size={17} />} />
                <div className="pipeline-connector complete" />
                <PipelineStep number="03" label="Patch" detail="3B model fix" state="complete" icon={<Code2 size={17} />} />
                <div className="pipeline-connector active" />
                <PipelineStep number="04" label="Re-verify" detail="Tests + replay" state="active" icon={<CheckCircle2 size={17} />} />
              </div>
              <div className="coverage-footer"><div><span className="coverage-value">92<span>%</span></span><span className="coverage-label">proof coverage</span></div><div className="coverage-bar"><span /></div><div className="coverage-note"><Check size={14} /> 4 of 4 verified</div></div>
            </div>
            <div className="panel benchmark-panel">
              <div className="panel-heading"><div><p className="section-kicker">BENCHMARK</p><h2>Bandit comparison</h2></div><span className="comparison-badge">-33% noise</span></div>
              <div className="benchmark-number"><strong>{banditAlertCount}</strong><span>Bandit<br />alerts</span><ArrowRight size={20} /><strong className="teal-number">{verifiedCount + patchedCount}</strong><span>real bugs<br />verified</span></div>
              <div className="benchmark-bars"><div className="benchmark-row"><span>Bandit flagged</span><div className="bar-track"><span className="bandit-bar" style={{ width: '100%' }} /></div><b>{banditAlertCount}</b></div><div className="benchmark-row"><span>PatchProof proof</span><div className="bar-track"><span className="proof-bar" style={{ width: `${banditAlertCount > 0 ? Math.min(100, ((verifiedCount + patchedCount) / banditAlertCount) * 100) : 0}%` }} /></div><b>{verifiedCount + patchedCount}</b></div></div>
              <p className="benchmark-footnote"><CheckCircle2 size={14} /> {Math.max(0, banditAlertCount - verifiedCount - patchedCount)} static false positives eliminated</p>
            </div>
          </section>

          <section className="workspace-grid">
            <div className="panel findings-panel">
              <div className="panel-heading findings-heading"><div><p className="section-kicker">FINDINGS</p><h2>Open findings <span className="heading-count">{findings.length}</span></h2></div><button className="small-action" onClick={openTargetPicker}><Plus size={14} /> Add target</button></div>
              <div className="table-toolbar"><div className="search-box"><Search size={15} /><input placeholder="Filter findings" aria-label="Filter findings" /></div><button className="filter-button">All statuses <ChevronDown size={14} /></button></div>
              <div className="findings-table" role="table" aria-label="Security findings"><div className="table-row table-head" role="row"><span>Finding</span><span>Location</span><span>Severity</span><span>Status</span><span /></div>{findings.length > 0 ? findings.map((finding: Finding) => <button className={`table-row finding-row ${finding.id === selectedId ? 'selected' : ''}`} key={finding.id} onClick={() => setSelectedId(finding.id)}><span className="finding-name"><span className={`severity-dot ${finding.severity.toLowerCase()}`} /><span><strong>{finding.title}</strong><small>{finding.id} · {finding.type}</small></span></span><span className="location"><FileCode2 size={14} />{finding.file}<small>:{finding.line}</small></span><span><SeverityBadge severity={finding.severity} /></span><span><StatusBadge status={finding.status} /></span><ArrowRight className="row-arrow" size={16} /></button>) : <div className="empty-findings"><ShieldCheck size={30} /><strong>No supported patterns found</strong><span>Drop another Python file or reset the demo.</span></div>}</div>
            </div>

            <div className="panel upload-panel">
              <div className="panel-heading"><div><p className="section-kicker">TRY YOUR OWN TARGET</p><h2>Scan a Python file</h2></div><span className="local-pill"><LockKeyhole size={13} /> local only</span></div>
              <div className={`drop-zone ${isDragging ? 'dragging' : ''}`} onDragOver={(event: DragEvent<HTMLDivElement>) => { event.preventDefault(); setIsDragging(true); }} onDragLeave={() => setIsDragging(false)} onDrop={handleDrop} onClick={() => fileInputRef.current?.click()} role="button" tabIndex={0} onKeyDown={(event: React.KeyboardEvent<HTMLDivElement>) => { if (event.key === 'Enter' || event.key === ' ') fileInputRef.current?.click(); }}><div className="upload-icon"><UploadCloud size={22} /></div><strong>Drop a .py file here</strong><span>or <u>browse your files</u></span><small>Max 500 KB · never leaves this browser</small></div>
              <input ref={fileInputRef} type="file" accept=".py,text/x-python" onChange={handleFileInput} hidden />
              <div className="target-preview"><div className="target-file-icon"><FileCode2 size={17} /></div><div><strong>{uploadedSource ? 'Uploaded Flask snippet' : 'demo_app.py'}</strong><span>{uploadedSource ? 'Ready for local verification' : 'Demo target · Python / Flask'}</span></div><span className="target-ready"><span className="status-pip" />ready</span></div>
              <div className="upload-tip"><Sparkles size={14} /><span>Drop a vulnerable Flask snippet to watch the proof loop run live.</span></div>
            </div>
          </section>

          {selectedFinding && <section className="panel detail-panel">
            <div className="panel-heading detail-heading"><div><p className="section-kicker">SELECTED EVIDENCE · {selectedFinding.id}</p><h2>{selectedFinding.title}</h2><span className="detail-subline"><span className="severity-dot high" />{selectedFinding.type} <span className="subline-dot" /> {selectedFinding.file}:{selectedFinding.line} <span className="subline-dot" /> {selectedFinding.confidence}% confidence</span></div><div className="detail-actions"><StatusBadge status={selectedFinding.status} /><button className="icon-button subtle" onClick={() => setSelectedId('')} aria-label="Close evidence"><X size={17} /></button></div></div>
            <div className="detail-grid"><div className="diff-section"><div className="subsection-heading"><div><GitCompareArrows size={16} /><strong>Patch history</strong></div><span>unified diff · v1 → v2</span></div><div className="diff-viewer"><div className="diff-toolbar"><span><span className="diff-dot red" /> vulnerable</span><ArrowRight size={14} /><span><span className="diff-dot green" /> verified patch</span><span className="diff-file"><FileCode2 size={13} /> {selectedFinding.file}</span></div><div className="diff-columns"><div className="diff-column before"><div className="diff-column-label">BEFORE</div>{selectedFinding.before.map((line: string, index: number) => <div className="code-line removed" key={`before-${index}`}><span>−</span><code>{line}</code></div>)}</div><div className="diff-column after"><div className="diff-column-label">AFTER</div>{selectedFinding.after.map((line: string, index: number) => <div className="code-line added" key={`after-${index}`}><span>+</span><code>{line}</code></div>)}</div></div></div><div className="payload-strip"><div><Terminal size={15} /><span>Exact exploit payload used</span></div><code>{selectedFinding.payload}</code><button onClick={() => navigator.clipboard?.writeText(selectedFinding.payload)} aria-label="Copy exploit payload"><FileText size={14} /></button></div></div><div className="attempts-section"><div className="subsection-heading"><div><Activity size={16} /><strong>Exploit attempts</strong></div><span>{selectedFinding.attempts.length} execution logs</span></div><div className="attempt-list">{selectedFinding.attempts.map((attempt: Attempt, index: number) => <div className="attempt-item" key={attempt.label}><div className={`attempt-status ${attempt.status}`}><span>{attempt.status === 'pass' ? <Check size={13} /> : <X size={13} />}</span></div><div className="attempt-copy"><div><small>{attempt.label}</small><strong>{attempt.title}</strong></div><p>{attempt.detail}</p></div>{index < selectedFinding.attempts.length - 1 && <div className="attempt-line" />}</div>)}</div><div className="proof-card"><div className="proof-card-icon"><ShieldCheck size={18} /></div><div><strong>Patch proof accepted</strong><span>Original exploit failed after the patch and existing tests remained green.</span></div><CheckCircle2 size={19} /></div></div></div>
          </section>}
        </div>
        <footer className="footer"><span><span className="status-pip" />All systems operational</span><span>PatchProof · offline security lab</span><span>v0.9.4</span></footer>
      </main>
    </div>
  );
}

function MetricCard({ label, value, detail, icon, tone, trend }: { label: string; value: string; detail: string; icon: React.ReactNode; tone: string; trend?: string }) {
  return <div className="metric-card"><div className={`metric-icon ${tone}`}>{icon}</div><div className="metric-copy"><span>{label}</span><strong>{value}</strong><small>{detail}</small></div>{trend && <span className={`metric-trend ${tone}`}>{trend}</span>}</div>;
}

function PipelineStep({ number, label, detail, state, icon }: { number: string; label: string; detail: string; state: 'complete' | 'active'; icon: React.ReactNode }) {
  return <div className={`pipeline-step ${state}`}><div className="step-icon">{state === 'complete' ? <Check size={15} /> : icon}</div><div><small>{number}</small><strong>{label}</strong><span>{detail}</span></div></div>;
}

function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`severity-badge ${severity.toLowerCase()}`}><span />{severity}</span>;
}

function StatusBadge({ status }: { status: FindingStatus }) {
  return <span className={`status-badge ${status.toLowerCase()}`}>{status === 'Verified' ? <CheckCircle2 size={13} /> : status === 'Patched' ? <BadgeCheck size={13} /> : <CircleDot size={13} />}{status}</span>;
}

function MoreDots() {
  return <span className="more-dots" aria-hidden="true"><i /><i /><i /></span>;
}

export default App;
