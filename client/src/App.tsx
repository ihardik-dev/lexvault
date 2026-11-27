import { useCallback, useEffect, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import {
  Activity, Archive, ArrowLeft, ArrowRightLeft, ArrowUpRight, BookOpen, BriefcaseBusiness, Check, CheckCircle2,
  ChevronDown, ChevronRight, Clock3, Download, Eye, FileCheck2, FileClock, FileImage, FilePlus2,
  FileSearch, FileText, Fingerprint, Folder, FolderPlus, Gavel, KeyRound, LockKeyhole, LogOut,
  Menu, Package, Plus, QrCode, RefreshCw, Search, Shield, ShieldAlert, ShieldCheck, UserCog, Users, Wrench, X
} from 'lucide-react';
import { api, downloadFile, setAccessToken } from './lib/api';

type Role = 'admin' | 'investigating_officer' | 'legal_officer' | 'auditor';
type User = { id: string; name: string; email: string; role: Role; isActive?: boolean };
type CaseItem = { _id: string; id?: string; title: string; caseNumber: string; firNumber?: string; description?: string; status: string; confidentiality: string; members: any[] };
type Doc = { _id: string; title: string; type: string; firNumber?: string; tags: string[]; status: string; confidentiality: string; integrityStatus: string; caseId: any; currentVersionId: any; createdAt: string; updatedAt?: string };

const roleLabels: Record<Role, string> = {
  admin: 'Administrator', investigating_officer: 'Investigating Officer', legal_officer: 'Legal Officer', auditor: 'Auditor'
};
const roleShort: Record<Role, string> = { admin: 'ADMIN', investigating_officer: 'IO', legal_officer: 'LEGAL', auditor: 'AUDITOR' };
const formatDate = (value?: string | Date | null) => value ? new Date(value).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—';
const titleCase = (value = '') => value.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());

function hasActiveCaseRole(caseDoc: CaseItem | null | undefined, userId: string, allowedRoles: string[]): boolean {
  if (!caseDoc) return false;
  const now = Date.now();
  return (caseDoc.members ?? []).some((member: any) => {
    const memberId = String(member.userId?._id ?? member.userId);
    const active = !member.expiresAt || new Date(member.expiresAt).getTime() > now;
    return memberId === userId && active && allowedRoles.includes(member.caseRole);
  });
}

function hasActiveContribution(caseDoc: CaseItem | null | undefined, userId: string): boolean {
  return hasActiveCaseRole(caseDoc, userId, ['contribute', 'manage']);
}

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [booting, setBooting] = useState(true);
  const [active, setActive] = useState('overview');
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [selectedDocId, setSelectedDocId] = useState<string | null>(null);
  const [previewFile, setPreviewFile] = useState<{ url: string; filename: string; mimeType: string; title: string } | null>(null);
  const [toast, setToast] = useState<{ text: string; kind: 'success' | 'error' } | null>(null);

  const notify = useCallback((text: string, kind: 'success' | 'error' = 'success') => {
    setToast({ text, kind });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 4200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    let cancelled = false;
    api<{ user: User }>('/auth/me').then(data => { if (!cancelled) setUser(data.user); }).catch(() => { setAccessToken(null); }).finally(() => { if (!cancelled) setBooting(false); });
    return () => { cancelled = true; };
  }, []);

  const login = async (email: string, password: string) => {
    const data = await api<{ accessToken: string; user: User }>('/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) });
    setAccessToken(data.accessToken);
    setUser(data.user);
    setActive('overview');
    notify('Secure session established.');
  };

  const logout = async () => {
    try { await api('/auth/logout', { method: 'POST' }); } catch { /* local logout still proceeds */ }
    setAccessToken(null);
    setUser(null);
    setSelectedCaseId(null);
    setSelectedDocId(null);
  };

  const closePreview = () => {
    if (previewFile) URL.revokeObjectURL(previewFile.url);
    setPreviewFile(null);
  };
  const handleQuickPreview = useCallback(async (doc: Doc) => {
    const versionNo = doc.currentVersionId?.versionNo ?? 1;
    const mimeType = doc.currentVersionId?.mimeType ?? 'application/pdf';
    try {
      const file = await downloadFile(`/documents/${doc._id}/download/${versionNo}`);
      const url = URL.createObjectURL(file.blob);
      if (mimeType === 'application/pdf' || mimeType.startsWith('image/')) {
        setPreviewFile({ url, filename: file.filename, mimeType, title: doc.title });
      } else {
        const anchor = document.createElement('a'); anchor.href = url; anchor.download = file.filename; anchor.click();
        window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
      }
      notify('Integrity verified: Matches recorded upload.');
    } catch (err) {
      notify((err as Error).message, 'error');
    }
  }, [notify]);

  if (booting) return <div className="boot-screen"><div className="brand-mark"><ShieldCheck size={25}/></div><div className="loader"/><span>Opening secure workspace</span></div>;
  if (!user) return <LoginScreen onLogin={login} />;

  const nav = [
    { id: 'overview', label: 'Overview', icon: Activity, roles: ['admin', 'investigating_officer', 'legal_officer', 'auditor'] },
    { id: 'cases', label: 'Cases', icon: BriefcaseBusiness, roles: ['admin', 'investigating_officer', 'legal_officer'] },
    { id: 'documents', label: 'Documents', icon: Folder, roles: ['admin', 'investigating_officer', 'legal_officer'] },
    { id: 'assets', label: 'Police assets', icon: Package, roles: ['admin', 'investigating_officer', 'legal_officer'] },
    { id: 'audit', label: 'Audit trail', icon: Fingerprint, roles: ['auditor'] },
    { id: 'flagged', label: 'Review queue', icon: ShieldAlert, roles: ['admin'] },
    { id: 'users', label: 'User management', icon: Users, roles: ['admin'] }
  ].filter(item => item.roles.includes(user.role));

  const navigate = (tab: string) => { setActive(tab); setSelectedDocId(null); };
  const handleOpenDoc = (id: string) => { setSelectedDocId(id); setActive('documents'); };
  const handleOpenCase = (id: string) => { setSelectedCaseId(id); setSelectedDocId(null); setActive('cases'); };

  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><ShieldCheck size={22}/></div><div><div className="brand-name">LexVault</div><div className="brand-sub">EVIDENCE WORKSPACE</div></div></div>
      <div className="workspace-tag"><span className="pulse-dot"/> LOCAL SECURE ENVIRONMENT</div>
      <div className="nav-caption">WORKSPACE</div>
      <nav className="side-nav">
        {nav.map(item => <button key={item.id} className={`nav-item ${active === item.id ? 'active' : ''}`} onClick={() => navigate(item.id)}><item.icon size={17}/><span>{item.label}</span>{active === item.id && <ChevronRight size={14} className="nav-chevron"/>}</button>)}
      </nav>
      <div className="sidebar-bottom">
        <div className="security-mini"><div className="mini-icon"><LockKeyhole size={16}/></div><div><strong>Encrypted storage</strong><span>AES-256-GCM · per version</span></div><CheckCircle2 size={15} className="mini-check"/></div>
        <div className="user-profile"><div className="avatar">{user.name.split(' ').map(s => s[0]).slice(0, 2).join('').toUpperCase()}</div><div className="user-meta"><strong>{user.name}</strong><span>{roleLabels[user.role]}</span></div><button className="icon-button logout-button" title="Sign out" onClick={logout}><LogOut size={16}/></button></div>
      </div>
    </aside>
    <main className="main-area">
      <header className="topbar"><div className="breadcrumb"><span>LexVault</span><ChevronRight size={14}/><strong>{nav.find(item => item.id === active)?.label ?? 'Workspace'}</strong></div><div className="topbar-right"><span className="env-pill"><span className="pulse-dot"/> SYSTEM OPERATIONAL</span><div className="top-user"><div className="avatar avatar-small">{user.name.slice(0, 1).toUpperCase()}</div><span>{user.name}</span><span className="role-chip">{roleShort[user.role]}</span></div></div></header>
      <div className="page-wrap">
        {active === 'overview' && <OverviewPage user={user} onNavigate={navigate} onOpenCase={handleOpenCase} onOpenDoc={handleOpenDoc} onPreviewDoc={handleQuickPreview}/>}
        {active === 'cases' && <CasesPage user={user} selectedCaseId={selectedCaseId} setSelectedCaseId={setSelectedCaseId} onUpload={(id) => { setSelectedCaseId(id); setSelectedDocId(null); setActive('documents'); }} onOpenDoc={handleOpenDoc} onPreviewDoc={handleQuickPreview} notify={notify}/>}
        {active === 'documents' && <DocumentsPage user={user} selectedCaseId={selectedCaseId} selectedDocId={selectedDocId} setSelectedDocId={setSelectedDocId} onPreviewDoc={handleQuickPreview} notify={notify}/>}
        {active === 'assets' && <AssetsPage user={user} notify={notify}/>}
        {active === 'audit' && <AuditPage notify={notify}/>}
        {active === 'flagged' && <ReviewQueuePage notify={notify} onOpenDoc={handleOpenDoc}/>}
        {active === 'users' && <UsersPage notify={notify}/>}
      </div>
      <footer className="footer"><span>LEXVAULT · P0 BUILD</span><span>Integrity is not authenticity. AI results are advisory and simulated.</span></footer>
    </main>
    {previewFile && <div className="modal-backdrop" onClick={closePreview}><div className="preview-modal" onClick={e => e.stopPropagation()}><div className="preview-modal-head"><div><strong>{previewFile.title}</strong><span>{previewFile.filename} · Integrity verified (AES-256-GCM + SHA-256)</span></div><div className="review-actions"><a className="secondary-button compact" href={previewFile.url} target="_blank" rel="noreferrer"><ArrowUpRight size={14}/> Open in tab</a><a className="secondary-button compact" href={previewFile.url} download={previewFile.filename}><Download size={14}/> Download</a><button className="icon-button" onClick={closePreview}><X size={16}/></button></div></div><div className="preview-modal-body">{previewFile.mimeType === 'application/pdf' ? <embed title={previewFile.title} src={`${previewFile.url}#toolbar=1`} type="application/pdf" className="preview-frame"/> : <img src={previewFile.url} alt={previewFile.title} className="preview-image"/>}</div></div></div>}
    {toast && <div className={`toast ${toast.kind}`}><span>{toast.kind === 'success' ? <CheckCircle2 size={17}/> : <ShieldAlert size={17}/>}</span>{toast.text}<button onClick={() => setToast(null)}><X size={14}/></button></div>}
  </div>;
}

function LoginScreen({ onLogin }: { onLogin: (email: string, password: string) => Promise<void> }) {
  const [email, setEmail] = useState('io@lexvault.local');
  const [password, setPassword] = useState('Officer@LexVault2026!');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const demoPresets = [
    { label: 'IO', email: 'io@lexvault.local', password: 'Officer@LexVault2026!' },
    { label: 'Legal', email: 'legal@lexvault.local', password: 'Legal@LexVault2026!' },
    { label: 'Admin', email: 'admin@lexvault.local', password: 'Admin@LexVault2026!' },
    { label: 'Auditor', email: 'auditor@lexvault.local', password: 'Audit@LexVault2026!' }
  ];
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setLoading(true); setError('');
    try { await onLogin(email, password); } catch (err) { setError((err as Error).message); } finally { setLoading(false); }
  };
  return <div className="login-page"><div className="login-ambient ambient-one"/><div className="login-ambient ambient-two"/><div className="login-left"><div className="brand brand-login"><div className="brand-mark"><ShieldCheck size={23}/></div><div><div className="brand-name">LexVault</div><div className="brand-sub">EVIDENCE WORKSPACE</div></div></div><div className="login-copy"><div className="eyebrow"><span className="pulse-dot"/> SECURE DOCUMENT INTELLIGENCE</div><h1>Every record.<br/><span>Every action.</span><br/>Accounted for.</h1><p>A controlled workspace for investigation records, legal filings, and evidentiary chain of custody.</p><div className="login-features"><div><LockKeyhole size={16}/><span>Encrypted at rest</span></div><div><Fingerprint size={16}/><span>Tamper-evident history</span></div><div><ShieldCheck size={16}/><span>Case-level access control</span></div></div></div><div className="login-left-foot">DESIGNED FOR ACCOUNTABILITY <span>·</span> BUILT FOR EVIDENCE</div></div><div className="login-right"><form className="login-card" onSubmit={submit}><div className="login-icon"><KeyRound size={21}/></div><div className="login-card-title">Sign in to LexVault</div><p className="muted">Use your assigned account to access the workspace.</p><label className="field-label">EMAIL ADDRESS</label><input className="field" type="email" value={email} onChange={e => setEmail(e.target.value)} autoComplete="username" required/><label className="field-label">PASSWORD</label><input className="field" type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required/><div className="login-hint"><LockKeyhole size={13}/> Session protected · refresh token rotation enabled</div>{error && <div className="inline-error">{error}</div>}<button className="primary-button full" disabled={loading}>{loading ? 'Authenticating…' : 'Enter secure workspace'} <ArrowUpRight size={16}/></button><div className="demo-note"><strong>Local demo quick-fill</strong><span>Switch between seeded roles during your walkthrough:</span><div className="demo-roles">{demoPresets.map(p => <button type="button" key={p.label} className={`demo-role-btn ${email === p.email ? 'active' : ''}`} onClick={() => { setEmail(p.email); setPassword(p.password); setError(''); }}>{p.label}</button>)}</div></div></form><div className="login-right-foot">© LEXVAULT · DEVELOPMENT DEMO · NOT A CERTIFIED FORENSIC SYSTEM</div></div></div>;
}

function PageHeading({ eyebrow, title, description, action }: { eyebrow: string; title: string; description: string; action?: ReactNode }) {
  return <div className="page-heading"><div><div className="eyebrow">{eyebrow}</div><h1>{title}</h1><p>{description}</p></div>{action && <div className="heading-action">{action}</div>}</div>;
}

function OverviewPage({ user, onNavigate, onOpenCase, onOpenDoc, onPreviewDoc }: { user: User; onNavigate: (tab: string) => void; onOpenCase: (id: string) => void; onOpenDoc: (id: string) => void; onPreviewDoc: (doc: Doc) => void }) {
  const [stats, setStats] = useState<any>(null);
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [docs, setDocs] = useState<Doc[]>([]);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let live = true;
    Promise.all([api('/overview'), user.role !== 'auditor' ? api('/cases') : Promise.resolve({ cases: [] }), user.role !== 'auditor' ? api('/documents') : Promise.resolve({ documents: [] })])
      .then(([s, c, d]: any[]) => { if (live) { setStats(s.stats); setCases(c.cases ?? []); setDocs(d.documents ?? []); } })
      .catch(() => undefined).finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, [user.role]);
  return <>
    <PageHeading eyebrow="COMMAND CENTER / OVERVIEW" title={`Good day, ${user.name.split(' ')[0]}.`} description="A live view of case records, document integrity, and controlled access." action={<span className="date-stamp"><Clock3 size={14}/>{new Date().toLocaleDateString([], { weekday: 'long', day: 'numeric', month: 'long' })}</span>}/>
    {user.role === 'auditor' ? <div className="stats-grid two"><StatCard icon={Fingerprint} label="AUDIT ENTRIES" value={loading ? '—' : stats?.auditEntries ?? 0} hint="Recorded system actions"/><StatCard icon={ShieldCheck} label="CHAIN HEAD SEQUENCE" value={loading ? '—' : stats?.chainHead?.seq ?? 0} hint="Latest chained event"/></div> : <div className="stats-grid four"><StatCard icon={BriefcaseBusiness} label="ASSIGNED CASES" value={loading ? '—' : stats?.cases ?? 0} hint="Active case workspaces"/><StatCard icon={FileText} label="DOCUMENTS" value={loading ? '—' : stats?.documents ?? 0} hint="Permission-filtered records"/><StatCard icon={Archive} label="STORED VERSIONS" value={loading ? '—' : stats?.storedVersions ?? 0} hint="Immutable version history"/><StatCard icon={ShieldAlert} label="FLAGGED FOR REVIEW" value={loading ? '—' : stats?.flaggedDocuments ?? 0} hint={user.role === 'admin' ? 'Awaiting admin review' : 'Under review'} tone={(stats?.flaggedDocuments ?? 0) > 0 ? 'warning' : 'normal'}/></div>}
    <div className="section-heading"><div><h2>Integrity overview</h2><p>These checks describe stored-file consistency, not document authenticity.</p></div><span className="simulated-label"><span className="pulse-dot"/> P0 DEMO ENVIRONMENT</span></div>
    <div className="overview-grid"><div className="panel integrity-panel"><div className="panel-top"><div className="panel-icon blue"><ShieldCheck size={18}/></div><div><h3>Integrity verification</h3><span>SHA-256 against recorded upload</span></div><span className="status-pill success">READY</span></div><div className="integrity-visual"><div className="integrity-ring"><ShieldCheck size={30}/></div><div><strong>Verify on every download</strong><p>Each version is decrypted and hashed before content is delivered.</p></div></div><div className="integrity-foot"><span><i className="legend-dot green"/> Matches recorded upload</span><span><i className="legend-dot amber"/> Mismatch detected</span></div></div><div className="panel audit-mini"><div className="panel-top"><div className="panel-icon violet"><Fingerprint size={18}/></div><div><h3>Chain of custody</h3><span>Hash-linked event history</span></div></div><div className="chain-lines"><div className="chain-line"><span className="chain-node"/><div><strong>Recorded at each action</strong><p>Upload, version, sharing, download, scan retry</p></div></div><div className="chain-line"><span className="chain-node"/><div><strong>Sequential hash verification</strong><p>Detects modified or missing entries in this chain</p></div></div><div className="chain-line"><span className="chain-node"/><div><strong>Known boundary</strong><p>Full database control can rewrite the entire chain</p></div></div></div>{user.role === 'auditor' && <button className="text-button" onClick={() => onNavigate('audit')}>Open audit trail <ArrowUpRight size={14}/></button>}</div></div>
    <div className="section-heading"><div><h2>{user.role === 'auditor' ? 'Auditor workspace' : 'Recent case activity'}</h2><p>{user.role === 'auditor' ? 'Review and verify event history.' : 'Recently updated case workspaces available to your account.'}</p></div>{user.role !== 'auditor' && <button className="text-button" onClick={() => onNavigate('cases')}>View all cases <ArrowUpRight size={14}/></button>}</div>
    {user.role === 'auditor' ? <div className="panel audit-access-card"><Fingerprint size={23}/><div><strong>Audit trail is your primary workspace</strong><p>Inspect recorded actions, filter the log, and verify the complete hash chain.</p></div><button className="secondary-button" onClick={() => onNavigate('audit')}>Open audit trail <ArrowUpRight size={15}/></button></div> : <div className="case-grid">{cases.slice(0, 3).map(item => <CaseCard key={item._id} item={item} onClick={() => onOpenCase(item._id)}/>) }{cases.length === 0 && <EmptyState icon={BriefcaseBusiness} title="No cases assigned yet" text="Create a case or ask an administrator to assign you to one."/>}</div>}
    {user.role !== 'auditor' && <><div className="section-heading"><div><h2>Recent documents</h2><p>Records you are permitted to access.</p></div><button className="text-button" onClick={() => onNavigate('documents')}>Browse documents <ArrowUpRight size={14}/></button></div><div className="panel table-panel"><DocumentTable documents={docs.slice(0, 5)} onOpen={doc => onOpenDoc(doc._id)} onPreview={onPreviewDoc}/></div></>}
  </>;
}

function StatCard({ icon: Icon, label, value, hint, tone = 'normal' }: { icon: any; label: string; value: any; hint: string; tone?: string }) {
  return <div className="stat-card"><div className={`stat-icon ${tone}`}><Icon size={17}/></div><div className="stat-label">{label}</div><div className={`stat-value ${tone}`}>{value}</div><div className="stat-hint">{hint}</div></div>;
}

function CaseCard({ item, onClick }: { item: CaseItem; onClick: () => void }) {
  return <button className="case-card" onClick={onClick}><div className="case-card-top"><div className="case-folder"><Folder size={19}/></div><span className={`tiny-status ${item.status}`}>{titleCase(item.status)}</span></div><div className="case-number">{item.caseNumber}</div><h3>{item.title}</h3><p>{item.firNumber || 'No FIR reference'} · {titleCase(item.confidentiality)}</p><div className="case-card-bottom"><span><Users size={13}/> {item.members?.length ?? 0} members</span><span>Open case <ChevronRight size={14}/></span></div></button>;
}

function CasesPage({ user, selectedCaseId, setSelectedCaseId, onUpload, onOpenDoc, onPreviewDoc, notify }: { user: User; selectedCaseId: string | null; setSelectedCaseId: (id: string | null) => void; onUpload: (id: string) => void; onOpenDoc: (id: string) => void; onPreviewDoc: (doc: Doc) => void; notify: (text: string, kind?: 'success' | 'error') => void }) {
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [selected, setSelected] = useState<any>(null);
  const [documents, setDocuments] = useState<Doc[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [memberId, setMemberId] = useState('');
  const [memberRole, setMemberRole] = useState('view');
  const [memberExpiry, setMemberExpiry] = useState('');
  const canCreate = ['admin', 'investigating_officer'].includes(user.role);
  const canManage = user.role === 'admin' || (user.role === 'investigating_officer' && hasActiveCaseRole(selected as CaseItem | null, user.id, ['manage']));
  const canUploadSelected = ['investigating_officer', 'legal_officer'].includes(user.role) && hasActiveContribution(selected as CaseItem | null, user.id);

  const loadCases = useCallback(async () => {
    setLoading(true);
    try { const data = await api<{ cases: CaseItem[] }>('/cases'); setCases(data.cases); }
    catch (err) { notify((err as Error).message, 'error'); }
    finally { setLoading(false); }
  }, [notify]);
  useEffect(() => { void loadCases(); }, [loadCases]);

  const openCase = async (id: string) => {
    setSelectedCaseId(id);
    try {
      const [caseData, docData] = await Promise.all([api<any>(`/cases/${id}`), api<any>(`/documents?caseId=${encodeURIComponent(id)}`)]);
      setSelected(caseData.case); setDocuments(docData.documents);
      if (user.role === 'admin' || user.role === 'investigating_officer' || user.role === 'legal_officer') {
        const directory = await api<any>('/users/directory').catch(() => ({ users: [] })); setUsers(directory.users);
      }
    } catch (err) { notify((err as Error).message, 'error'); }
  };
  useEffect(() => { if (selectedCaseId && !selected) void openCase(selectedCaseId); /* initial deep-link selection */ }, [selectedCaseId]);

  const createCase = async (form: FormData) => {
    try {
      const body = Object.fromEntries(form.entries());
      const data = await api<any>('/cases', { method: 'POST', body: JSON.stringify(body) });
      notify('Case created and creator assigned as case manager.'); setCreating(false); await loadCases(); await openCase(data.case._id);
    } catch (err) { notify((err as Error).message, 'error'); }
  };
  const assignMember = async () => {
    if (!memberId || !selected) return;
    try {
      const data = await api<any>(`/cases/${selected._id}/members`, { method: 'POST', body: JSON.stringify({ userId: memberId, caseRole: memberRole, expiresAt: memberExpiry ? new Date(memberExpiry).toISOString() : null }) });
      setSelected(data.case); setMemberId(''); setMemberExpiry(''); notify('Case access updated and audit-logged.'); await loadCases();
    } catch (err) { notify((err as Error).message, 'error'); }
  };
  const removeMember = async (id: string) => {
    try { await api(`/cases/${selected._id}/members/${id}`, { method: 'DELETE' }); await openCase(selected._id); notify('Case membership revoked.'); }
    catch (err) { notify((err as Error).message, 'error'); }
  };

  if (selected) return <>
    <button className="back-link" onClick={() => { setSelected(null); setSelectedCaseId(null); }}><ArrowLeft size={15}/> All cases</button>
    <PageHeading eyebrow={`CASE FILE / ${selected.caseNumber}`} title={selected.title} description={`${selected.firNumber || 'No FIR number'} · ${titleCase(selected.confidentiality)} · Created ${formatDate(selected.createdAt)}`} action={canUploadSelected && <button className="primary-button" onClick={() => onUpload(selected._id)}><FilePlus2 size={16}/> Upload document</button>}/>
    <div className="case-detail-grid"><div className="panel detail-main"><div className="panel-heading"><div><h3>Case documents</h3><p>Click a document to open its history, or click View to decrypt & preview.</p></div><span className="count-pill">{documents.length} records</span></div>{documents.length ? <DocumentTable documents={documents} onOpen={doc => onOpenDoc(doc._id)} onPreview={onPreviewDoc}/> : <EmptyState icon={FileText} title="No documents attached" text="Upload the first case document to establish its recorded history."/>}</div><div className="panel members-panel"><div className="panel-heading"><div><h3>Case members</h3><p>Access is rechecked on every request.</p></div><span className="count-pill">{selected.members?.length ?? 0}</span></div><div className="member-list">{(selected.members ?? []).map((m: any) => <div className="member-row" key={m.userId?._id ?? m.userId}><div className="avatar avatar-tiny">{(m.userId?.name ?? 'U').slice(0, 1)}</div><div className="member-meta"><strong>{m.userId?.name ?? 'User'}</strong><span>{m.userId?.email ?? ''}</span></div><div className="member-permission"><b>{titleCase(m.caseRole)}</b><small>{m.expiresAt ? `Until ${formatDate(m.expiresAt)}` : 'No expiry'}</small></div>{canManage && String(m.userId?._id ?? m.userId) !== user.id && <button className="icon-button danger-icon" title="Revoke membership" onClick={() => removeMember(String(m.userId?._id ?? m.userId))}><X size={14}/></button>}</div>)}</div>{canManage && <div className="add-member"><div className="subsection-title">ASSIGN MEMBER</div><select className="field" value={memberId} onChange={e => setMemberId(e.target.value)}><option value="">Choose active user</option>{users.filter(u => !(selected.members ?? []).some((m: any) => String(m.userId?._id ?? m.userId) === u.id)).map(u => <option value={u.id} key={u.id}>{u.name} · {roleShort[u.role]}</option>)}</select><div className="form-row"><select className="field" value={memberRole} onChange={e => setMemberRole(e.target.value)}><option value="view">View</option><option value="contribute">Contribute</option><option value="manage">Manage</option></select><input className="field" type="datetime-local" value={memberExpiry} onChange={e => setMemberExpiry(e.target.value)} title="Optional expiry"/></div><button className="secondary-button full" onClick={assignMember} disabled={!memberId}><Plus size={14}/> Add to case</button></div>}</div></div>
  </>;

  return <>
    <PageHeading eyebrow="CASE MANAGEMENT / REGISTER" title="Case workspaces" description="Each case is a controlled boundary for documents, officers, and chain-of-custody events." action={canCreate && <button className="primary-button" onClick={() => setCreating(v => !v)}><Plus size={16}/> New case</button>}/>
    {creating && <CaseCreateForm onCancel={() => setCreating(false)} onSubmit={createCase}/>}
    {loading ? <LoadingBlock/> : cases.length ? <div className="case-grid">{cases.map(item => <CaseCard key={item._id} item={item} onClick={() => void openCase(item._id)}/>)}</div> : <EmptyState icon={BriefcaseBusiness} title="No case workspaces yet" text="Create a case or ask an administrator to assign you to one."/>}
  </>;
}

function CaseCreateForm({ onCancel, onSubmit }: { onCancel: () => void; onSubmit: (data: FormData) => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const submit = (e: FormEvent<HTMLFormElement>) => { e.preventDefault(); setBusy(true); void onSubmit(new FormData(e.currentTarget)).finally(() => setBusy(false)); };
  return <form className="panel form-panel" onSubmit={submit}><div className="panel-heading"><div><h3>Register new case</h3><p>The creator receives the initial Manager membership.</p></div><button type="button" className="icon-button" onClick={onCancel}><X size={16}/></button></div><div className="form-grid"><Field label="CASE TITLE"><input className="field" name="title" placeholder="e.g. Sector 12 financial fraud" required minLength={3}/></Field><Field label="CASE NUMBER"><input className="field" name="caseNumber" placeholder="LV-2026-001" required/></Field><Field label="FIR NUMBER"><input className="field" name="firNumber" placeholder="FIR/2026/0001"/></Field><Field label="CONFIDENTIALITY"><select className="field" name="confidentiality"><option value="restricted">Restricted</option><option value="public">Public</option><option value="confidential">Confidential</option><option value="top_secret">Top Secret</option></select></Field><Field label="DESCRIPTION" wide><textarea className="field textarea" name="description" placeholder="Brief case context…" rows={2}/></Field></div><div className="form-actions"><button type="button" className="secondary-button" onClick={onCancel}>Cancel</button><button className="primary-button" disabled={busy}><FolderPlus size={15}/> Create case</button></div></form>;
}

function DocumentsPage({ user, selectedCaseId, selectedDocId, setSelectedDocId, onPreviewDoc, notify }: { user: User; selectedCaseId: string | null; selectedDocId: string | null; setSelectedDocId: (id: string | null) => void; onPreviewDoc: (doc: Doc) => void; notify: (text: string, kind?: 'success' | 'error') => void }) {
  const [documents, setDocuments] = useState<Doc[]>([]);
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [query, setQuery] = useState('');
  const [caseId, setCaseId] = useState(selectedCaseId ?? '');
  const [type, setType] = useState('');
  const [uploaderId, setUploaderId] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [uploaders, setUploaders] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [showUpload, setShowUpload] = useState(false);
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (query.trim()) params.set('q', query.trim());
      if (caseId) params.set('caseId', caseId);
      if (type) params.set('type', type);
      if (uploaderId) params.set('uploaderId', uploaderId);
      if (from) params.set('from', from);
      if (to) params.set('to', to);
      const data = await api<{ documents: Doc[] }>(`/documents?${params.toString()}`); setDocuments(data.documents);
    } catch (err) { notify((err as Error).message, 'error'); }
    finally { setLoading(false); }
  }, [query, caseId, type, uploaderId, from, to, notify]);
  useEffect(() => {
    api<any>('/cases').then(data => setCases(data.cases)).catch(() => undefined);
    api<any>('/users/directory').then(data => setUploaders(data.users)).catch(() => undefined);
  }, []);
  const uploadableCases = cases.filter(c => ['investigating_officer', 'legal_officer'].includes(user.role) && hasActiveContribution(c, user.id));
  useEffect(() => { void load(); }, [load]);

  const submitUpload = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault(); const form = new FormData(e.currentTarget);
    if (!form.get('confidentiality')) form.delete('confidentiality');
    const targetCaseId = String(form.get('caseId') || ''); if (!targetCaseId) { notify('Choose a case before uploading.', 'error'); return; }
    setUploading(true);
    try {
      await api(`/documents/cases/${targetCaseId}`, { method: 'POST', body: form });
      notify('Encrypted document uploaded. SHA-256 recorded; simulated scan queued where policy permits.'); setShowUpload(false); setCaseId(targetCaseId); setSelectedDocId(null); await load();
    } catch (err) { notify((err as Error).message, 'error'); }
    finally { setUploading(false); }
  };

  if (selectedDocId) return <DocumentDetail id={selectedDocId} user={user} onBack={() => { setSelectedDocId(null); void load(); }} notify={notify}/>;

  return <>
    <PageHeading eyebrow="DOCUMENT REGISTRY / SEARCH" title="Documents" description="Search case metadata and inspect immutable file versions. Unauthorized records are excluded by the server." action={uploadableCases.length > 0 && <button className="primary-button" onClick={() => setShowUpload(v => !v)}><FilePlus2 size={16}/> Upload document</button>}/>
    {showUpload && <form className="panel form-panel upload-panel" onSubmit={submitUpload}><div className="panel-heading"><div><h3>Secure upload</h3><p>Accepted: PDF, DOCX, JPG, PNG · Maximum 25 MB.</p></div><button type="button" className="icon-button" onClick={() => setShowUpload(false)}><X size={16}/></button></div><div className="form-grid"><Field label="CASE"><select className="field" name="caseId" defaultValue={caseId} required><option value="">Select case</option>{uploadableCases.map(c => <option key={c._id} value={c._id}>{c.caseNumber} · {c.title}</option>)}</select></Field><Field label="DOCUMENT TITLE"><input className="field" name="title" placeholder="Witness statement — 01" required/></Field><Field label="DOCUMENT TYPE"><select className="field" name="type">{user.role === 'legal_officer' ? <option value="court_filing">Court filing</option> : <><option value="fir">FIR</option><option value="witness_statement">Witness statement</option><option value="court_filing">Court filing</option><option value="evidence_photo">Evidence photo</option><option value="other">Other</option></>}</select></Field><Field label="CONFIDENTIALITY"><select className="field" name="confidentiality"><option value="">Inherit case default</option><option value="public">Public</option><option value="restricted">Restricted</option><option value="confidential">Confidential</option><option value="top_secret">Top Secret</option></select></Field><Field label="FIR NUMBER"><input className="field" name="firNumber" placeholder="Optional FIR reference"/></Field><Field label="TAGS"><input className="field" name="tags" placeholder="evidence, witness, 2026"/></Field><Field label="VERSION NOTE"><input className="field" name="note" placeholder="Initial upload note"/></Field><Field label="FILE" wide><input className="field file-field" type="file" name="file" accept=".pdf,.docx,.jpg,.jpeg,.png" required/></Field></div><div className="upload-security-note"><ShieldCheck size={15}/> Plaintext is hashed, encrypted with a unique per-version key, and sent to MinIO as ciphertext.</div><div className="form-actions"><button type="button" className="secondary-button" onClick={() => setShowUpload(false)}>Cancel</button><button className="primary-button" disabled={uploading}>{uploading ? 'Encrypting & storing…' : 'Encrypt and upload'} <ArrowUpRight size={15}/></button></div></form>}
    <div className="filter-bar"><div className="search-field"><Search size={16}/><input value={query} onChange={e => setQuery(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') void load(); }} placeholder="Search case number, FIR, title, or tags…"/><button onClick={() => void load()}><Search size={14}/></button></div><select className="field filter-select" value={caseId} onChange={e => setCaseId(e.target.value)}><option value="">All accessible cases</option>{cases.map(c => <option value={c._id} key={c._id}>{c.caseNumber}</option>)}</select><select className="field filter-select" value={type} onChange={e => setType(e.target.value)}><option value="">All document types</option><option value="fir">FIR</option><option value="witness_statement">Witness statement</option><option value="court_filing">Court filing</option><option value="evidence_photo">Evidence photo</option><option value="other">Other</option></select><select className="field filter-select" value={uploaderId} onChange={e => setUploaderId(e.target.value)}><option value="">Any uploader</option>{uploaders.map(u => <option value={u.id} key={u.id}>{u.name}</option>)}</select><input className="field filter-select date-filter" type="date" aria-label="Created from" title="Created from" value={from} onChange={e => setFrom(e.target.value)}/><input className="field filter-select date-filter" type="date" aria-label="Created to" title="Created to" value={to} onChange={e => setTo(e.target.value)}/><button className="secondary-button compact" onClick={() => void load()}><RefreshCw size={14}/> Apply</button></div>
    <div className="panel table-panel">{loading ? <LoadingBlock/> : <DocumentTable documents={documents} onOpen={doc => setSelectedDocId(doc._id)} onPreview={onPreviewDoc}/>}</div>
  </>;
}

function DocumentTable({ documents, onOpen, onPreview }: { documents: Doc[]; onOpen: (doc: Doc) => void; onPreview?: (doc: Doc) => void }) {
  if (!documents.length) return <EmptyState icon={FileSearch} title="No matching documents" text="Try another search or upload the first document for this case."/>;
  return <div className="table-scroll"><table className="data-table"><thead><tr><th>DOCUMENT</th><th>CASE</th><th>TYPE</th><th>INTEGRITY</th><th>AUTHENTICITY ASSESSMENT</th><th>UPDATED</th><th/></tr></thead><tbody>{documents.map(doc => <tr key={doc._id} className="clickable-row" onClick={() => onOpen(doc)}><td><div className="doc-cell"><div className="file-icon"><FileText size={16}/></div><div><strong>{doc.title}</strong><span>{doc.firNumber || doc.currentVersionId?.originalName || 'No FIR reference'}</span></div></div></td><td><span className="mono-label">{doc.caseId?.caseNumber ?? '—'}</span></td><td><span className="soft-tag">{titleCase(doc.type)}</span></td><td><span className={`integrity-label ${doc.integrityStatus === 'mismatch' ? 'bad' : doc.integrityStatus === 'matches' ? 'good' : ''}`}>{doc.integrityStatus === 'mismatch' ? 'Mismatch detected' : doc.integrityStatus === 'matches' ? 'Matches upload' : 'Not verified'}</span></td><td><ScanBadge version={doc.currentVersionId}/></td><td className="date-cell">{formatDate(doc.updatedAt ?? doc.createdAt)}</td><td onClick={e => e.stopPropagation()}><div className="review-actions">{onPreview && <button className="secondary-button compact" onClick={() => onPreview(doc)} title="Decrypt, verify & view PDF"><Eye size={13}/> View</button>}<button className="icon-button row-open" onClick={() => onOpen(doc)} title="Open document"><ChevronRight size={16}/></button></div></td></tr>)}</tbody></table></div>;
}

function ScanBadge({ version }: { version: any }) {
  const status = version?.scanStatus ?? 'pending';
  const label = status === 'clean' ? 'Clean · advisory' : status === 'suspicious' ? 'Suspicious' : status === 'reviewed' ? 'Reviewed' : status === 'not_scanned_policy' ? 'Not scanned (policy)' : status === 'scanning' ? 'Scanning' : 'Pending scan';
  return <span className={`scan-badge ${status}`}><i/>{label}{version?.scanLabel === 'Simulated' && <small>SIMULATED</small>}</span>;
}

function DocumentDetail({ id, user, onBack, notify }: { id: string; user: User; onBack: () => void; notify: (text: string, kind?: 'success' | 'error') => void }) {
  const [data, setData] = useState<any>(null);
  const [directory, setDirectory] = useState<User[]>([]);
  const [busy, setBusy] = useState(false);
  const [showVersion, setShowVersion] = useState(false);
  const [showShare, setShowShare] = useState(false);
  const [shareUser, setShareUser] = useState('');
  const [sharePermission, setSharePermission] = useState('view');
  const [shareExpiry, setShareExpiry] = useState('');
  const [verifyReport, setVerifyReport] = useState<any>(null);
  const load = useCallback(async () => {
    try { const result = await api<any>(`/documents/${id}`); setData(result); }
    catch (err) { notify((err as Error).message, 'error'); }
  }, [id, notify]);
  useEffect(() => { void load(); if (user.role === 'investigating_officer') api<any>('/users/directory').then(d => setDirectory(d.users)).catch(() => undefined); }, [load, user.role]);

  const verifyVersion = async (versionNo: number) => {
    setBusy(true);
    try {
      const report = await api<any>(`/documents/${id}/verify/${versionNo}`, { method: 'POST' });
      setVerifyReport(report);
      notify(report.valid ? `Version ${versionNo} verified: Matches recorded upload.` : `Version ${versionNo}: Mismatch detected!`, report.valid ? 'success' : 'error');
      await load();
    } catch (err) { notify((err as Error).message, 'error'); }
    finally { setBusy(false); }
  };
  const triggerDemoTamper = async () => {
    setBusy(true);
    try {
      await api(`/documents/${id}/demo-tamper`, { method: 'POST' });
      notify('Demo tamper applied in MinIO. Click Verify to detect the mismatch.');
      setVerifyReport(null);
      await load();
    } catch (err) { notify((err as Error).message, 'error'); }
    finally { setBusy(false); }
  };

  const download = async (versionNo: number, mimeType = '') => {
    setBusy(true);
    const canPreviewInline = mimeType === 'application/pdf' || mimeType.startsWith('image/');
    const previewWindow = canPreviewInline ? window.open('about:blank', '_blank') : null;
    try {
      const file = await downloadFile(`/documents/${id}/download/${versionNo}`);
      const url = URL.createObjectURL(file.blob);
      if (previewWindow) {
        previewWindow.location.href = url;
      } else {
        const anchor = document.createElement('a'); anchor.href = url; anchor.download = file.filename; anchor.click();
      }
      window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
      notify('Integrity verified: Matches recorded upload.'); await load();
    } catch (err) { previewWindow?.close(); notify((err as Error).message, 'error'); await load(); }
    finally { setBusy(false); }
  };
  const uploadVersion = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault(); const form = new FormData(e.currentTarget); setBusy(true);
    try { await api(`/documents/${id}/versions`, { method: 'POST', body: form }); notify('New immutable version stored.'); setShowVersion(false); await load(); }
    catch (err) { notify((err as Error).message, 'error'); }
    finally { setBusy(false); }
  };
  const shareDocument = async () => {
    setBusy(true);
    try { await api(`/documents/${id}/shares`, { method: 'POST', body: JSON.stringify({ targetUserId: shareUser, permission: sharePermission, expiresAt: shareExpiry ? new Date(shareExpiry).toISOString() : null }) }); notify('Document share created and logged.'); setShowShare(false); setShareUser(''); await load(); }
    catch (err) { notify((err as Error).message, 'error'); }
    finally { setBusy(false); }
  };
  const revokeShare = async (shareId: string) => { try { await api(`/documents/${id}/shares/${shareId}`, { method: 'DELETE' }); notify('Share revoked immediately.'); await load(); } catch (err) { notify((err as Error).message, 'error'); } };
  if (!data) return <><button className="back-link" onClick={onBack}><ArrowLeft size={15}/> Documents</button><LoadingBlock/></>;
  const doc = data.document;
  return <>
    <button className="back-link" onClick={onBack}><ArrowLeft size={15}/> Back to documents</button>
    <PageHeading eyebrow={`DOCUMENT RECORD / ${String(doc._id).slice(-8).toUpperCase()}`} title={doc.title} description={`${doc.caseId?.caseNumber ?? doc.caseId} · ${titleCase(doc.type)} · ${titleCase(doc.confidentiality)}`} action={data.permissions?.canContribute && <button className="primary-button" onClick={() => setShowVersion(v => !v)}><FilePlus2 size={16}/> New version</button>}/>
    <div className="doc-detail-grid"><div className="panel version-panel"><div className="panel-heading"><div><h3>Version history</h3><p>Previous versions are retained and never overwritten.</p></div><span className="count-pill">{data.versions.length} versions</span></div>{verifyReport && <div className={`verify-report ${verifyReport.valid ? 'ok' : 'bad'}`}><div className="verify-report-top"><strong>{verifyReport.valid ? 'Integrity verified: Matches recorded upload' : 'Integrity alert: Mismatch detected'} (v{verifyReport.versionNo})</strong><button className="icon-button" onClick={() => setVerifyReport(null)}><X size={14}/></button></div><p>{verifyReport.message}</p><div className="hash-line"><span>AES-GCM TAG</span><code>{verifyReport.gcmAuthenticated ? 'Authenticated' : 'Authentication failed'}</code></div><div className="hash-line"><span>RECORDED SHA-256</span><code>{verifyReport.recordedSha256}</code></div><div className="hash-line"><span>COMPUTED SHA-256</span><code>{verifyReport.computedSha256 ?? 'Aborted (decryption failed)'}</code></div></div>}{showVersion && <form className="inline-upload" onSubmit={uploadVersion}><Field label="VERSION FILE"><input className="field file-field" type="file" name="file" accept=".pdf,.docx,.jpg,.jpeg,.png" required/></Field><Field label="VERSION NOTE"><input className="field" name="note" placeholder="What changed in this version?"/></Field><div className="form-actions"><button type="button" className="secondary-button" onClick={() => setShowVersion(false)}>Cancel</button><button className="primary-button" disabled={busy}>Store version</button></div></form>}
      <div className="version-list">{data.versions.map((v: any, i: number) => <div className={`version-row ${i === 0 ? 'latest' : ''}`} key={v._id}><div className="version-symbol">{i === 0 ? <FileCheck2 size={17}/> : <FileClock size={17}/>}</div><div className="version-main"><div className="version-title"><strong>Version {v.versionNo}</strong>{i === 0 && <span className="latest-tag">CURRENT</span>}<ScanBadge version={v}/></div><div className="version-sub">{v.originalName} · {(v.sizeBytes / 1024).toFixed(1)} KB · {formatDate(v.createdAt)}</div>{v.note && <p className="version-note">{v.note}</p>}<div className="hash-line"><span>SHA-256</span><code>{v.sha256}</code></div>{v.scanSummary && <div className="scan-summary">{v.scanSummary}</div>}</div><div className="review-actions"><button className="secondary-button compact" disabled={busy} onClick={() => void verifyVersion(v.versionNo)}><ShieldCheck size={14}/> Verify</button><button className="secondary-button compact" disabled={busy} onClick={() => void download(v.versionNo, v.mimeType)}><Download size={14}/> View</button></div></div>)}</div>
    </div><div className="panel doc-side-panel"><div className="panel-heading"><div><h3>Record integrity</h3><p>Integrity is distinct from authenticity.</p></div></div><div className={`integrity-result ${doc.integrityStatus === 'mismatch' ? 'failed' : 'verified'}`}><div>{doc.integrityStatus === 'mismatch' ? <ShieldAlert size={21}/> : <ShieldCheck size={21}/>}</div><strong>{doc.integrityStatus === 'mismatch' ? 'Mismatch detected' : doc.integrityStatus === 'matches' ? 'Matches recorded upload' : 'Not yet verified'}</strong><span>{doc.integrityStatus === 'mismatch' ? 'A stored version failed integrity validation.' : 'The latest verification performs a fresh decryption and SHA-256 comparison.'}</span></div><div className="detail-meta"><div><span>CREATED</span><strong>{formatDate(doc.createdAt)}</strong></div><div><span>FIR NUMBER</span><strong>{doc.firNumber || '—'}</strong></div><div><span>DOCUMENT STATUS</span><strong>{titleCase(doc.status)}</strong></div><div><span>CONFIDENTIALITY</span><strong>{titleCase(doc.confidentiality)}</strong></div></div>{data.permissions?.canDemoTamper && <div className="share-block"><div className="subsection-title">DEMO CONTROLS</div><button className="secondary-button full" disabled={busy} onClick={() => void triggerDemoTamper()}><ShieldAlert size={14}/> Demo: Tamper stored file</button></div>}{data.permissions?.canShare && <div className="share-block"><div className="subsection-title">CONTROLLED SHARING</div><button className="secondary-button full" onClick={() => setShowShare(v => !v)}><Users size={14}/> Share this document</button>{showShare && <div className="share-form"><select className="field" value={shareUser} onChange={e => setShareUser(e.target.value)}><option value="">Select recipient</option>{directory.filter(u => u.id !== user.id).map(u => <option key={u.id} value={u.id}>{u.name} · {roleShort[u.role]}</option>)}</select><select className="field" value={sharePermission} onChange={e => setSharePermission(e.target.value)}><option value="view">View only</option><option value="contribute">Contribute</option></select><input className="field" type="datetime-local" value={shareExpiry} onChange={e => setShareExpiry(e.target.value)}/><button className="primary-button full" disabled={!shareUser || busy} onClick={() => void shareDocument()}>Grant access</button></div>}{data.shares?.length > 0 && <div className="share-list">{data.shares.map((s: any) => <div className="share-item" key={s._id}><div><strong>{s.targetUserId?.name}</strong><span>{titleCase(s.permission)} · {s.expiresAt ? `Expires ${formatDate(s.expiresAt)}` : 'No expiry'}</span></div><button className="icon-button danger-icon" title="Revoke share" onClick={() => void revokeShare(s._id)}><X size={14}/></button></div>)}</div>}</div>}</div></div>
  </>;
}

function ReviewQueuePage({ notify, onOpenDoc }: { notify: (text: string, kind?: 'success' | 'error') => void; onOpenDoc: (id: string) => void }) {
  const [documents, setDocuments] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const load = useCallback(async () => { setLoading(true); try { const data = await api<any>('/documents/flagged'); setDocuments(data.documents); } catch (err) { notify((err as Error).message, 'error'); } finally { setLoading(false); } }, [notify]);
  useEffect(() => { void load(); }, [load]);
  const retry = async (id: string) => { try { await api(`/documents/${id}/retry-scan`, { method: 'POST' }); notify('Manual scan retry queued and audit-logged.'); await load(); } catch (err) { notify((err as Error).message, 'error'); } };
  const markReviewed = async (id: string) => { try { await api(`/documents/${id}/review`, { method: 'POST', body: JSON.stringify({ note: 'Reviewed by Admin in queue' }) }); notify('Document marked as reviewed and audit-logged.'); await load(); } catch (err) { notify((err as Error).message, 'error'); } };
  return <><PageHeading eyebrow="ADMINISTRATION / REVIEW QUEUE" title="Document review" description="Review simulated risk flags and retry failed mock scans. Results are advisory, not forensic findings." action={<button className="secondary-button" onClick={() => void load()}><RefreshCw size={14}/> Refresh queue</button>}/><div className="notice-banner warning-notice"><ShieldAlert size={18}/><div><strong>Simulated AI risk assessment</strong><p>The current provider is a deterministic mock. A flag does not establish forgery; a clean result does not establish authenticity.</p></div></div>{loading ? <LoadingBlock/> : documents.length ? <div className="review-list">{documents.map(doc => { const v = doc.currentVersionId; const failed = v?.scanStatus === 'pending' && (v?.scanFailed || String(v?.scanSummary ?? '').startsWith('Scan failed')); return <div className="panel review-card" key={doc._id}><div className="review-icon">{failed ? <Clock3 size={19}/> : <ShieldAlert size={19}/>}</div><div className="review-content"><div className="review-title"><strong>{doc.title}</strong><span className={`status-pill ${failed ? 'warning' : 'danger'}`}>{failed ? 'SCAN FAILED' : 'UNDER REVIEW'}</span></div><p>{doc.caseId?.caseNumber} · {titleCase(doc.type)} · Uploaded {formatDate(v?.createdAt)}</p><div className="review-summary">{v?.scanSummary || 'Flagged for Admin review.'}</div></div><div className="review-actions">{failed ? <button className="secondary-button compact" onClick={() => void retry(doc._id)}><RefreshCw size={14}/> Retry scan</button> : <button className="secondary-button compact" onClick={() => void markReviewed(doc._id)}><Check size={14}/> Mark reviewed</button>}<span className="review-meta-only">METADATA VIEW</span></div></div>; })}</div> : <EmptyState icon={ShieldCheck} title="Review queue is clear" text="No suspicious results or failed mock scans are waiting for action."/>}</>;
}

function AuditPage({ notify }: { notify: (text: string, kind?: 'success' | 'error') => void }) {
  const [entries, setEntries] = useState<any[]>([]);
  const [verification, setVerification] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [action, setAction] = useState('');
  const [entityType, setEntityType] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [page, setPage] = useState(1);
  const [pages, setPages] = useState(1);
  const [total, setTotal] = useState(0);
  const load = useCallback(async (targetPage = page) => { setLoading(true); try { const params = new URLSearchParams({ page: String(targetPage), limit: '25' }); if (action) params.set('action', action); if (entityType) params.set('entityType', entityType); if (from) params.set('from', from); if (to) params.set('to', to); const data = await api<any>(`/audit?${params.toString()}`); setEntries(data.entries); setPages(Math.max(1, data.pages ?? 1)); setTotal(data.total ?? 0); } catch (err) { notify((err as Error).message, 'error'); } finally { setLoading(false); } }, [action, entityType, from, to, page, notify]);
  useEffect(() => { void load(page); }, [load, page]);
  const verify = async () => { try { const result = await api<any>('/audit/verify'); setVerification(result); notify(result.valid ? `Audit chain valid · ${result.checked} entries checked.` : `Chain break detected at sequence ${result.failedSeq}.`, result.valid ? 'success' : 'error'); } catch (err) { notify((err as Error).message, 'error'); } };
  return <><PageHeading eyebrow="OVERSIGHT / AUDIT LOG" title="Chain of custody" description="Every recorded event links to the previous entry. This log is append-only through the application API." action={<button className="primary-button" onClick={() => void verify()}><ShieldCheck size={16}/> Verify chain</button>}/>{verification && <div className={`notice-banner ${verification.valid ? 'success-notice' : 'warning-notice'}`}><div className="verify-icon">{verification.valid ? <CheckCircle2 size={19}/> : <ShieldAlert size={19}/>}</div><div><strong>{verification.valid ? 'Audit chain verified' : `Chain integrity failed at sequence ${verification.failedSeq}`}</strong><p>{verification.valid ? `${verification.checked} sequential entries passed hash verification.` : `Checked ${verification.checked} entries before the break. Expected previous hash: ${verification.expectedHash ?? '—'}`}</p></div></div>}<div className="filter-bar"><div className="filter-intro"><Fingerprint size={16}/> EVENT LEDGER ({total})</div><select className="field filter-select" value={entityType} onChange={e => { setPage(1); setEntityType(e.target.value); }}><option value="">All entity types</option><option value="user">Users</option><option value="case">Cases</option><option value="document">Documents</option><option value="asset">Assets</option></select><input className="field filter-select" placeholder="Exact action" value={action} onChange={e => { setPage(1); setAction(e.target.value); }}/><input className="field filter-select date-filter" type="date" aria-label="From" title="From" value={from} onChange={e => { setPage(1); setFrom(e.target.value); }}/><input className="field filter-select date-filter" type="date" aria-label="To" title="To" value={to} onChange={e => { setPage(1); setTo(e.target.value); }}/><button className="secondary-button compact" onClick={() => void load(1)}><RefreshCw size={14}/> Filter</button></div><div className="panel table-panel">{loading ? <LoadingBlock/> : entries.length ? <div className="table-scroll"><table className="data-table audit-table"><thead><tr><th>SEQUENCE</th><th>EVENT</th><th>ACTOR</th><th>ENTITY</th><th>RESULT</th><th>TIMESTAMP</th><th>HASH CHAIN (PREV → ENTRY)</th></tr></thead><tbody>{entries.map(entry => { const broken = verification && !verification.valid && verification.failedSeq === entry.seq; return <tr key={entry._id} className={broken ? 'row-broken' : ''}><td><span className="sequence">#{String(entry.seq).padStart(4, '0')}</span>{broken && <span className="chain-break-tag">BREAK</span>}</td><td><strong className="event-name">{entry.action}</strong></td><td>{entry.actorId?.name ?? 'System'}</td><td><span className="soft-tag">{entry.entityType}</span></td><td><span className={`result-pill ${entry.result}`}>{entry.result}</span></td><td className="date-cell">{formatDate(entry.timestamp)}</td><td><code className="hash-preview">{entry.prevHash.slice(0, 10)}… → {entry.entryHash.slice(0, 12)}…</code></td></tr>; })}</tbody></table></div> : <EmptyState icon={Fingerprint} title="No audit entries" text="Application events will appear here as actions are performed."/>}</div>{pages > 1 && <div className="form-actions"><button className="secondary-button compact" disabled={page <= 1} onClick={() => setPage(p => Math.max(1, p - 1))}>Previous</button><span className="count-pill">Page {page} of {pages}</span><button className="secondary-button compact" disabled={page >= pages} onClick={() => setPage(p => Math.min(pages, p + 1))}>Next</button></div>}<div className="audit-disclaimer"><Shield size={15}/><span>Known limitation: a person with full write access to the database can rewrite the whole chain and recompute hashes. Independent hash anchoring is a roadmap item.</span></div></>;
}

function UsersPage({ notify }: { notify: (text: string, kind?: 'success' | 'error') => void }) {
  const [users, setUsers] = useState<User[]>([]);
  const [creating, setCreating] = useState(false);
  const [loading, setLoading] = useState(true);
  const load = useCallback(async () => { setLoading(true); try { const data = await api<any>('/users'); setUsers(data.users); } catch (err) { notify((err as Error).message, 'error'); } finally { setLoading(false); } }, [notify]);
  useEffect(() => { void load(); }, [load]);
  const create = async (e: FormEvent<HTMLFormElement>) => { e.preventDefault(); const body = Object.fromEntries(new FormData(e.currentTarget).entries()); try { await api('/users', { method: 'POST', body: JSON.stringify(body) }); notify('User created and ready for case assignment.'); setCreating(false); await load(); } catch (err) { notify((err as Error).message, 'error'); } };
  const toggle = async (user: User & { isActive?: boolean }) => { try { await api(`/users/${user.id}/active`, { method: 'PATCH', body: JSON.stringify({ isActive: user.isActive === false }) }); notify(user.isActive === false ? 'User activated.' : 'User deactivated; active sessions will be denied on next request.'); await load(); } catch (err) { notify((err as Error).message, 'error'); } };
  return <><PageHeading eyebrow="ADMINISTRATION / IDENTITY" title="User management" description="Create identities and assign global roles. Case membership separately controls document access." action={<button className="primary-button" onClick={() => setCreating(v => !v)}><UserCog size={16}/> Create user</button>}/>{creating && <form className="panel form-panel" onSubmit={create}><div className="panel-heading"><div><h3>Create user account</h3><p>There is no public self-registration.</p></div><button type="button" className="icon-button" onClick={() => setCreating(false)}><X size={16}/></button></div><div className="form-grid"><Field label="FULL NAME"><input name="name" className="field" required minLength={2}/></Field><Field label="EMAIL"><input name="email" type="email" className="field" required/></Field><Field label="TEMPORARY PASSWORD"><input name="password" type="password" className="field" minLength={10} required/></Field><Field label="GLOBAL ROLE"><select name="role" className="field"><option value="investigating_officer">Investigating Officer</option><option value="legal_officer">Legal Officer</option><option value="auditor">Auditor</option><option value="admin">Admin</option></select></Field></div><div className="form-actions"><button type="button" className="secondary-button" onClick={() => setCreating(false)}>Cancel</button><button className="primary-button"><Plus size={15}/> Create account</button></div></form>}<div className="panel table-panel">{loading ? <LoadingBlock/> : <div className="table-scroll"><table className="data-table"><thead><tr><th>USER</th><th>EMAIL</th><th>GLOBAL ROLE</th><th>ACCOUNT</th><th/></tr></thead><tbody>{users.map(u => <tr key={u.id}><td><div className="doc-cell"><div className="avatar avatar-tiny">{u.name.slice(0, 1)}</div><strong>{u.name}</strong></div></td><td>{u.email}</td><td><span className="soft-tag">{roleLabels[u.role]}</span></td><td><span className={`tiny-status ${u.isActive === false ? 'archived' : 'open'}`}>{u.isActive === false ? 'Inactive' : 'Active'}</span></td><td><button className="secondary-button compact" onClick={() => void toggle(u as any)}>{u.isActive === false ? 'Activate' : 'Deactivate'}</button></td></tr>)}</tbody></table></div>}</div></>;
}

function AssetsPage({ user, notify }: { user: User; notify: (text: string, kind?: 'success' | 'error') => void }) {
  const [assets, setAssets] = useState<any[]>([]);
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [q, setQ] = useState('');
  const [category, setCategory] = useState('');
  const [status, setStatus] = useState('');
  const [qrLookup, setQrLookup] = useState('');
  const [selected, setSelected] = useState<{ asset: any; qrCodeDataUrl: string } | null>(null);
  const [transferOfficer, setTransferOfficer] = useState('');
  const [transferDept, setTransferDept] = useState('');
  const [transferLocation, setTransferLocation] = useState('');
  const [transferNotes, setTransferNotes] = useState('');
  const [eventType, setEventType] = useState<'inspection' | 'maintenance' | 'return'>('inspection');
  const [eventCondition, setEventCondition] = useState('good');
  const [eventLocation, setEventLocation] = useState('');
  const [eventNotes, setEventNotes] = useState('');
  const [busy, setBusy] = useState(false);
  const canWrite = ['admin', 'investigating_officer'].includes(user.role);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (q.trim()) params.set('q', q.trim());
      if (category) params.set('category', category);
      if (status) params.set('status', status);
      const data = await api<{ assets: any[] }>(`/assets?${params.toString()}`);
      setAssets(data.assets);
    } catch (err) { notify((err as Error).message, 'error'); }
    finally { setLoading(false); }
  }, [q, category, status, notify]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    api<any>('/cases').then(d => setCases(d.cases ?? [])).catch(() => undefined);
    api<any>('/users/directory').then(d => setUsers(d.users ?? [])).catch(() => undefined);
  }, []);

  const openAsset = async (id: string) => {
    try { setSelected(await api(`/assets/${id}`)); }
    catch (err) { notify((err as Error).message, 'error'); }
  };

  const lookupQr = async (e: FormEvent) => {
    e.preventDefault();
    if (!qrLookup.trim()) return;
    try {
      const data = await api<any>(`/assets/qr/${encodeURIComponent(qrLookup.trim())}`);
      setSelected(data); setQrLookup('');
    } catch (err) { notify((err as Error).message, 'error'); }
  };

  const registerAsset = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault(); setBusy(true);
    const raw = Object.fromEntries(new FormData(e.currentTarget).entries());
    try {
      const payload = { ...raw, caseId: raw.caseId ? String(raw.caseId) : null };
      const data = await api<any>('/assets', { method: 'POST', body: JSON.stringify(payload) });
      notify('Asset registered, QR generated, and custody logged.');
      setCreating(false); setSelected(data); await load();
    } catch (err) { notify((err as Error).message, 'error'); }
    finally { setBusy(false); }
  };

  const transferAsset = async (e: FormEvent) => {
    e.preventDefault(); if (!selected) return; setBusy(true);
    try {
      const data = await api<any>(`/assets/${selected.asset._id}/transfer`, {
        method: 'POST',
        body: JSON.stringify({ toOfficerId: transferOfficer || null, toDepartment: transferDept, location: transferLocation, notes: transferNotes })
      });
      setSelected(data); setTransferDept(''); setTransferLocation(''); setTransferNotes('');
      notify('Custody transfer recorded in audit chain.'); await load();
    } catch (err) { notify((err as Error).message, 'error'); }
    finally { setBusy(false); }
  };

  const logEvent = async (e: FormEvent) => {
    e.preventDefault(); if (!selected) return; setBusy(true);
    try {
      const data = await api<any>(`/assets/${selected.asset._id}/events`, {
        method: 'POST',
        body: JSON.stringify({ eventType, condition: eventCondition, location: eventLocation, notes: eventNotes })
      });
      setSelected(data); setEventLocation(''); setEventNotes('');
      notify(`Asset ${eventType} logged in chain of custody.`); await load();
    } catch (err) { notify((err as Error).message, 'error'); }
    finally { setBusy(false); }
  };

  if (selected) {
    const asset = selected.asset;
    return <>
      <button className="back-link" onClick={() => setSelected(null)}><ArrowLeft size={15}/> Back to police assets</button>
      <PageHeading eyebrow={`ASSET / ${asset.assetTag}`} title={asset.name} description={`${titleCase(asset.category)} · ${titleCase(asset.status)} · Condition: ${titleCase(asset.condition)}`} />
      <div className="doc-detail-grid">
        <div className="panel version-panel">
          <div className="panel-heading"><div><h3>Physical chain of custody</h3><p>Every registration, transfer, inspection, maintenance, and return is audit-chained.</p></div><span className="count-pill">{asset.custodyHistory?.length ?? 0} events</span></div>
          <div className="version-list">
            {[...(asset.custodyHistory ?? [])].reverse().map((ev: any, idx: number) => (
              <div className={`version-row ${idx === 0 ? 'latest' : ''}`} key={ev._id ?? idx}>
                <div className="version-symbol">{ev.eventType === 'transferred' ? <ArrowRightLeft size={16}/> : ev.eventType === 'maintenance' ? <Wrench size={16}/> : <Package size={16}/>}</div>
                <div className="version-main">
                  <div className="version-title"><strong>{titleCase(ev.eventType)}</strong>{idx === 0 && <span className="latest-tag">LATEST</span>}<span className="soft-tag">{titleCase(ev.condition)}</span></div>
                  <div className="version-sub">By {ev.actorId?.name ?? 'Officer'} · {formatDate(ev.timestamp)}</div>
                  {(ev.toDepartment || ev.toOfficerId?.name) && <div className="version-sub">Custody: {ev.toOfficerId?.name ?? 'Locker'} · {ev.toDepartment} {ev.location ? `(${ev.location})` : ''}</div>}
                  {ev.notes && <p className="version-note">{ev.notes}</p>}
                </div>
              </div>
            ))}
          </div>
        </div>
        <div className="panel doc-side-panel">
          <div className="panel-heading"><div><h3>QR tracking tag</h3><p>Scan or paste token for instant lookup.</p></div><QrCode size={18}/></div>
          <div className="qr-card">
            <img className="qr-image" src={selected.qrCodeDataUrl} alt={`QR for ${asset.assetTag}`}/>
            <code className="hash-preview">LEXVAULT-ASSET:{asset.qrToken}</code>
            <button className="secondary-button compact" onClick={() => { void navigator.clipboard?.writeText(`LEXVAULT-ASSET:${asset.qrToken}`); notify('QR token copied.'); }}>Copy QR token</button>
          </div>
          <div className="detail-meta">
            <div><span>SERIAL NO.</span><strong>{asset.serialNumber || '—'}</strong></div>
            <div><span>CASE</span><strong>{asset.caseId?.caseNumber ?? 'Station pool'}</strong></div>
            <div><span>CUSTODIAN</span><strong>{asset.currentCustodianId?.name ?? 'Evidence Locker'}</strong></div>
            <div><span>DEPARTMENT</span><strong>{asset.currentDepartment}</strong></div>
          </div>
          {canWrite && <>
            <form className="share-block share-form" onSubmit={transferAsset}>
              <div className="subsection-title">TRANSFER / ASSIGN CUSTODY</div>
              <select className="field" value={transferOfficer} onChange={e => setTransferOfficer(e.target.value)}>
                <option value="">Department / Locker only</option>
                {users.map(u => <option key={u.id} value={u.id}>{u.name} · {roleShort[u.role]}</option>)}
              </select>
              <input className="field" placeholder="Target department (e.g. Forensics Lab)" value={transferDept} onChange={e => setTransferDept(e.target.value)} required/>
              <input className="field" placeholder="Storage location / room" value={transferLocation} onChange={e => setTransferLocation(e.target.value)}/>
              <input className="field" placeholder="Transfer note" value={transferNotes} onChange={e => setTransferNotes(e.target.value)}/>
              <button className="primary-button full" disabled={busy}><ArrowRightLeft size={14}/> Record transfer</button>
            </form>
            <form className="share-block share-form" onSubmit={logEvent}>
              <div className="subsection-title">INSPECTION / MAINTENANCE / RETURN</div>
              <div className="form-row">
                <select className="field" value={eventType} onChange={e => setEventType(e.target.value as any)}>
                  <option value="inspection">Inspection</option>
                  <option value="maintenance">Maintenance</option>
                  <option value="return">Return to Locker</option>
                </select>
                <select className="field" value={eventCondition} onChange={e => setEventCondition(e.target.value)}>
                  <option value="good">Good</option>
                  <option value="fair">Fair</option>
                  <option value="damaged">Damaged</option>
                  <option value="needs_repair">Needs repair</option>
                </select>
              </div>
              <input className="field" placeholder="Location (optional)" value={eventLocation} onChange={e => setEventLocation(e.target.value)}/>
              <input className="field" placeholder="Inspection / maintenance / return notes" value={eventNotes} onChange={e => setEventNotes(e.target.value)} required minLength={2}/>
              <button className="secondary-button full" disabled={busy}><Check size={14}/> Log lifecycle event</button>
            </form>
          </>}
        </div>
      </div>
    </>;
  }

  return <>
    <PageHeading eyebrow="ASSET LIFECYCLE / CUSTODY" title="Police assets & evidence" description="Register physical items, track officer/department transfers, log inspections/maintenance, and verify QR tags." action={canWrite && <button className="primary-button" onClick={() => setCreating(v => !v)}><Plus size={16}/> Register asset</button>} />
    {creating && <form className="panel form-panel" onSubmit={registerAsset}>
      <div className="panel-heading"><div><h3>Register physical asset</h3><p>Generates a unique QR tracking code and writes to the audit chain.</p></div><button type="button" className="icon-button" onClick={() => setCreating(false)}><X size={16}/></button></div>
      <div className="form-grid">
        <Field label="ASSET TAG"><input className="field" name="assetTag" placeholder="AST-2026-001" required/></Field>
        <Field label="ITEM NAME"><input className="field" name="name" placeholder="Seized Laptop / Bodycam #14" required/></Field>
        <Field label="CATEGORY"><select className="field" name="category"><option value="seized_evidence">Seized Evidence</option><option value="digital_device">Digital Device</option><option value="bodycam">Bodycam</option><option value="radio">Radio</option><option value="firearm">Firearm</option><option value="vehicle">Vehicle</option><option value="other">Other</option></select></Field>
        <Field label="SERIAL NUMBER"><input className="field" name="serialNumber" placeholder="Optional serial / IMEI"/></Field>
        <Field label="LINKED CASE (OPTIONAL)"><select className="field" name="caseId"><option value="">Station equipment pool</option>{cases.map(c => <option key={c._id} value={c._id}>{c.caseNumber} · {c.title}</option>)}</select></Field>
        <Field label="INITIAL CONDITION"><select className="field" name="condition"><option value="good">Good</option><option value="fair">Fair</option><option value="damaged">Damaged</option><option value="needs_repair">Needs repair</option></select></Field>
        <Field label="DEPARTMENT"><input className="field" name="currentDepartment" defaultValue="Central Evidence Locker"/></Field>
        <Field label="LOCATION"><input className="field" name="location" placeholder="Vault Shelf B-12"/></Field>
        <Field label="NOTES" wide><input className="field" name="notes" placeholder="Seal number, packaging, or initial remarks"/></Field>
      </div>
      <div className="form-actions"><button type="button" className="secondary-button" onClick={() => setCreating(false)}>Cancel</button><button className="primary-button" disabled={busy}>Register & generate QR</button></div>
    </form>}
    <div className="filter-bar">
      <div className="search-field"><Search size={16}/><input value={q} onChange={e => setQ(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') void load(); }} placeholder="Search tag, item name, serial, department…"/><button onClick={() => void load()}><Search size={14}/></button></div>
      <select className="field filter-select" value={category} onChange={e => setCategory(e.target.value)}><option value="">All categories</option><option value="seized_evidence">Seized Evidence</option><option value="digital_device">Digital Device</option><option value="bodycam">Bodycam</option><option value="radio">Radio</option><option value="firearm">Firearm</option><option value="vehicle">Vehicle</option><option value="other">Other</option></select>
      <select className="field filter-select" value={status} onChange={e => setStatus(e.target.value)}><option value="">All statuses</option><option value="registered">Registered</option><option value="assigned">Assigned</option><option value="in_maintenance">In Maintenance</option><option value="returned">Returned</option></select>
      <form className="search-field" style={{ maxWidth: 280 }} onSubmit={lookupQr}><QrCode size={15}/><input value={qrLookup} onChange={e => setQrLookup(e.target.value)} placeholder="Scan / paste QR token…"/><button type="submit" className="secondary-button compact">Lookup</button></form>
    </div>
    <div className="panel table-panel">{loading ? <LoadingBlock/> : assets.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>ASSET TAG</th><th>ITEM</th><th>CATEGORY</th><th>CUSTODIAN / DEPT</th><th>CONDITION</th><th>STATUS</th><th/></tr></thead><tbody>{assets.map(a => <tr key={a._id} className="clickable-row" onClick={() => void openAsset(a._id)}><td><span className="mono-label">{a.assetTag}</span></td><td><div className="doc-cell"><div className="file-icon"><Package size={15}/></div><div><strong>{a.name}</strong><span>{a.serialNumber || a.caseId?.caseNumber || 'Station pool'}</span></div></div></td><td><span className="soft-tag">{titleCase(a.category)}</span></td><td>{a.currentCustodianId?.name ?? 'Locker'} · {a.currentDepartment}</td><td>{titleCase(a.condition)}</td><td><span className={`tiny-status ${a.status === 'returned' ? 'archived' : 'open'}`}>{titleCase(a.status)}</span></td><td onClick={e => e.stopPropagation()}><button className="icon-button row-open" onClick={() => void openAsset(a._id)} title="Open asset"><ChevronRight size={16}/></button></td></tr>)}</tbody></table></div> : <EmptyState icon={Package} title="No police assets registered" text="Register seized evidence or police equipment to generate QR tracking tags and custody logs."/>}</div>
  </>;
}

function Field({ label, children, wide = false }: { label: string; children: ReactNode; wide?: boolean }) { return <label className={`form-field ${wide ? 'wide' : ''}`}><span className="field-label">{label}</span>{children}</label>; }
function LoadingBlock() { return <div className="loading-block"><div className="loader"/><span>Loading secure records…</span></div>; }
function EmptyState({ icon: Icon, title, text }: { icon: any; title: string; text: string }) { return <div className="empty-state"><div className="empty-icon"><Icon size={22}/></div><strong>{title}</strong><p>{text}</p></div>; }
