import React, { useEffect, useMemo, useState } from "react";
import {
  AlertCircle, CalendarClock, ChevronDown, Folder, Infinity as NoExpiry, Layers, Moon, Sun,
  Clipboard,
  Download,
  Eye,
  EyeOff,
  History,
  KeyRound,
  Lock,
  LogOut,
  Pencil,
  Plus,
  RefreshCcw,
  RotateCcw,
  Save,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
  X
} from "lucide-react";
import { api } from "./api.js";
import { AuthScreen } from "./components/AuthScreen.jsx";
import "./styles.css";
import { generateSecret, getRotationStatus } from "./vault-utils.js";

export default function App() {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api("/me")
      .then((data) => setUser(data.user))
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <main className="center-screen">Loading vault...</main>;
  if (!user) return <AuthScreen onAuthed={setUser} />;
  return <VaultScreen user={user} onLogout={() => setUser(null)} />;
}

export function VaultScreen({ user, onLogout }) {
  const [projects, setProjects] = useState([]);
  const [secrets, setSecrets] = useState([]);
  const [logs, setLogs] = useState([]);
  const [showAddSecret, setShowAddSecret] = useState(false);
  const [showAudit, setShowAudit] = useState(false);
  const [query, setQuery] = useState("");
  const [environment, setEnvironment] = useState("all");
  const [selectedProject, setSelectedProject] = useState("all");
  const [rotationFilter, setRotationFilter] = useState("all");
  const [notice, setNotice] = useState("");
  const [showSecurity, setShowSecurity] = useState(false);
  const [projectOpen, setProjectOpen] = useState(false);
  const [dark, setDark] = useState(() => {
    try { return localStorage.getItem("vault-theme") === "dark"; }
    catch { return false; }
  });
  function toggleTheme() {
    setDark(!dark);
    try { localStorage.setItem("vault-theme", dark ? "light" : "dark"); }
    catch { /* The theme still works when browser storage is disabled. */ }
  }
  const [refreshing, setRefreshing] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);
  const latestRequest = React.useRef(0);

  function startSecret() {
    if (projects.length) return setShowAddSecret(true);
    setProjectOpen(true);
    requestAnimationFrame(() => document.querySelector("#project-form input")?.focus());
  }

  async function refresh() {
    const request = ++latestRequest.current;
    setRefreshing(true);
    setLoadFailed(false);
    try {
      const [projectData, secretData, logData] = await Promise.all([
        api("/projects"), api("/secrets"), api("/audit-logs")
      ]);
      if (request !== latestRequest.current) return;
      setProjects(projectData.projects);
      setSecrets(secretData.secrets);
      setLogs(logData.logs);
    } catch {
      if (request === latestRequest.current) setLoadFailed(true);
    } finally {
      if (request === latestRequest.current) setRefreshing(false);
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  const project = projects.find(item => String(item.id) === selectedProject);
  const scopedSecrets = useMemo(() => selectedProject === "all" ? secrets :
    secrets.filter(secret => String(secret.project_id) === selectedProject), [selectedProject, secrets]);
  const scopedLogs = useMemo(() => {
    if (selectedProject === "all") return logs;
    const ids = new Set(scopedSecrets.map(secret => secret.id));
    return logs.filter(log =>
      (log.entity_type === "secret" && ids.has(log.entity_id)) ||
      (log.entity_type === "project" && String(log.entity_id) === selectedProject)
    );
  }, [logs, scopedSecrets, selectedProject]);
  const hasRotationDates = scopedSecrets.some(secret => secret.expires_at);
  const filtering = query || environment !== "all" ||
    (hasRotationDates && rotationFilter !== "all");

  function clearFilters() {
    setQuery("");
    setEnvironment("all");
    setRotationFilter("all");
  }

  function selectProject(id) {
    if (id === selectedProject) return;
    setSelectedProject(id);
    setNotice("");
    clearFilters();
  }

  const filteredSecrets = useMemo(() => {
    return scopedSecrets.filter((secret) => {
      const haystack = `${secret.name} ${secret.project_name} ${secret.environment} ${secret.notes}`.toLowerCase();
      const rotationStatus = getRotationStatus(secret);
      return (
        haystack.includes(query.toLowerCase()) &&
        (environment === "all" || secret.environment === environment) &&
        (
          !hasRotationDates ||
          rotationFilter === "all" ||
          rotationStatus.key === rotationFilter ||
          (rotationFilter === "attention" && ["overdue", "due-soon"].includes(rotationStatus.key))
        )
      );
    });
  }, [scopedSecrets, query, environment, rotationFilter, hasRotationDates]);

  const rotationSummary = useMemo(() => {
    return scopedSecrets.reduce(
      (summary, secret) => {
        const status = getRotationStatus(secret);
        summary[status.key] += 1;
        if (["overdue", "due-soon"].includes(status.key)) summary.attention += 1;
        return summary;
      },
      { overdue: 0, "due-soon": 0, scheduled: 0, "no-expiry": 0, attention: 0 }
    );
  }, [scopedSecrets]);

  async function logout() {
    await api("/auth/logout", { method: "POST" });
    onLogout();
  }

  return (
    <main className="app-shell" data-theme={dark ? "dark" : "light"}>
      <aside className="sidebar">
        <div className="brand-row compact">
          <span className="brand-mark"><ShieldCheck size={22} /></span>
          <div>
            <strong>Secret Vault</strong>
            <span>{user.email}</span>
          </div>
          <button className="theme-toggle" aria-label="Dark mode" aria-pressed={dark} onClick={toggleTheme}
            title={dark ? "Use light mode" : "Use dark mode"}>
            {dark ? <Sun size={19} /> : <Moon size={19} />}
          </button>
        </div>
        <nav className="project-nav" aria-label="Projects">
          <h2>Projects</h2>
          <button aria-pressed={selectedProject === "all"} onClick={() => selectProject("all")}>
            <Layers size={17} /> All projects
          </button>
          {projects.map(project => (
            <button key={project.id} aria-pressed={selectedProject === String(project.id)}
              onClick={() => selectProject(String(project.id))}>
              <Folder size={17} /> {project.name}
            </button>
          ))}
        </nav>
        <button className="secondary project-toggle" aria-expanded={projectOpen} aria-controls="project-form"
          onClick={() => setProjectOpen(!projectOpen)}>
          {projectOpen ? <X size={16} /> : <Plus size={16} />} {projectOpen ? "Close form" : "New project"}
        </button>
        <div id="project-form" className={projectOpen ? "expanded" : ""}>
          <ProjectForm onCreated={() => { setProjectOpen(false); refresh(); }} />
        </div>
        <div className="sidebar-actions">
          <button className="ghost full" onClick={() => setShowSecurity(true)}><ShieldCheck size={17} /> Security</button>
          <button className="ghost full" onClick={logout}><LogOut size={17} /> Logout</button>
        </div>
      </aside>

      <section className="workspace">
        <header className={project ? "topbar project-header" : "topbar"}>
          <div>
            <div className="secrets-title">
              <h1>Secrets</h1>
              {project && (
                <span className="project-chip">
                  <Folder size={15} aria-hidden="true" />
                  <span>{project.name}</span>
                </span>
              )}
            </div>
            {project?.description && <p>{project.description}</p>}
            <p role="status">{refreshing ? "Refreshing vault…" : loadFailed ? "Refresh failed" :
              `${scopedSecrets.length} secret${scopedSecrets.length === 1 ? "" : "s"} · ${scopedLogs.length} recent audit event${scopedLogs.length === 1 ? "" : "s"}`}</p>
          </div>
          <div className="topbar-actions">
            <button className="primary" disabled={!projects.length && (refreshing || loadFailed)} onClick={startSecret}>
              <Plus size={17} /> Add secret
            </button>
            <button className="secondary" onClick={() => setShowAudit(true)}>
              <History size={17} /> Audit log
            </button>
            <button className="secondary" disabled={refreshing} onClick={refresh}><RefreshCcw size={17} /> Refresh</button>
          </div>
        </header>

        <div className={`toolbar ${hasRotationDates ? "" : "no-rotation-filter"}`}>
          <label className="search-box">
            <Search size={18} />
            <input type="search" aria-label="Search secrets" placeholder="Search secrets, projects, notes" value={query} onChange={(event) => setQuery(event.target.value)} />
          </label>
          <select aria-label="Project" value={selectedProject} onChange={(event) => selectProject(event.target.value)}>
            <option value="all">All projects</option>
            {projects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
          </select>
          <select aria-label="Environment" value={environment} onChange={(event) => setEnvironment(event.target.value)}>
            <option value="all">All envs</option>
            <option value="dev">dev</option>
            <option value="staging">staging</option>
            <option value="prod">prod</option>
          </select>
          {hasRotationDates && (
            <select aria-label="Rotation status" value={rotationFilter} onChange={(event) => setRotationFilter(event.target.value)}>
              <option value="all">All rotation</option>
              <option value="attention">Needs rotation</option>
              <option value="overdue">Overdue</option>
              <option value="due-soon">Due soon</option>
              <option value="no-expiry">No expiry</option>
            </select>
          )}
        </div>

        {hasRotationDates && <RotationOverview summary={rotationSummary} activeFilter={rotationFilter} onFilter={setRotationFilter} />}

        {loadFailed && (
          <div className="vault-feedback error" role="alert">
            <span>Couldn’t refresh the vault. {scopedSecrets.length > 0 && "Showing previously loaded secrets."}</span>
            <button className="secondary" onClick={refresh}>Retry</button>
          </div>
        )}
        {filtering && (
          <div className="vault-feedback">
            <span role="status">Showing {filteredSecrets.length} of {scopedSecrets.length} secrets</span>
            <button className="ghost" onClick={clearFilters}>Clear filters</button>
          </div>
        )}
        {notice && <p role="status" className="notice">{notice}</p>}

        <section className="vault-body">
          <div className="secret-list" key={selectedProject}>
            {filteredSecrets.map((secret) => (
              <SecretCard
                key={secret.id}
                secret={secret}
                showProject={!project}
                onChanged={refresh}
                onNotice={setNotice}
              />
            ))}
            {!refreshing && !loadFailed && filteredSecrets.length === 0 && (
              <div className="empty-state">
                {filtering ? <Search size={24} /> : <KeyRound size={24} />}
                <strong>{filtering ? "No matching secrets." : "No secrets yet."}</strong>
                <p>{filtering ? "Try a different search or clear your filters." : project ? `Add your first secret to ${project.name}.` : projects.length ? "Add your first secret to this vault." : "Create a project to store your first secret."}</p>
                {!filtering && <button className="primary compact-button" type="button" onClick={startSecret}>
                  <Plus size={16} /> {projects.length ? "Add secret" : "Create project"}
                </button>}
              </div>
            )}
          </div>
        </section>
      </section>

      {showAddSecret && (
        <Modal title="Add encrypted secret" onClose={() => setShowAddSecret(false)}>
          <SecretForm
            projects={project ? [project] : projects}
            onCreated={() => {
              setShowAddSecret(false);
              refresh();
            }}
          />
        </Modal>
      )}

      {showAudit && (
        <Modal title={project ? `Audit log · ${project.name}` : "Audit log"} onClose={() => setShowAudit(false)}>
          {project && <p>Showing this project and its current secrets from the latest 100 vault events.</p>}
          {scopedLogs.length ? <AuditPanel logs={scopedLogs} /> : <p>No recent events.</p>}
        </Modal>
      )}

      {showSecurity && (
        <Modal title="Account security" onClose={() => setShowSecurity(false)}>
          <AccountSecurity initialMfaEnabled={user.mfaEnabled} onImported={refresh} />
        </Modal>
      )}
    </main>
  );
}

function RotationOverview({ summary, activeFilter, onFilter }) {
  const metrics = [
    { key: "attention", label: "Needs rotation", value: summary.attention, Icon: RotateCcw },
    { key: "overdue", label: "Overdue", value: summary.overdue, Icon: AlertCircle },
    { key: "due-soon", label: "Due soon", value: summary["due-soon"], Icon: CalendarClock },
    { key: "no-expiry", label: "No expiry", value: summary["no-expiry"], Icon: NoExpiry }
  ];

  return (
    <section className="rotation-overview" aria-label="Rotation summary">
      {metrics.map((metric) => (
        <button
          key={metric.key}
          type="button"
          className={`rotation-metric ${activeFilter === metric.key ? "active" : ""}`}
          aria-pressed={activeFilter === metric.key}
          onClick={() => onFilter(activeFilter === metric.key ? "all" : metric.key)}
        >
          <metric.Icon size={18} className={metric.key} aria-hidden="true" />
          <span>{metric.label}</span>
          <strong>{metric.value}</strong>
        </button>
      ))}
    </section>
  );
}

function Modal({ title, children, onClose }) {
  const titleId = `${title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-title`;

  return (
    <div className="modal-backdrop" role="presentation" onMouseDown={onClose}>
      <section className="modal-panel" role="dialog" aria-modal="true" aria-labelledby={titleId} onMouseDown={(event) => event.stopPropagation()}>
        <div className="panel-heading">
          <h2 id={titleId}>{title}</h2>
          <button className="ghost compact-button" type="button" onClick={onClose}>
            <X size={16} /> Close
          </button>
        </div>
        {children}
      </section>
    </div>
  );
}

function AccountSecurity({ initialMfaEnabled, onImported }) {
  const [activeTab, setActiveTab] = useState("mfa");
  const tabs = [
    { id: "mfa", label: "MFA", icon: ShieldCheck },
    { id: "backup", label: "Backup", icon: Download },
    { id: "restore", label: "Restore", icon: Upload }
  ];

  return (
    <div className="account-security">
      <div className="security-tabs" role="tablist" aria-label="Account security settings">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          return (
            <button
              key={tab.id}
              id={`security-tab-${tab.id}`}
              className={activeTab === tab.id ? "active" : ""}
              type="button"
              role="tab"
              aria-selected={activeTab === tab.id}
              aria-controls={`security-panel-${tab.id}`}
              onClick={() => setActiveTab(tab.id)}
            >
              <Icon size={16} />
              {tab.label}
            </button>
          );
        })}
      </div>

      <div
        id="security-panel-mfa"
        role="tabpanel"
        aria-labelledby="security-tab-mfa"
        hidden={activeTab !== "mfa"}
      >
        <MfaPanel initialEnabled={initialMfaEnabled} />
      </div>
      <div
        id="security-panel-backup"
        role="tabpanel"
        aria-labelledby="security-tab-backup"
        hidden={activeTab !== "backup"}
      >
        <ExportPanel />
      </div>
      <div
        id="security-panel-restore"
        role="tabpanel"
        aria-labelledby="security-tab-restore"
        hidden={activeTab !== "restore"}
      >
        <ImportPanel onImported={onImported} />
      </div>
    </div>
  );
}

function MfaPanel({ initialEnabled }) {
  const [enabled, setEnabled] = useState(Boolean(initialEnabled));
  const [setup, setSetup] = useState(null);
  const [recoveryCodes, setRecoveryCodes] = useState([]);
  const [recoveryCodesRemaining, setRecoveryCodesRemaining] = useState(0);
  const [token, setToken] = useState("");
  const [password, setPassword] = useState("");
  const [recoveryPassword, setRecoveryPassword] = useState("");
  const [recoveryToken, setRecoveryToken] = useState("");
  const [regenerating, setRegenerating] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api("/mfa/status")
      .then((data) => {
        setEnabled(data.enabled);
        setRecoveryCodesRemaining(data.recoveryCodesRemaining || 0);
      })
      .catch(() => {});
  }, []);

  async function startSetup() {
    setError("");
    setNotice("");
    try {
      const data = await api("/mfa/setup", { method: "POST" });
      setSetup(data);
      setRecoveryCodes([]);
      setToken("");
    } catch (err) {
      setError(err.message);
    }
  }

  async function verifySetup(event) {
    event.preventDefault();
    setError("");
    try {
      const data = await api("/mfa/verify", { method: "POST", body: { token } });
      setEnabled(true);
      setSetup(null);
      setRecoveryCodes(data.recoveryCodes || []);
      setRecoveryCodesRemaining(data.recoveryCodes?.length || 0);
      setToken("");
      setNotice("MFA enabled");
    } catch (err) {
      setError(err.message);
    }
  }

  async function disable(event) {
    event.preventDefault();
    setError("");
    try {
      await api("/mfa/disable", { method: "POST", body: { password, token } });
      setEnabled(false);
      setRecoveryCodes([]);
      setRecoveryCodesRemaining(0);
      setPassword("");
      setToken("");
      setNotice("MFA disabled");
    } catch (err) {
      setError(err.message);
    }
  }

  async function regenerateRecoveryCodes(event) {
    event.preventDefault();
    setRegenerating(true);
    setError("");
    setNotice("");
    try {
      const data = await api("/mfa/recovery-codes/regenerate", {
        method: "POST",
        body: { password: recoveryPassword, token: recoveryToken }
      });
      setRecoveryCodes(data.recoveryCodes || []);
      setRecoveryCodesRemaining(data.recoveryCodes?.length || 0);
      setRecoveryPassword("");
      setRecoveryToken("");
      setNotice("New recovery codes generated. Previous codes no longer work.");
    } catch (err) {
      setError(err.message);
    } finally {
      setRegenerating(false);
    }
  }

  return (
    <section className="security-panel">
      <h3>Authenticator MFA</h3>
      <p className="muted">{enabled ? "Authenticator MFA is enabled." : "Authenticator MFA is optional."}</p>

      {!enabled && !setup && (
        <button className="secondary full" type="button" onClick={startSetup}>
          <ShieldCheck size={17} /> Set up MFA
        </button>
      )}

      {!enabled && setup && (
        <form className="stack" onSubmit={verifySetup}>
          <img className="qr-code" src={setup.qrCode} alt="Authenticator QR code" />
          <code className="manual-code">{setup.secret}</code>
          <label>
            Authenticator code
            <input inputMode="numeric" value={token} onChange={(event) => setToken(event.target.value)} required />
          </label>
          <button className="primary" type="submit">Enable MFA</button>
        </form>
      )}

      {enabled && recoveryCodes.length > 0 && (
        <div className="recovery-codes">
          <p className="muted">Save these one-time recovery codes now. They will not be shown again after you close them.</p>
          <div className="recovery-code-grid">
            {recoveryCodes.map((code) => <code key={code}>{code}</code>)}
          </div>
          <button className="secondary full" type="button" onClick={() => setRecoveryCodes([])}>
            I saved these codes
          </button>
        </div>
      )}

      {enabled && recoveryCodes.length === 0 && (
        <form className="stack security-subsection" onSubmit={regenerateRecoveryCodes}>
          <div>
            <h4>Generate new recovery codes</h4>
            <p className="muted">This immediately invalidates every previous recovery code.</p>
          </div>
          <label>
            Password for this account
            <input
              type="password"
              value={recoveryPassword}
              onChange={(event) => setRecoveryPassword(event.target.value)}
              required
            />
          </label>
          <label>
            Current authenticator code
            <input
              inputMode="numeric"
              value={recoveryToken}
              onChange={(event) => setRecoveryToken(event.target.value)}
              required
            />
          </label>
          <button className="secondary full" type="submit" disabled={regenerating}>
            <RefreshCcw size={17} /> {regenerating ? "Generating..." : "Generate new recovery codes"}
          </button>
        </form>
      )}

      {enabled && (
        <form className="stack security-subsection" onSubmit={disable}>
          <div>
            <h4>Disable MFA</h4>
            <p className="muted">This removes the authenticator and all recovery codes from the account.</p>
          </div>
          {recoveryCodes.length === 0 && <p className="muted">{recoveryCodesRemaining} recovery codes remaining.</p>}
          <label>
            Master password
            <input type="password" value={password} onChange={(event) => setPassword(event.target.value)} required />
          </label>
          <label>
            Authenticator code
            <input inputMode="numeric" value={token} onChange={(event) => setToken(event.target.value)} required />
          </label>
          <button className="secondary full" type="submit">Disable MFA</button>
        </form>
      )}

      {notice && <p className="notice compact-notice">{notice}</p>}
      {error && <p className="error">{error}</p>}
    </section>
  );
}

function ExportPanel() {
  const [password, setPassword] = useState("");
  const [exporting, setExporting] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  async function submit(event) {
    event.preventDefault();
    setExporting(true);
    setNotice("");
    setError("");

    try {
      const data = await api("/export", { method: "POST", body: { password } });
      const blob = new Blob([JSON.stringify(data.export, null, 2)], {
        type: "application/json"
      });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `developer-secret-vault-export-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setPassword("");
      setNotice("Export downloaded");
    } catch (err) {
      setError(err.message);
    } finally {
      setExporting(false);
    }
  }

  return (
    <section className="security-panel security-section">
      <div>
        <h3>Encrypted export</h3>
        <p className="muted">Download encrypted vault data.</p>
      </div>
      <form className="stack" onSubmit={submit}>
        <label>
          Master password
          <input type="password" value={password} onChange={(event) => setPassword(event.target.value)} required />
        </label>
        <button className="secondary full" type="submit" disabled={exporting}>
          <Download size={17} /> {exporting ? "Exporting..." : "Download export"}
        </button>
      </form>
      {notice && <p className="notice compact-notice">{notice}</p>}
      {error && <p className="error">{error}</p>}
    </section>
  );
}

function ImportPanel({ onImported }) {
  const [file, setFile] = useState(null);
  const [password, setPassword] = useState("");
  const [exportPassword, setExportPassword] = useState("");
  const [vaultExport, setVaultExport] = useState(null);
  const [preview, setPreview] = useState(null);
  const [fileInputKey, setFileInputKey] = useState(0);
  const [importing, setImporting] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  function resetPreview() {
    setPreview(null);
    setVaultExport(null);
    setNotice("");
  }

  async function previewRestore(event) {
    event.preventDefault();
    setImporting(true);
    setNotice("");
    setError("");

    try {
      const vaultExport = JSON.parse(await file.text());
      const data = await api("/import", {
        method: "POST",
        body: { password, exportPassword, export: vaultExport }
      });
      setVaultExport(vaultExport);
      setPreview(data.preview);
    } catch (err) {
      setError(err instanceof SyntaxError ? "Choose a valid JSON export file" : err.message);
    } finally {
      setImporting(false);
    }
  }

  async function confirmRestore() {
    setImporting(true);
    setNotice("");
    setError("");
    try {
      const data = await api("/import", {
        method: "POST",
        body: { password, exportPassword, export: vaultExport, confirm: true }
      });
      const summary = data.summary;
      setNotice(
        `Imported ${summary.secretsImported} secrets and ${summary.versionsImported} versions. ` +
        `${summary.secretsSkipped} existing secrets skipped.`
      );
      setPassword("");
      setExportPassword("");
      setFile(null);
      setVaultExport(null);
      setPreview(null);
      setFileInputKey((key) => key + 1);
      onImported();
    } catch (err) {
      setError(err instanceof SyntaxError ? "Choose a valid JSON export file" : err.message);
    } finally {
      setImporting(false);
    }
  }

  return (
    <section className="security-panel security-section">
      <div>
        <h3>Restore from encrypted export</h3>
        <p className="muted">Preview and merge a v2 export into this account. Existing secrets will never be overwritten.</p>
      </div>
      <form className="stack" onSubmit={previewRestore}>
        <label>
          Export file
          <span className="field-help">Choose the JSON file downloaded from Encrypted export.</span>
          <input
            key={fileInputKey}
            type="file"
            accept="application/json,.json"
            onChange={(event) => {
              setFile(event.target.files[0] || null);
              resetPreview();
            }}
            required
          />
        </label>
        <label>
          Password for this account
          <span className="field-help">This verifies the account that will receive the restored secrets.</span>
          <input type="password" value={password} onChange={(event) => { setPassword(event.target.value); resetPreview(); }} required />
        </label>
        <label>
          Password used when backup was created
          <span className="field-help">This unlocks the encrypted export. It may be the same password as above.</span>
          <input type="password" value={exportPassword} onChange={(event) => { setExportPassword(event.target.value); resetPreview(); }} required />
        </label>
        <button className="secondary full" type="submit" disabled={importing || !file}>
          <Upload size={17} /> {importing && !preview ? "Checking export..." : "Preview restore"}
        </button>
      </form>
      {preview && (
        <div className="restore-preview">
          <h4>Restore preview</h4>
          <div className="restore-summary">
            <span><strong>{preview.summary.projectsCreated}</strong> projects to create</span>
            <span><strong>{preview.summary.projectsReused}</strong> projects to reuse</span>
            <span><strong>{preview.summary.secretsImported}</strong> secrets to import</span>
            <span><strong>{preview.summary.secretsSkipped}</strong> secrets to skip</span>
            <span><strong>{preview.summary.versionsImported}</strong> versions to restore</span>
          </div>
          <details>
            <summary>Review projects and secrets</summary>
            <ul className="restore-items">
              {preview.projects.map((project) => (
                <li key={`project-${project.name}`}>Project: {project.name} — {project.action}</li>
              ))}
              {preview.secrets.map((secret) => (
                <li key={`secret-${secret.project}-${secret.name}-${secret.environment}`}>
                  {secret.project} / {secret.name} ({secret.environment}) — {secret.action}
                </li>
              ))}
            </ul>
          </details>
          <p className="muted">Confirming will change this vault. Secrets marked “skip” will remain unchanged.</p>
          <button className="primary full" type="button" onClick={confirmRestore} disabled={importing}>
            <Upload size={17} /> {importing ? "Restoring..." : "Confirm and restore"}
          </button>
        </div>
      )}
      {notice && <p className="notice compact-notice">{notice}</p>}
      {error && <p className="error">{error}</p>}
    </section>
  );
}

function ProjectForm({ onCreated }) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState("");

  async function submit(event) {
    event.preventDefault();
    setError("");
    try {
      await api("/projects", { method: "POST", body: { name, description } });
      setName("");
      setDescription("");
      onCreated();
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <form className="sidebar-form" onSubmit={submit}>
      <h2>New project</h2>
      <input aria-label="Project name" placeholder="billing-api" value={name} onChange={(event) => setName(event.target.value)} required />
      <textarea aria-label="Project description" placeholder="Short description" value={description} onChange={(event) => setDescription(event.target.value)} />
      {error && <p className="error">{error}</p>}
      <button className="primary" type="submit"><Plus size={17} /> Add project</button>
    </form>
  );
}

function SecretForm({ projects, onCreated }) {
  const [form, setForm] = useState({
    projectId: "",
    name: "",
    environment: "dev",
    value: "",
    notes: "",
    expiresAt: "",
    password: ""
  });
  const [error, setError] = useState("");

  useEffect(() => {
    if (!form.projectId && projects[0]) setForm((current) => ({ ...current, projectId: String(projects[0].id) }));
  }, [projects, form.projectId]);

  function update(field, value) {
    setForm((current) => ({ ...current, [field]: value }));
  }

  async function submit(event) {
    event.preventDefault();
    setError("");
    try {
      await api("/secrets", { method: "POST", body: form });
      setForm((current) => ({ ...current, name: "", value: "", notes: "", expiresAt: "", password: "" }));
      onCreated();
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <form className="tool-panel" onSubmit={submit}>
      <div className="panel-heading">
        <h2>Add encrypted secret</h2>
        <button type="button" className="secondary" onClick={() => update("value", generateSecret())}>
          <KeyRound size={17} /> Generate
        </button>
      </div>
      <div className="form-grid">
        <label>
          Project
          <select value={form.projectId} onChange={(event) => update("projectId", event.target.value)} required>
            {projects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
          </select>
        </label>
        <label>
          Environment
          <select value={form.environment} onChange={(event) => update("environment", event.target.value)}>
            <option value="dev">dev</option>
            <option value="staging">staging</option>
            <option value="prod">prod</option>
          </select>
        </label>
        <label>
          Secret name
          <input placeholder="STRIPE_SECRET_KEY" value={form.name} onChange={(event) => update("name", event.target.value)} required />
        </label>
        <label>
          Rotation date
          <input type="date" value={form.expiresAt} onChange={(event) => update("expiresAt", event.target.value)} />
        </label>
      </div>
      <label>
        Secret value
        <textarea value={form.value} onChange={(event) => update("value", event.target.value)} required />
      </label>
      <label>
        Rotation notes
        <textarea value={form.notes} onChange={(event) => update("notes", event.target.value)} />
      </label>
      <label>
        Re-enter master password
        <input type="password" value={form.password} onChange={(event) => update("password", event.target.value)} required />
      </label>
      {error && <p className="error">{error}</p>}
      <button className="primary" type="submit" disabled={!projects.length}>
        <Lock size={17} /> Encrypt and save
      </button>
    </form>
  );
}

function SecretCard(props) {
  const { secret } = props;
  const [expanded, setExpanded] = useState(false);
  const rotationStatus = getRotationStatus(secret);
  return (
    <article className={`secret-card rotation-${rotationStatus.key}`}>
      <button className="secret-summary" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
        <KeyRound size={19} className="key-mark" />
        <span className="secret-label">
          <strong>{secret.name}</strong>
          <span>{props.showProject && `${secret.project_name} / `}{secret.environment}</span>
        </span>
        <span className="pill">{rotationStatus.label}</span>
        <ChevronDown size={18} />
      </button>
      {expanded && <SecretActions {...props} />}
    </article>
  );
}

function SecretActions({ secret, onChanged, onNotice }) {
  const [password, setPassword] = useState("");
  const [revealed, setRevealed] = useState("");
  const [editing, setEditing] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [versions, setVersions] = useState([]);
  const [versionValues, setVersionValues] = useState({});
  const [error, setError] = useState("");
  const [editForm, setEditForm] = useState({
    name: secret.name,
    environment: secret.environment,
    value: "",
    notes: secret.notes || "",
    expiresAt: secret.expires_at || "",
    reason: "Rotated secret value"
  });

  useEffect(() => {
    setEditForm({
      name: secret.name,
      environment: secret.environment,
      value: revealed || "",
      notes: secret.notes || "",
      expiresAt: secret.expires_at || "",
      reason: "Rotated secret value"
    });
  }, [secret, revealed]);

  async function reveal(action = "view") {
    setError("");
    try {
      const data = await api(`/secrets/${secret.id}/reveal`, {
        method: "POST",
        body: { password, action }
      });
      if (action === "copy") {
        await navigator.clipboard.writeText(data.value);
        onNotice(`Copied ${secret.name}`);
      } else {
        setRevealed(data.value);
      }
      onChanged();
    } catch (err) {
      setError(err.message);
    }
  }

  async function remove() {
    await api(`/secrets/${secret.id}`, { method: "DELETE" });
    onChanged();
  }

  async function saveEdit(event) {
    event.preventDefault();
    setError("");
    try {
      await api(`/secrets/${secret.id}`, {
        method: "PUT",
        body: { ...editForm, password }
      });
      setEditing(false);
      setRevealed("");
      onNotice(`Updated ${editForm.name}`);
      onChanged();
    } catch (err) {
      setError(err.message);
    }
  }

  async function loadVersions() {
    setError("");
    try {
      const data = await api(`/secrets/${secret.id}/versions`);
      setVersions(data.versions);
      setShowHistory(true);
    } catch (err) {
      setError(err.message);
    }
  }

  async function revealVersion(versionId) {
    setError("");
    try {
      const data = await api(`/secrets/${secret.id}/versions/${versionId}/reveal`, {
        method: "POST",
        body: { password }
      });
      setVersionValues((current) => ({ ...current, [versionId]: data.value }));
      onChanged();
    } catch (err) {
      setError(err.message);
    }
  }

  async function restoreVersion(version) {
    setError("");
    try {
      await api(`/secrets/${secret.id}/versions/${version.id}/restore`, {
        method: "POST",
        body: { password }
      });
      setShowHistory(false);
      setVersionValues({});
      setRevealed("");
      onNotice(`Restored ${secret.name} to v${version.version_number}`);
      onChanged();
    } catch (err) {
      setError(err.message);
    }
  }

  function updateEdit(field, value) {
    setEditForm((current) => ({ ...current, [field]: value }));
  }

  return (
    <div className="secret-actions">
      {secret.notes && <p className="notes">{secret.notes}</p>}
      <div className="reveal-row">
        <input
          type="password"
          placeholder="Master password"
          aria-label={`Master password for ${secret.name}`}
          value={password}
          onChange={(event) => setPassword(event.target.value)}
        />
        <button className="action-button" title="Reveal secret" onClick={() => reveal("view")}><Eye size={17} /> Reveal</button>
        <button className="action-button" title="Copy secret" onClick={() => reveal("copy")}><Clipboard size={17} /> Copy</button>
        <button className="action-button" title="Edit secret" onClick={() => setEditing((current) => !current)}><Pencil size={17} /> Edit</button>
        <button className="action-button" title="Version history" onClick={showHistory ? () => setShowHistory(false) : loadVersions}><History size={17} /> History</button>
        <button className="action-button danger" title="Delete secret" onClick={remove}><Trash2 size={17} /> Delete</button>
      </div>
      {revealed && (
        <pre className="secret-value">
          <button className="hide-button" onClick={() => setRevealed("")} title="Hide secret"><EyeOff size={16} /></button>
          {revealed}
        </pre>
      )}
      {editing && (
        <form className="edit-panel" onSubmit={saveEdit}>
          <div className="panel-heading">
            <h4>Edit secret</h4>
            <button className="ghost compact-button" type="button" onClick={() => setEditing(false)}>
              <X size={16} /> Cancel
            </button>
          </div>
          <div className="form-grid">
            <label>
              Secret name
              <input value={editForm.name} onChange={(event) => updateEdit("name", event.target.value)} required />
            </label>
            <label>
              Environment
              <select value={editForm.environment} onChange={(event) => updateEdit("environment", event.target.value)}>
                <option value="dev">dev</option>
                <option value="staging">staging</option>
                <option value="prod">prod</option>
              </select>
            </label>
            <label>
              Rotation date
              <input type="date" value={editForm.expiresAt || ""} onChange={(event) => updateEdit("expiresAt", event.target.value)} />
            </label>
            <label>
              Change reason
              <input value={editForm.reason} onChange={(event) => updateEdit("reason", event.target.value)} />
            </label>
          </div>
          <label>
            Secret value
            <textarea value={editForm.value} onChange={(event) => updateEdit("value", event.target.value)} required />
          </label>
          <label>
            Rotation notes
            <textarea value={editForm.notes} onChange={(event) => updateEdit("notes", event.target.value)} />
          </label>
          <button className="primary" type="submit"><Save size={17} /> Save new version</button>
        </form>
      )}
      {showHistory && (
        <VersionHistory
          versions={versions}
          versionValues={versionValues}
          onReveal={revealVersion}
          onRestore={restoreVersion}
        />
      )}
      {error && <p className="error">{error}</p>}
    </div>
  );
}

function VersionHistory({ versions, versionValues, onReveal, onRestore }) {
  if (!versions.length) {
    return <div className="history-panel empty-history">No previous versions yet.</div>;
  }

  return (
    <div className="history-panel">
      <h4>Version history</h4>
      {versions.map((version) => (
        <div className="version-row" key={version.id}>
          <div>
            <strong>v{version.version_number}: {version.name}</strong>
            <span>{version.environment} / {version.reason || "No reason"}</span>
            <time>{new Date(version.created_at).toLocaleString()}</time>
          </div>
          <div className="version-actions">
            <button className="secondary compact-button" type="button" onClick={() => onReveal(version.id)}>
              <Eye size={16} /> Reveal
            </button>
            <button className="secondary compact-button" type="button" onClick={() => onRestore(version)}>
              <RotateCcw size={16} /> Restore
            </button>
          </div>
          {versionValues[version.id] && <pre className="secret-value history-value">{versionValues[version.id]}</pre>}
        </div>
      ))}
    </div>
  );
}

function AuditPanel({ logs }) {
  return (
    <aside className="audit-panel">
      <h2>Audit log</h2>
      <div className="audit-list">
        {logs.map((log) => (
          <div key={log.id} className="audit-row">
            <strong>{log.action}</strong>
            <span>{log.entity_type}{log.entity_id ? ` #${log.entity_id}` : ""}</span>
            <time>{new Date(log.created_at).toLocaleString()}</time>
          </div>
        ))}
      </div>
    </aside>
  );
}
