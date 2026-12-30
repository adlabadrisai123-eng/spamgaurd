import React, { useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity, BarChart3, FileSearch, History, LayoutDashboard, LogOut,
  Mail, MessageSquareText, Settings, ShieldAlert, ShieldCheck
} from "lucide-react";
import {
  AreaChart, Area, BarChart, Bar, CartesianGrid, Legend, PieChart, Pie,
  Cell, ResponsiveContainer, Tooltip, XAxis, YAxis
} from "recharts";
import "./styles.css";

const API = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";
const token = () => localStorage.getItem("spamguard_token");
const authHeaders = () => ({ "Content-Type": "application/json", Authorization: `Bearer ${token()}` });

async function api(path, options = {}) {
  const response = await fetch(`${API}${path}`, options);
  if (!response.ok) {
    const data = await response.json().catch(() => ({ detail: "Request failed" }));
    throw new Error(data.detail || "Request failed");
  }
  return response.json();
}

function Login({ onLogin }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [register, setRegister] = useState(false);

  const submit = async (event) => {
    event.preventDefault();
    setError("");
    try {
      const data = await api(`/api/auth/${register ? "register" : "login"}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password })
      });
      localStorage.setItem("spamguard_token", data.token);
      onLogin(data);
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <main className="login-shell">
      <section className="login-card">
        <ShieldCheck size={48} className="text-cyan" />
        <h1>SpamGuard AI</h1>
        <p>AI-powered SMS and email security analysis</p>
        <form onSubmit={submit}>
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" required />
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password" required minLength={8} />
          {error && <div className="error-banner">{error}</div>}
          <button type="submit">{register ? "Create account" : "Sign in"}</button>
        </form>
        <button className="link-button" onClick={() => setRegister(!register)}>
          {register ? "Already registered? Sign in" : "Create a new account"}
        </button>
      </section>
    </main>
  );
}

const navItems = [
  ["dashboard", "Dashboard", LayoutDashboard],
  ["detect", "Analyze message", FileSearch],
  ["chat", "Security chat", MessageSquareText],
  ["integrations", "Email integrations", Mail],
  ["history", "History", History],
  ["analytics", "Analytics", BarChart3],
  ["model", "Model information", Activity],
  ["settings", "Settings", Settings]
];

function App() {
  const [user, setUser] = useState(null);
  const [page, setPage] = useState("dashboard");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [stats, setStats] = useState({ total: 0, ham: 0, spam: 0, phishing: 0, recent: [] });
  const [history, setHistory] = useState([]);
  const [analytics, setAnalytics] = useState({ daily: {}, total: 0 });
  const [model, setModel] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const refresh = async () => {
    if (!token()) return;
    setLoading(true);
    setError("");
    try {
      const [dashboard, historyRows, analyticsRows, modelInfo] = await Promise.all([
        api("/api/dashboard/stats", { headers: authHeaders() }),
        api("/api/history", { headers: authHeaders() }),
        api("/api/analytics", { headers: authHeaders() }),
        api("/api/model/info", { headers: authHeaders() })
      ]);
      setStats(dashboard);
      setHistory(historyRows);
      setAnalytics(analyticsRows);
      setModel(modelInfo);
    } catch (err) {
      if (err.message === "Invalid token" || err.message === "Authentication required") {
        localStorage.removeItem("spamguard_token");
        setUser(null);
        return;
      }
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token()) setUser({ email: "Authenticated user" });
  }, []);
  useEffect(() => {
    if (user) refresh();
  }, [user]);

  if (!user) return <Login onLogin={setUser} />;

  const logout = () => {
    localStorage.removeItem("spamguard_token");
    setUser(null);
  };

  const distribution = [
    { name: "Legitimate", value: stats.ham, color: "#22c55e" },
    { name: "Spam", value: stats.spam, color: "#f59e0b" },
    { name: "Phishing", value: stats.phishing, color: "#ef4444" }
  ];
  const daily = Object.entries(analytics.daily).map(([date, values]) => ({ date, ...values }));

  return (
    <div className="app-shell">
      <aside className={mobileOpen ? "sidebar open" : "sidebar"}>
        <div className="brand"><ShieldCheck /> <span>SpamGuard AI</span></div>
        <nav>
          {navItems.map(([id, label, Icon]) => (
            <button key={id} className={page === id ? "active" : ""} onClick={() => { setPage(id); setMobileOpen(false); }}>
              <Icon size={18} /> {label}
            </button>
          ))}
        </nav>
        <button className="logout" onClick={logout}><LogOut size={18} /> Logout</button>
      </aside>
      <main className="main-area">
        <header>
          <button className="mobile-menu" onClick={() => setMobileOpen(!mobileOpen)}>Menu</button>
          <div><small>CYBERSECURITY WORKSPACE</small><h1>{navItems.find(([id]) => id === page)?.[1]}</h1></div>
          <span className="status"><i /> API connected</span>
        </header>
        {error && <div className="error-banner">{error}</div>}
        {page === "dashboard" && (
          <>
            <section className="stat-grid">
              <Stat label="Total analyzed" value={stats.total} icon={MessageSquareText} color="cyan" />
              <Stat label="Spam" value={stats.spam} icon={ShieldAlert} color="orange" />
              <Stat label="Phishing" value={stats.phishing} icon={ShieldAlert} color="red" />
              <Stat label="Legitimate" value={stats.ham} icon={ShieldCheck} color="green" />
            </section>
            <section className="chart-grid">
              <Card title="Detection distribution">
                <ResponsiveContainer width="100%" height={260}>
                  <PieChart>
                    <Pie data={distribution} dataKey="value" nameKey="name" innerRadius={60} outerRadius={90}>
                      {distribution.map((entry) => <Cell key={entry.name} fill={entry.color} />)}
                    </Pie>
                    <Tooltip />
                    <Legend />
                  </PieChart>
                </ResponsiveContainer>
              </Card>
              <Card title="Recent analysis">
                <HistoryTable rows={stats.recent} />
              </Card>
            </section>
            <Card title="Model status">
              <p><strong>{model?.name || "Loading..."}</strong></p>
              <p>{model?.algorithm}</p>
              <p className="muted">Phishing support: {model?.phishing_support}</p>
            </Card>
          </>
        )}
        {page === "detect" && <Detector onComplete={refresh} />}
        {page === "chat" && <SecurityChat />}
        {page === "integrations" && <EmailIntegrations />}
        {page === "history" && <HistoryPage rows={history} onRefresh={refresh} />}
        {page === "analytics" && (
          <section className="chart-grid">
            <Card title="Daily message activity">
              <ResponsiveContainer width="100%" height={300}>
                <AreaChart data={daily}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#243951" />
                  <XAxis dataKey="date" stroke="#8da2bb" />
                  <YAxis stroke="#8da2bb" />
                  <Tooltip />
                  <Legend />
                  <Area type="monotone" dataKey="ham" stackId="1" stroke="#22c55e" fill="#22c55e" />
                  <Area type="monotone" dataKey="spam" stackId="1" stroke="#f59e0b" fill="#f59e0b" />
                  <Area type="monotone" dataKey="phishing" stackId="1" stroke="#ef4444" fill="#ef4444" />
                </AreaChart>
              </ResponsiveContainer>
            </Card>
            <Card title="Classification distribution">
              <ResponsiveContainer width="100%" height={300}>
                <BarChart data={distribution}>
                  <XAxis dataKey="name" stroke="#8da2bb" />
                  <YAxis stroke="#8da2bb" />
                  <Tooltip />
                  <Bar dataKey="value" fill="#22d3ee" />
                </BarChart>
              </ResponsiveContainer>
            </Card>
          </section>
        )}
        {page === "model" && model && (
          <Card title={model.name}>
            <dl className="details-grid">
              <dt>Algorithm</dt><dd>{model.algorithm}</dd>
              <dt>Dataset</dt><dd>{model.dataset} ({model.dataset_size.toLocaleString()} records)</dd>
              <dt>Accuracy / precision / recall / F1</dt>
              <dd>{[model.accuracy, model.precision, model.recall, model.f1_score].map(v => v ?? "Not evaluated").join(" / ")}</dd>
              <dt>Confusion matrix</dt><dd>{model.confusion_matrix ?? "Not available"}</dd>
              <dt>Version</dt><dd>{model.version}</dd>
              <dt>Status</dt><dd>{model.status}</dd>
              <dt>Phishing support</dt><dd>{model.phishing_support}</dd>
            </dl>
          </Card>
        )}
        {page === "settings" && <SettingsPage />}
      </main>
    </div>
  );
}

function Card({ title, children }) {
  return <section className="card"><h2>{title}</h2>{children}</section>;
}

function EmailIntegrations() {
  const [providers, setProviders] = useState([]);
  const [connections, setConnections] = useState([]);
  const [notifications, setNotifications] = useState([]);
  const [message, setMessage] = useState("");

  const refresh = async () => {
    const [available, connected, alerts] = await Promise.all([
      api("/api/email/providers"),
      api("/api/email/connections", { headers: authHeaders() }),
      api("/api/notifications", { headers: authHeaders() })
    ]);
    setProviders(available);
    setConnections(connected);
    setNotifications(alerts);
  };

  useEffect(() => {
    refresh().catch((err) => setMessage(err.message));
  }, []);

  const connect = async (provider) => {
    try {
      const data = await api(`/api/email/connect/${provider}`, {
        method: "POST",
        headers: authHeaders()
      });
      window.location.assign(data.authorization_url);
    } catch (err) {
      setMessage(err.message);
    }
  };

  const disconnect = async (provider) => {
    await api(`/api/email/connections/${provider}`, {
      method: "DELETE",
      headers: authHeaders()
    });
    setMessage("Email account disconnected.");
    refresh();
  };

  const sync = async () => {
    setMessage("Scanning recent messages...");
    const data = await api("/api/email/sync", {
      method: "POST",
      headers: authHeaders()
    });
    setMessage(`Scan complete: ${data.connections.reduce((sum, item) => sum + item.scanned, 0)} new messages.`);
  };

  return (
    <section className="integration-grid">
      {providers.map((provider) => {
        const connection = connections.find((item) => item.provider === provider.id);
        return (
          <Card key={provider.id} title={provider.name}>
            <p className="muted">
              {connection
                ? `Connected as ${connection.account_email}`
                : `Minimum requested permission: ${provider.scope}`}
            </p>
            {connection ? (
              <>
                <p className="muted">Last scanned: {connection.last_synced_at ? new Date(connection.last_synced_at).toLocaleString() : "Never"}</p>
                <button className="primary" onClick={() => sync()} disabled={!provider.configured}>Scan recent messages</button>
                <button className="danger-link" onClick={() => disconnect(provider.id)}>Disconnect</button>
              </>
            ) : (
              <button className="primary" onClick={() => connect(provider.id)} disabled={!provider.configured}>
                {provider.configured ? `Connect ${provider.name}` : "OAuth credentials required"}
              </button>
            )}
          </Card>
        );
      })}
      {message && <div className="success-text">{message}</div>}
      {notifications.length > 0 && (
        <Card title="Suspicious message alerts">
          {notifications.slice(0, 5).map((alert) => (
            <div className="alert-row" key={alert.id}>
              <strong>{alert.title}</strong>
              <p className="muted">{alert.message}</p>
              <small className="muted">{new Date(alert.created_at).toLocaleString()}</small>
            </div>
          ))}
        </Card>
      )}
      <Card title="Privacy and monitoring">
        <p className="muted">Email access is OAuth-based. The app requests read-only mail permissions and stores provider tokens encrypted. Automatic monitoring is disabled unless configured on the server.</p>
      </Card>
    </section>
  );
}

function Stat({ label, value, icon: Icon, color }) {
  return (
    <article className={`stat-card ${color}`}>
      <Icon />
      <div><span>{label}</span><strong>{value}</strong></div>
    </article>
  );
}

function Detector({ onComplete }) {
  const [mode, setMode] = useState("SMS");
  const [message, setMessage] = useState("");
  const [sender, setSender] = useState("");
  const [subject, setSubject] = useState("");
  const [attachment, setAttachment] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const analyze = async () => {
    setError("");
    setResult(null);
    if (!message.trim() || (mode === "Email" && !sender.trim())) {
      setError("Message body and sender are required.");
      return;
    }
    setLoading(true);
    try {
      const path = mode === "SMS" ? "/api/analyze/sms" : "/api/analyze/email";
      const body = mode === "SMS"
        ? { message }
        : { sender, subject, body: message, attachment_metadata: attachment || null };
      const data = await api(path, { method: "POST", headers: authHeaders(), body: JSON.stringify(body) });
      setResult(data);
      onComplete();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const clear = () => {
    setMessage("");
    setSender("");
    setSubject("");
    setAttachment("");
    setResult(null);
    setError("");
  };

  return (
    <section className="analysis-layout">
      <Card title={`${mode} detection`}>
        <div className="segmented">
          {["SMS", "Email"].map((item) => (
            <button key={item} className={mode === item ? "active" : ""} onClick={() => { setMode(item); clear(); }}>{item}</button>
          ))}
        </div>
        {mode === "Email" && (
          <>
            <label>Sender email<input type="email" value={sender} onChange={(e) => setSender(e.target.value)} /></label>
            <label>Subject<input value={subject} onChange={(e) => setSubject(e.target.value)} /></label>
            <label>Attachment metadata<input value={attachment} onChange={(e) => setAttachment(e.target.value)} placeholder="Optional filename/type" /></label>
          </>
        )}
        <label>Message body<textarea value={message} onChange={(e) => setMessage(e.target.value)} maxLength={100000} /></label>
        <div className="form-meta"><span>{message.length} characters</span><button onClick={clear}>Clear</button></div>
        {error && <div className="error-banner">{error}</div>}
        <button className="primary" onClick={analyze} disabled={loading}>{loading ? "Analyzing..." : "Analyze message"}</button>
      </Card>
      {result && (
        <Card title="Security analysis">
          <div className={`result-banner ${result.classification}`}>
            <strong>{result.classification.toUpperCase()}</strong>
            <span>{Math.round(result.confidence * 100)}% model/heuristic confidence</span>
          </div>
          <p className="explanation">{result.explanation}</p>
          <dl className="details-grid">
            <dt>Risk level</dt><dd>{result.risk_level}</dd>
            <dt>URLs</dt><dd>{result.details.url_count}</dd>
            <dt>Suspicious terms</dt><dd>{result.details.suspicious_terms.join(", ") || "None detected"}</dd>
            <dt>Urgency detected</dt><dd>{result.details.urgency_detected ? "Yes" : "No"}</dd>
            <dt>Credential request</dt><dd>{result.details.credential_request ? "Yes" : "No"}</dd>
          </dl>
          {result.classification === "phishing" && (
            <div className="warning">Warning: Do not open links or share passwords, OTPs or banking details.</div>
          )}
        </Card>
      )}
    </section>
  );
}

function SecurityChat() {
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState([
    {
      role: "assistant",
      text: "Hi! I can explain spam/phishing risks or analyze suspicious message text. Try: Analyze: [paste message]"
    }
  ]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const send = async (event) => {
    event.preventDefault();
    const text = input.trim();
    if (!text || loading) return;
    setInput("");
    setError("");
    setMessages((current) => [...current, { role: "user", text }]);
    setLoading(true);
    try {
      const data = await api("/api/chat", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ message: text })
      });
      setMessages((current) => [
        ...current,
        { role: "assistant", text: data.reply, analysis: data.analysis }
      ]);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="chat-layout">
      <Card title="SpamGuard security assistant">
        <div className="chat-messages">
          {messages.map((message, index) => (
            <div key={index} className={`chat-message ${message.role}`}>
              {message.text}
              {message.analysis && (
                <div className={`chat-analysis ${message.analysis.classification}`}>
                  {message.analysis.classification.toUpperCase()} ·
                  {" "}{Math.round(message.analysis.confidence * 100)}% confidence
                </div>
              )}
            </div>
          ))}
          {loading && <div className="chat-message assistant">Checking with the detector...</div>}
        </div>
        {error && <div className="error-banner">{error}</div>}
        <form className="chat-form" onSubmit={send}>
          <input
            value={input}
            onChange={(event) => setInput(event.target.value)}
            placeholder="Ask a security question or paste a message..."
            maxLength={10000}
          />
          <button className="primary" type="submit" disabled={loading}>Send</button>
        </form>
      </Card>
    </section>
  );
}

function HistoryTable({ rows }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Type</th><th>Classification</th><th>Time</th></tr></thead>
        <tbody>
          {rows.length === 0 && <tr><td colSpan="3" className="muted">No analyses yet.</td></tr>}
          {rows.map((row) => (
            <tr key={row.id}>
              <td>{row.message_type}</td>
              <td><span className={`pill ${row.classification}`}>{row.classification}</span></td>
              <td>{new Date(row.created_at).toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function HistoryPage({ rows, onRefresh }) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("all");
  const filtered = useMemo(() => rows.filter((row) =>
    (filter === "all" || row.classification === filter) &&
    `${row.message_type} ${row.sender || ""} ${row.subject || ""}`.toLowerCase().includes(search.toLowerCase())
  ), [rows, search, filter]);

  const remove = async (id) => {
    await api(`/api/history/${id}`, { method: "DELETE", headers: authHeaders() });
    onRefresh();
  };

  const clearAll = async () => {
    if (!window.confirm("Delete all analysis history?")) return;
    await api("/api/history", { method: "DELETE", headers: authHeaders() });
    onRefresh();
  };

  return (
    <Card title="Analysis history">
      <div className="history-tools">
        <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search history" />
        <select value={filter} onChange={(e) => setFilter(e.target.value)}>
          <option value="all">All classifications</option>
          <option value="ham">Legitimate</option>
          <option value="spam">Spam</option>
          <option value="phishing">Phishing</option>
        </select>
        <button className="danger-link" onClick={clearAll}>Clear history</button>
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Type</th><th>Classification</th><th>Risk</th><th>Time</th><th>Action</th></tr></thead>
          <tbody>
            {filtered.map((row) => (
              <tr key={row.id}>
                <td>{row.message_type}</td>
                <td><span className={`pill ${row.classification}`}>{row.classification}</span></td>
                <td>{row.risk_level}</td>
                <td>{new Date(row.created_at).toLocaleString()}</td>
                <td><button className="danger-link" onClick={() => remove(row.id)}>Delete</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function SettingsPage() {
  const [settings, setSettings] = useState({
    history_enabled: true,
    content_retention_enabled: false,
    risk_sensitivity: "balanced",
    classification_threshold: 0.5,
    theme: "dark"
  });
  const [message, setMessage] = useState("");

  useEffect(() => {
    api("/api/settings", { headers: authHeaders() }).then(setSettings).catch(() => {});
  }, []);

  const save = async () => {
    await api("/api/settings", { method: "PUT", headers: authHeaders(), body: JSON.stringify(settings) });
    setMessage("Settings saved.");
  };

  return (
    <Card title="Settings">
      <label className="toggle-row"><span>Enable analysis history</span><input type="checkbox" checked={settings.history_enabled} onChange={(e) => setSettings({ ...settings, history_enabled: e.target.checked })} /></label>
      <label className="toggle-row"><span>Store message content</span><input type="checkbox" checked={settings.content_retention_enabled} onChange={(e) => setSettings({ ...settings, content_retention_enabled: e.target.checked })} /></label>
      <label>Risk sensitivity<select value={settings.risk_sensitivity} onChange={(e) => setSettings({ ...settings, risk_sensitivity: e.target.value })}><option>conservative</option><option>balanced</option><option>aggressive</option></select></label>
      <label>Classification threshold<input type="range" min="0.1" max="0.9" step="0.05" value={settings.classification_threshold} onChange={(e) => setSettings({ ...settings, classification_threshold: Number(e.target.value) })} /><span>{Math.round(settings.classification_threshold * 100)}%</span></label>
      <label>Theme<select value={settings.theme} onChange={(e) => setSettings({ ...settings, theme: e.target.value })}><option>dark</option><option>light</option></select></label>
      <button className="primary" onClick={save}>Save settings</button>
      {message && <p className="success-text">{message}</p>}
    </Card>
  );
}

createRoot(document.getElementById("root")).render(<App />);
