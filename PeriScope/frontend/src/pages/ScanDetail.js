import React, { useState, useEffect, useCallback } from "react";
import { useParams, Link } from "react-router-dom";
import {
  getScan,
  getScanSubdomains,
  getScanServices,
  getScanVulnerabilities,
  getScanSummary,
} from "../services/api";
import {
  PieChart, Pie, Cell, Tooltip, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
} from "recharts";
import "./ScanDetail.css";

const STATUS_COLORS = {
  queued: "#f59e0b",
  running: "#3b82f6",
  completed: "#22c55e",
  failed: "#ef4444",
};

const SEVERITY_COLORS = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#f59e0b",
  low: "#22c55e",
  info: "#6b7280",
};

const TABS = ["overview", "subdomains", "services", "vulnerabilities"];

const ScanDetail = () => {
  const { scanId } = useParams();
  const [scan, setScan] = useState(null);
  const [summary, setSummary] = useState(null);
  const [subdomains, setSubdomains] = useState([]);
  const [services, setServices] = useState([]);
  const [vulns, setVulns] = useState([]);
  const [activeTab, setActiveTab] = useState("overview");
  const [loading, setLoading] = useState(true);

  const fetchData = useCallback(async () => {
    try {
      const [scanRes, summaryRes, subRes, svcRes, vulnRes] = await Promise.all([
        getScan(scanId),
        getScanSummary(scanId).catch(() => ({ data: null })),
        getScanSubdomains(scanId).catch(() => ({ data: [] })),
        getScanServices(scanId).catch(() => ({ data: [] })),
        getScanVulnerabilities(scanId).catch(() => ({ data: [] })),
      ]);
      setScan(scanRes.data);
      setSummary(summaryRes.data);
      setSubdomains(Array.isArray(subRes.data) ? subRes.data : []);
      setServices(Array.isArray(svcRes.data) ? svcRes.data : []);
      setVulns(Array.isArray(vulnRes.data) ? vulnRes.data : []);
    } catch (err) {
      console.error("Failed to fetch scan details:", err);
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    fetchData();
    const polling = setInterval(() => {
      fetchData();
    }, 5000);
    return () => clearInterval(polling);
  }, [fetchData]);

  // Stop polling when completed / failed
  useEffect(() => {
    if (scan && (scan.status === "completed" || scan.status === "failed")) {
      // We'll let the interval keep running but it's cheap. Alternatively we could
      // track the interval id in state — left simple for now.
    }
  }, [scan]);

  if (loading) return <p className="loading">Loading scan details…</p>;
  if (!scan) return <p className="loading">Scan not found.</p>;

  const progress = scan.progress || {};
  const severityCounts = summary?.severity_breakdown || {};
  const severityData = Object.entries(severityCounts)
    .filter(([, v]) => v > 0)
    .map(([name, value]) => ({ name, value }));

  const stageData = Object.entries(progress)
    .filter(([k]) => k !== "overall_progress")
    .map(([name, val]) =>({
      name: name.replace(/_/g, " "),
      progress: typeof val === "object" ? (val.progress || 0) : val,
    }));

  return (
    <div className="scan-detail-page">
      {/* Header */}
      <div className="detail-header">
        <div>
          <Link to="/scans" className="back-link">← All Scans</Link>
          <h2 className="page-title">{scan.target}</h2>
          <p className="scan-meta">
            <span className={`badge badge-${scan.status}`}>{scan.status}</span>
            <span className="text-muted">{scan.scan_type} scan</span>
            <span className="text-muted">·</span>
            <span className="mono text-muted">{scan.scan_id}</span>
          </p>
        </div>
      </div>

      {/* Progress bar */}
      {scan.status === "running" && (
        <div className="progress-section card">
          <div className="progress-header">
            <span>Overall progress</span>
            <span className="progress-pct">{progress.overall_progress ?? 0}%</span>
          </div>
          <div className="progress-track">
            <div className="progress-fill" style={{ width: `${progress.overall_progress ?? 0}%` }} />
          </div>
        </div>
      )}

      {/* Summary cards */}
      <div className="summary-grid">
        <div className="card stat-card2">
          <p className="stat-label2">Subdomains</p>
          <p className="stat-value2">{summary?.total_subdomains ?? subdomains.length}</p>
        </div>
        <div className="card stat-card2">
          <p className="stat-label2">Services</p>
          <p className="stat-value2">{summary?.total_services ?? services.length}</p>
        </div>
        <div className="card stat-card2">
          <p className="stat-label2">Vulnerabilities</p>
          <p className="stat-value2">{summary?.total_vulnerabilities ?? vulns.length}</p>
        </div>
        <div className="card stat-card2">
          <p className="stat-label2">Risk Score</p>
          <p className="stat-value2 accent">{summary?.risk_score ?? "—"}</p>
        </div>
      </div>

      {/* Tabs */}
      <div className="tabs">
        {TABS.map((tab) => (
          <button
            key={tab}
            className={`tab-btn ${tab === activeTab ? "active" : ""}`}
            onClick={() => setActiveTab(tab)}
          >
            {tab.charAt(0).toUpperCase() + tab.slice(1)}
          </button>
        ))}
      </div>

      {/* Tab content */}
      <div className="tab-content card">
        {activeTab === "overview" && (
          <div className="overview-grid">
            {severityData.length > 0 && (
              <div className="chart-box">
                <h4>Severity Breakdown</h4>
                <ResponsiveContainer width="100%" height={260}>
                  <PieChart>
                    <Pie
                      data={severityData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={55}
                      outerRadius={90}
                      paddingAngle={3}
                      label={({ name, value }) => `${name}: ${value}`}
                    >
                      {severityData.map((entry) => (
                        <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || "#6b7280"} />
                      ))}
                    </Pie>
                    <Tooltip />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            )}

            {stageData.length > 0 && (
              <div className="chart-box">
                <h4>Stage Progress</h4>
                <ResponsiveContainer width="100%" height={260}>
                  <BarChart data={stageData} layout="vertical" margin={{ left: 20 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,.06)" />
                    <XAxis type="number" domain={[0, 100]} stroke="#888" />
                    <YAxis type="category" dataKey="name" stroke="#888" width={120} tick={{ fontSize: 12 }} />
                    <Tooltip />
                    <Bar dataKey="progress" fill="#3b82f6" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}

            {/* Scan timeline */}
            <div className="chart-box full-width">
              <h4>Scan Info</h4>
              <div className="info-grid">
                <div><span className="info-label">Created</span><span>{new Date(scan.created_at).toLocaleString()}</span></div>
                {scan.started_at && <div><span className="info-label">Started</span><span>{new Date(scan.started_at).toLocaleString()}</span></div>}
                {scan.completed_at && <div><span className="info-label">Completed</span><span>{new Date(scan.completed_at).toLocaleString()}</span></div>}
                {scan.error && <div><span className="info-label">Error</span><span className="text-danger">{scan.error}</span></div>}
              </div>
            </div>
          </div>
        )}

        {activeTab === "subdomains" && (
          subdomains.length === 0 ? <p className="empty-state">No subdomains discovered yet.</p> : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Subdomain</th>
                  <th>IP Addresses</th>
                  <th>HTTP Status</th>
                  <th>Technologies</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {subdomains.map((s, i) => (
                  <tr key={i}>
                    <td className="mono">{s.subdomain}</td>
                    <td className="mono text-muted">{(s.ip_addresses || []).join(", ") || "—"}</td>
                    <td>{s.http_status || "—"}</td>
                    <td className="text-muted">{(s.technologies || []).join(", ") || "—"}</td>
                    <td className="text-muted">{s.source || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        )}

        {activeTab === "services" && (
          services.length === 0 ? <p className="empty-state">No services discovered yet.</p> : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Port</th>
                  <th>Protocol</th>
                  <th>Service</th>
                  <th>Version</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>
                {services.map((s, i) => (
                  <tr key={i}>
                    <td className="mono">{s.host}</td>
                    <td>{s.port}</td>
                    <td className="text-muted">{s.protocol || "tcp"}</td>
                    <td>{s.service_name || "—"}</td>
                    <td className="text-muted">{s.version || "—"}</td>
                    <td><span className={`badge badge-${s.state === "open" ? "completed" : "failed"}`}>{s.state || "open"}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        )}

        {activeTab === "vulnerabilities" && (
          vulns.length === 0 ? <p className="empty-state">No vulnerabilities found yet.</p> : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Host</th>
                  <th>Template ID</th>
                  <th>Matched At</th>
                </tr>
              </thead>
              <tbody>
                {vulns.map((v, i) => (
                  <tr key={i}>
                    <td>{v.title || v.template_id || "—"}</td>
                    <td><span className={`badge severity-${v.severity}`}>{v.severity}</span></td>
                    <td className="mono">{v.host || "—"}</td>
                    <td className="mono text-muted">{v.template_id || "—"}</td>
                    <td className="mono text-muted" style={{ maxWidth: 200, overflow: "hidden", textOverflow: "ellipsis" }}>{v.matched_at || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        )}
      </div>
    </div>
  );
};

export default ScanDetail;
