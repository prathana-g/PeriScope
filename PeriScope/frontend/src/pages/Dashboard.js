import React, { useState, useEffect } from "react";
import { Link } from "react-router-dom";
import {
  PieChart, Pie, Cell, Tooltip, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
} from "recharts";
import { listScans } from "../services/api";
import "./Dashboard.css";

const SEVERITY_COLORS = {
  critical: "#dc2626",
  high: "#ef4444",
  medium: "#f59e0b",
  low: "#22c55e",
  info: "#06b6d4",
};

const STATUS_COLORS = {
  queued: "#64748b",
  running: "#3b82f6",
  completed: "#22c55e",
  failed: "#ef4444",
};

const Dashboard = () => {
  const [recentScans, setRecentScans] = useState([]);
  const [stats, setStats] = useState({
    total: 0, running: 0, completed: 0, failed: 0, queued: 0,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetchData();
  }, []);

  const fetchData = async () => {
    try {
      const allRes = await listScans({ limit: 100 });
      const allScans = allRes.data.scans || [];
      setRecentScans(allScans.slice(0, 8));
      setStats({
        total: allRes.data.total || allScans.length,
        queued: allScans.filter((s) => s.status === "queued").length,
        running: allScans.filter((s) => s.status === "running").length,
        completed: allScans.filter((s) => s.status === "completed").length,
        failed: allScans.filter((s) => s.status === "failed").length,
      });
    } catch (err) {
      setError("Unable to connect to API. Is the backend running?");
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const statusChartData = [
    { name: "Queued", value: stats.queued, color: STATUS_COLORS.queued },
    { name: "Running", value: stats.running, color: STATUS_COLORS.running },
    { name: "Completed", value: stats.completed, color: STATUS_COLORS.completed },
    { name: "Failed", value: stats.failed, color: STATUS_COLORS.failed },
  ].filter((d) => d.value > 0);

  if (loading) return <div className="loading">Loading dashboard</div>;

  return (
    <div className="dashboard">
      <div className="dash-header">
        <div>
          <h2 className="page-title">Dashboard</h2>
          <p className="dash-subtitle">Overview of your attack surface reconnaissance</p>
        </div>
        <Link to="/scans/new" className="btn-primary">+ New Scan</Link>
      </div>

      {error && (
        <div className="card error-banner">
          <span>⚠</span> {error}
        </div>
      )}

      {/* Stat cards */}
      <div className="stats-row">
        {[
          { label: "Total Scans", value: stats.total, cls: "" },
          { label: "Running", value: stats.running, cls: "text-blue" },
          { label: "Completed", value: stats.completed, cls: "text-green" },
          { label: "Failed", value: stats.failed, cls: "text-red" },
        ].map((s) => (
          <div key={s.label} className="card stat-card">
            <p className="stat-label">{s.label}</p>
            <p className={`stat-value ${s.cls}`}>{s.value}</p>
          </div>
        ))}
      </div>

      {/* Charts row */}
      <div className="charts-row">
        <div className="card chart-card">
          <h3 className="card-title">Scan Status Distribution</h3>
          {statusChartData.length > 0 ? (
            <ResponsiveContainer width="100%" height={220}>
              <PieChart>
                <Pie
                  data={statusChartData}
                  cx="50%"
                  cy="50%"
                  innerRadius={55}
                  outerRadius={85}
                  paddingAngle={4}
                  dataKey="value"
                >
                  {statusChartData.map((entry, i) => (
                    <Cell key={i} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ background: "#1e293b", border: "1px solid #334155", borderRadius: 8, color: "#f1f5f9" }}
                />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <p className="empty-state">No scan data yet</p>
          )}
          <div className="chart-legend">
            {statusChartData.map((d) => (
              <span key={d.name} className="legend-item">
                <span className="legend-dot" style={{ background: d.color }} />
                {d.name}: {d.value}
              </span>
            ))}
          </div>
        </div>

        <div className="card chart-card">
          <h3 className="card-title">Scans by Type</h3>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart
              data={getTypeData(recentScans)}
              margin={{ top: 10, right: 10, left: -10, bottom: 0 }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
              <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 12 }} />
              <YAxis tick={{ fill: "#94a3b8", fontSize: 12 }} allowDecimals={false} />
              <Tooltip
                contentStyle={{ background: "#1e293b", border: "1px solid #334155", borderRadius: 8, color: "#f1f5f9" }}
              />
              <Bar dataKey="count" fill="#3b82f6" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Recent scans table */}
      <div className="card">
        <div className="card-header-row">
          <h3 className="card-title">Recent Scans</h3>
          <Link to="/scans" className="view-all">View all →</Link>
        </div>

        {recentScans.length === 0 ? (
          <p className="empty-state">No scans yet. Launch your first scan to get started!</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Target</th>
                <th>Type</th>
                <th>Status</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {recentScans.map((scan) => (
                <tr key={scan.scan_id}>
                  <td>
                    <Link to={`/scans/${scan.scan_id}`} className="target-link">
                      {scan.target}
                    </Link>
                  </td>
                  <td className="text-muted">{scan.scan_type}</td>
                  <td>
                    <span className={`badge badge-${scan.status}`}>{scan.status}</span>
                  </td>
                  <td className="text-muted">{new Date(scan.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};

function getTypeData(scans) {
  const counts = {};
  scans.forEach((s) => {
    const t = s.scan_type || "full";
    counts[t] = (counts[t] || 0) + 1;
  });
  return Object.entries(counts).map(([name, count]) => ({ name, count }));
}

export default Dashboard;
