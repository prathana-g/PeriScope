import React, { useState } from "react";
import { compareScans } from "../services/api";
import "./CompareScan.css";

const CompareScan = () => {
  const [scanIdA, setScanIdA] = useState("");
  const [scanIdB, setScanIdB] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleCompare = async (e) => {
    e.preventDefault();
    setError("");
    setResult(null);
    if (!scanIdA.trim() || !scanIdB.trim()) {
      setError("Please enter both scan IDs.");
      return;
    }
    setLoading(true);
    try {
      const res = await compareScans(scanIdA.trim(), scanIdB.trim());
      setResult(res.data);
    } catch (err) {
      console.error(err);
      setError(err.response?.data?.detail || "Comparison failed.");
    } finally {
      setLoading(false);
    }
  };

  const renderList = (items, label) => {
    if (!items || items.length === 0)
      return <p className="text-muted">No {label}.</p>;
    return (
      <ul className="delta-list">
        {items.map((item, i) => (
          <li key={i} className="mono">{typeof item === "string" ? item : JSON.stringify(item)}</li>
        ))}
      </ul>
    );
  };

  return (
    <div className="compare-page">
      <h2 className="page-title">Compare Scans</h2>
      <p className="text-muted subtitle">Enter two scan IDs to view the delta between them.</p>

      <form className="compare-form card" onSubmit={handleCompare}>
        <div className="compare-inputs">
          <div className="form-group">
            <label className="form-label">Scan A (Baseline)</label>
            <input
              type="text"
              className="form-input"
              placeholder="scan-xxxxx"
              value={scanIdA}
              onChange={(e) => setScanIdA(e.target.value)}
            />
          </div>
          <div className="vs-divider">VS</div>
          <div className="form-group">
            <label className="form-label">Scan B (Current)</label>
            <input
              type="text"
              className="form-input"
              placeholder="scan-xxxxx"
              value={scanIdB}
              onChange={(e) => setScanIdB(e.target.value)}
            />
          </div>
        </div>

        {error && <p className="form-error">{error}</p>}

        <button type="submit" className="btn-primary" disabled={loading}>
          {loading ? "Comparing…" : "Compare"}
        </button>
      </form>

      {result && (
        <div className="compare-results">
          {/* Subdomains delta */}
          <div className="card delta-card">
            <h3>Subdomains</h3>
            <div className="delta-columns">
              <div className="delta-col added">
                <h4>+ Added ({result.subdomains_added?.length ?? 0})</h4>
                {renderList(result.subdomains_added, "new subdomains")}
              </div>
              <div className="delta-col removed">
                <h4>- Removed ({result.subdomains_removed?.length ?? 0})</h4>
                {renderList(result.subdomains_removed, "removed subdomains")}
              </div>
            </div>
          </div>

          {/* Services delta */}
          <div className="card delta-card">
            <h3>Services</h3>
            <div className="delta-columns">
              <div className="delta-col added">
                <h4>+ New ({result.services_added?.length ?? 0})</h4>
                {renderList(result.services_added, "new services")}
              </div>
              <div className="delta-col removed">
                <h4>- Gone ({result.services_removed?.length ?? 0})</h4>
                {renderList(result.services_removed, "removed services")}
              </div>
            </div>
          </div>

          {/* Vulnerabilities delta */}
          <div className="card delta-card">
            <h3>Vulnerabilities</h3>
            <div className="delta-columns">
              <div className="delta-col added">
                <h4>+ New ({result.vulns_added?.length ?? 0})</h4>
                {renderList(result.vulns_added, "new vulns")}
              </div>
              <div className="delta-col removed">
                <h4>- Resolved ({result.vulns_removed?.length ?? 0})</h4>
                {renderList(result.vulns_removed, "resolved vulns")}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default CompareScan;
