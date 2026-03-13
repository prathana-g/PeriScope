import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { createScan } from "../services/api";
import "./NewScan.css";

const SCAN_TYPES = [
  { value: "full",       label: "Full Scan",             desc: "Subdomain enum → DNS → HTTP probe → Port scan → Tech detect → Vuln scan" },
  { value: "subdomain",  label: "Subdomain Only",        desc: "Run subfinder + amass for subdomain enumeration" },
  { value: "port",       label: "Port Scan Only",        desc: "Nmap port scan on the target" },
  { value: "vuln",       label: "Vulnerability Scan",    desc: "Nuclei vulnerability scan" },
];

const NewScan = () => {
  const navigate = useNavigate();
  const [target, setTarget] = useState("");
  const [scanType, setScanType] = useState("full");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");

    const trimmed = target.trim();
    if (!trimmed) {
      setError("Please enter a target domain or IP address.");
      return;
    }

    setSubmitting(true);
    try {
      const res = await createScan({ target: trimmed, scan_type: scanType });
      const scanId = res.data?.scan_id;
      if (scanId) {
        navigate(`/scans/${scanId}`);
      } else {
        navigate("/scans");
      }
    } catch (err) {
      console.error(err);
      setError(err.response?.data?.detail || "Failed to create scan. Is the backend running?");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="new-scan-page">
      <h2 className="page-title">New Scan</h2>
      <p className="text-muted subtitle">Configure and launch a reconnaissance scan.</p>

      <form className="scan-form card" onSubmit={handleSubmit}>
        {/* Target input */}
        <div className="form-group">
          <label htmlFor="target" className="form-label">Target</label>
          <input
            id="target"
            type="text"
            className="form-input"
            placeholder="e.g. example.com or 192.168.1.0/24"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            autoFocus
          />
        </div>

        {/* Scan type cards */}
        <div className="form-group">
          <label className="form-label">Scan Type</label>
          <div className="scan-type-grid">
            {SCAN_TYPES.map((st) => (
              <div
                key={st.value}
                className={`type-card ${scanType === st.value ? "selected" : ""}`}
                onClick={() => setScanType(st.value)}
              >
                <div className="type-radio">
                  <div className={`radio-dot ${scanType === st.value ? "active" : ""}`} />
                </div>
                <div>
                  <p className="type-label">{st.label}</p>
                  <p className="type-desc">{st.desc}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

        {error && <p className="form-error">{error}</p>}

        <button type="submit" className="btn-primary submit-btn" disabled={submitting}>
          {submitting ? "Launching…" : "Launch Scan"}
        </button>
      </form>
    </div>
  );
};

export default NewScan;
