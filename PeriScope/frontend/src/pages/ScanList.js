import React, { useState, useEffect } from "react";
import { Link } from "react-router-dom";
import { listScans, deleteScan } from "../services/api";
import "./ScanList.css";

const ScanList = () => {
  const [scans, setScans] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [statusFilter, setStatusFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const limit = 15;

  useEffect(() => {
    fetchScans();
    // eslint-disable-next-line
  }, [page, statusFilter]);

  const fetchScans = async () => {
    setLoading(true);
    try {
      const params = { skip: page * limit, limit };
      if (statusFilter) params.status = statusFilter;
      const res = await listScans(params);
      setScans(res.data.scans || []);
      setTotal(res.data.total || 0);
    } catch (err) {
      console.error("Failed to fetch scans:", err);
    } finally {
      setLoading(false);
    }
  };

  const handleDelete = async (scanId) => {
    if (!window.confirm("Delete this scan and all associated data?")) return;
    try {
      await deleteScan(scanId);
      fetchScans();
    } catch (err) {
      console.error("Delete failed:", err);
    }
  };

  const totalPages = Math.ceil(total / limit) || 1;

  return (
    <div className="scan-list-page">
      <div className="list-header">
        <div>
          <h2 className="page-title">All Scans</h2>
          <p className="list-count">{total} total scan{total !== 1 ? "s" : ""}</p>
        </div>
        <Link to="/scans/new" className="btn-primary">+ New Scan</Link>
      </div>

      <div className="list-toolbar">
        <select
          className="filter-select"
          value={statusFilter}
          onChange={(e) => { setStatusFilter(e.target.value); setPage(0); }}
        >
          <option value="">All Statuses</option>
          <option value="queued">Queued</option>
          <option value="running">Running</option>
          <option value="completed">Completed</option>
          <option value="failed">Failed</option>
        </select>
      </div>

      <div className="card table-card">
        {loading ? (
          <p className="loading">Loading scans</p>
        ) : scans.length === 0 ? (
          <p className="empty-state">No scans match your filter.</p>
        ) : (
          <>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Target</th>
                  <th>Scan ID</th>
                  <th>Type</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th style={{ width: 80 }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((scan) => (
                  <tr key={scan.scan_id}>
                    <td>
                      <Link to={`/scans/${scan.scan_id}`} className="target-link">
                        {scan.target}
                      </Link>
                    </td>
                    <td className="mono text-muted">{scan.scan_id}</td>
                    <td className="text-muted">{scan.scan_type}</td>
                    <td>
                      <span className={`badge badge-${scan.status}`}>{scan.status}</span>
                    </td>
                    <td className="text-muted">
                      {new Date(scan.created_at).toLocaleDateString()}{" "}
                      {new Date(scan.created_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                    </td>
                    <td>
                      <button className="btn-danger" onClick={() => handleDelete(scan.scan_id)}>
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            {/* Pagination */}
            <div className="pagination">
              <button
                className="btn-secondary"
                disabled={page === 0}
                onClick={() => setPage((p) => p - 1)}
              >
                ← Prev
              </button>
              <span className="page-info">
                Page {page + 1} of {totalPages}
              </span>
              <button
                className="btn-secondary"
                disabled={(page + 1) * limit >= total}
                onClick={() => setPage((p) => p + 1)}
              >
                Next →
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
};

export default ScanList;
