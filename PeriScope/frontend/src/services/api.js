import axios from "axios";

const API_BASE = process.env.REACT_APP_API_URL || "http://localhost:8000/api/v1";

const api = axios.create({
  baseURL: API_BASE,
  headers: { "Content-Type": "application/json" },
  timeout: 15000,
});

// --- Scan endpoints ---
export const createScan = (data) => api.post("/scans/", data);
export const listScans = (params = {}) => api.get("/scans/", { params });
export const getScan = (scanId) => api.get(`/scans/${scanId}`);
export const deleteScan = (scanId) => api.delete(`/scans/${scanId}`);

// --- Scan detail endpoints ---
export const getScanSubdomains = (scanId) => api.get(`/scans/${scanId}/subdomains`);
export const getScanServices = (scanId) => api.get(`/scans/${scanId}/services`);
export const getScanVulnerabilities = (scanId) => api.get(`/scans/${scanId}/vulnerabilities`);
export const getScanSummary = (scanId) => api.get(`/scans/${scanId}/summary`);

// --- Compare ---
export const compareScans = (scanId1, scanId2) => api.get(`/scans/compare/${scanId1}/${scanId2}`);

export default api;
