import React from "react";
import { Routes, Route } from "react-router-dom";
import Sidebar from "./components/layout/Sidebar";
import Dashboard from "./pages/Dashboard";
import ScanList from "./pages/ScanList";
import ScanDetail from "./pages/ScanDetail";
import NewScan from "./pages/NewScan";
import CompareScan from "./pages/CompareScan";
import "./App.css";

function App() {
  return (
    <div className="app-layout">
      <Sidebar />
      <main className="main-content">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/scans" element={<ScanList />} />
          <Route path="/scans/new" element={<NewScan />} />
          <Route path="/scans/:scanId" element={<ScanDetail />} />
          <Route path="/compare" element={<CompareScan />} />
        </Routes>
      </main>
    </div>
  );
}

export default App;
