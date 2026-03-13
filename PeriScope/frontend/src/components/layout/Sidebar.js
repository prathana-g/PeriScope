import React from "react";
import { NavLink, useLocation } from "react-router-dom";
import "./Sidebar.css";

const navItems = [
  { path: "/", label: "Dashboard", icon: "◉" },
  { path: "/scans", label: "Scans", icon: "⊙" },
  { path: "/scans/new", label: "New Scan", icon: "⊕" },
  { path: "/compare", label: "Compare", icon: "⇄" },
];

const Sidebar = () => {
  const location = useLocation();

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <div className="brand-icon">🔭</div>
        <div>
          <h1 className="brand-name">PeriScope</h1>
          <p className="brand-tag">Attack Surface Mgmt</p>
        </div>
      </div>

      <nav className="sidebar-nav">
        {navItems.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            end={item.path === "/"}
            className={({ isActive }) =>
              `nav-item ${isActive ? "active" : ""}`
            }
          >
            <span className="nav-icon">{item.icon}</span>
            <span className="nav-label">{item.label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className="status-dot" />
        <span className="status-text">API Connected</span>
      </div>
    </aside>
  );
};

export default Sidebar;
