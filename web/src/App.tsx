import { NavLink, Route, Routes } from "react-router-dom";
import NewScan from "./pages/NewScan";
import History from "./pages/History";
import ScanDetail from "./pages/ScanDetail";
import EditResumeScan from "./pages/EditResumeScan";
import LiveFull from "./pages/LiveFull";

export default function App() {
  return (
    <div className="app">
      <nav className="nav">
        <h1>bbtool</h1>
        <NavLink to="/" end className={({ isActive }) => (isActive ? "active" : "")}>
          New Scan
        </NavLink>
        <NavLink to="/history" className={({ isActive }) => (isActive ? "active" : "")}>
          History
        </NavLink>
      </nav>

      <Routes>
        <Route path="/" element={<NewScan />} />
        <Route path="/history" element={<History />} />
        <Route path="/scans/:id" element={<ScanDetail />} />
        <Route path="/scans/:id/edit-resume" element={<EditResumeScan />} />
        <Route path="/scans/:id/live" element={<LiveFull />} />
      </Routes>
    </div>
  );
}
