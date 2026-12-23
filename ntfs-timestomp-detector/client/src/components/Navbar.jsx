import React from "react";
import { Link, NavLink } from "react-router-dom";
import { ShieldAlert } from "lucide-react";

export default function Navbar() {
  const linkClass = ({ isActive }) =>
    `rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
      isActive
        ? "bg-slate-900 text-white"
        : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
    }`;

  return (
    <header className="sticky top-0 z-30 border-b border-slate-200/80 bg-white/90 backdrop-blur">
      <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-4 sm:px-6">
        <Link to="/" className="flex min-w-0 items-center gap-2.5">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-slate-900 text-white">
            <ShieldAlert className="h-4 w-4" />
          </span>
          <span className="truncate text-sm font-semibold tracking-tight text-slate-900 sm:text-[15px]">
            NTFS Timestomp Detector
          </span>
          <span className="hidden rounded-full border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-medium text-slate-600 sm:inline-block">
            MITRE T1070.006
          </span>
        </Link>

        <nav className="flex items-center gap-1" aria-label="Primary navigation">
          <NavLink to="/" end className={linkClass}>
            New Scan
          </NavLink>
          <NavLink to="/history" className={linkClass}>
            History
          </NavLink>
        </nav>
      </div>
    </header>
  );
}

