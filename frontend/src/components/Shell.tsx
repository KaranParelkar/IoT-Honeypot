import { useEffect, useState } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import {
  Activity,
  Crosshair,
  Fingerprint,
  History,
  LayoutDashboard,
  Radio,
  ShieldCheck,
  Wifi,
  WifiOff,
} from 'lucide-react'

const NAV = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/live', label: 'Live Feed', icon: Radio },
  { to: '/attackers', label: 'Attackers', icon: Crosshair },
  { to: '/iocs', label: 'IOCs', icon: Fingerprint },
  { to: '/replay', label: 'Replay', icon: History },
  { to: '/health', label: 'Health', icon: Activity },
]

function useBackendOnline() {
  const [online, setOnline] = useState<boolean | null>(null)
  useEffect(() => {
    let cancelled = false
    let timer: number | undefined
    const check = () => {
      const ctrl = new AbortController()
      const t = window.setTimeout(() => ctrl.abort(), 2500)
      fetch('/api/health', { signal: ctrl.signal })
        .then((r) => !cancelled && setOnline(r.ok))
        .catch(() => !cancelled && setOnline(false))
        .finally(() => {
          window.clearTimeout(t)
          if (!cancelled) timer = window.setTimeout(check, 10000)
        })
    }
    check()
    return () => {
      cancelled = true
      if (timer) window.clearTimeout(timer)
    }
  }, [])
  return online
}

function Clock() {
  const [now, setNow] = useState(new Date())
  useEffect(() => {
    const t = window.setInterval(() => setNow(new Date()), 1000)
    return () => window.clearInterval(t)
  }, [])
  const offsetMin = -now.getTimezoneOffset()
  const hh = String(Math.floor(Math.abs(offsetMin) / 60)).padStart(2, '0')
  const mm = String(Math.abs(offsetMin) % 60).padStart(2, '0')
  const zone = `UTC${offsetMin >= 0 ? '+' : '-'}${hh}:${mm}`
  return (
    <span className="font-mono text-xs tabular-nums text-slate-400">
      {now.toLocaleTimeString('en-GB', { hour12: false })}
      <span className="ml-2 text-slate-600">{zone}</span>
    </span>
  )
}

export default function Shell() {
  const online = useBackendOnline()

  return (
    <div className="flex min-h-full">
      <aside className="sticky top-0 flex h-screen w-[228px] shrink-0 flex-col border-r border-white/[0.06] bg-[#080b12]/80 px-3 py-4 backdrop-blur">
        <div className="flex items-center gap-2.5 px-2">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-400/25 bg-emerald-400/10">
            <ShieldCheck className="h-4 w-4 text-emerald-300" />
          </div>
          <div className="leading-tight">
            <div className="text-[13px] font-semibold text-slate-100">IoT Honeypot</div>
            <div className="text-[10px] uppercase tracking-wider text-slate-500">Team Daemon</div>
          </div>
        </div>

        <nav className="mt-6 space-y-1">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-lg border px-3 py-2 text-[13px] transition ${
                  isActive
                    ? 'border-emerald-400/20 bg-emerald-400/10 text-emerald-300'
                    : 'border-transparent text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'
                }`
              }
            >
              <Icon className="h-4 w-4" />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="mt-auto space-y-2 px-2 pt-6">
          <div className="flex items-center gap-2 rounded-lg border border-white/[0.06] bg-white/[0.02] px-2.5 py-2">
            {online ? (
              <Wifi className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <WifiOff className={`h-3.5 w-3.5 ${online === null ? 'text-slate-500' : 'text-amber-400'}`} />
            )}
            <div className="leading-tight">
              <div className="text-[11px] text-slate-300">
                {online === null ? 'checking API…' : online ? 'collector online' : 'api offline'}
              </div>
              <div className="text-[10px] text-slate-600">
                {online ? 'sqlite + websocket live' : 'showing demo data'}
              </div>
            </div>
          </div>
          <p className="px-1 text-[10px] leading-relaxed text-slate-600">
            Defensive lab deployment. Decoys never execute captured artefacts.
          </p>
          <p className="px-1 font-mono text-[10px] text-slate-700">v0.3.0 · rules + llm live</p>
        </div>
      </aside>

      <div className="min-w-0 flex-1">
        <header className="sticky top-0 z-10 flex h-14 items-center justify-between border-b border-white/[0.06] bg-[#070a10]/80 px-6 backdrop-blur">
          <div className="flex items-center gap-3">
            <span className="relative flex items-center gap-2 text-[11px] text-slate-400">
              <span className="live-ping inline-block h-1.5 w-1.5 rounded-full bg-emerald-400" />
              ingestion
            </span>
            <span className="h-3 w-px bg-white/10" />
            <span className="text-[11px] text-slate-500">decoy-net 172.31.240.0/24 · isolated</span>
          </div>
          <div className="flex items-center gap-4">
            {!online && (
              <span className="chip border-amber-400/25 bg-amber-400/10 text-amber-300">demo data — not live</span>
            )}
            <Clock />
          </div>
        </header>

        <main className="px-6 py-5">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
