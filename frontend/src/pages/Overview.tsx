import { useMemo } from 'react'
import { Activity, Radio, ShieldAlert, Users } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { DECOYS, decoyById } from '../lib/types'
import type { AttackEvent, Attacker, DecoyHealth } from '../lib/types'
import { demoAttackers, demoEvents, demoHealth, hourlyBuckets } from '../lib/mock'
import { useApi } from '../lib/useApi'
import { Panel, SeverityBadge, StatCard } from '../components/ui'
import { ago, clockTime, compact, num, scoreTone } from '../lib/format'

const AXIS = { stroke: '#334155', fontSize: 10 } as const
const TOOLTIP = {
  background: '#0b0f17',
  border: '1px solid rgba(255,255,255,0.08)',
  borderRadius: 10,
  fontSize: 11,
  color: '#e2e8f0',
} as const

export default function Overview() {
  const { data: events, live } = useApi<AttackEvent[]>('/api/events?limit=500', demoEvents(), { pollMs: 10000 })
  const { data: attackers } = useApi<Attacker[]>('/api/attackers', demoAttackers(), { pollMs: 20000 })
  const { data: health } = useApi<DecoyHealth[]>('/api/health/decoys', demoHealth(), { pollMs: 15000 })

  const buckets = useMemo(() => hourlyBuckets(events), [events])
  const critical = useMemo(() => events.filter((e) => e.severity === 'critical'), [events])
  const uniqueIps = useMemo(() => new Set(events.map((e) => e.srcIp)).size, [events])
  const perDecoy = useMemo(() => {
    const m = new Map<string, number>()
    for (const e of events) m.set(e.decoy, (m.get(e.decoy) ?? 0) + 1)
    return m
  }, [events])

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Overview</h1>
          <p className="mt-0.5 text-xs text-slate-500">
            {live ? 'Live from the collector — attacks on the decoys appear here within a second' : 'API unreachable — showing synthetic demo traffic'}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="chip border-white/10 text-slate-400">{num(events.length)} events</span>
          <span className="chip border-white/10 text-slate-400">24h window</span>
        </div>
      </header>

      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <StatCard label="Events (24h)" value={compact(events.length)} sub="all decoys" icon={<Activity className="h-4 w-4" />} />
        <StatCard
          label="Unique sources"
          value={num(uniqueIps)}
          sub="distinct attacker IPs"
          icon={<Users className="h-4 w-4" />}
          accent="text-sky-300"
        />
        <StatCard
          label="Critical"
          value={num(critical.length)}
          sub="weak credential accepted"
          icon={<ShieldAlert className="h-4 w-4" />}
          accent="text-rose-300"
        />
        <StatCard
          label="Decoys online"
          value={`${health.filter((h) => h.status !== 'down').length}/${health.length}`}
          sub={health.some((h) => h.status === 'degraded') ? '1 degraded' : 'all healthy'}
          icon={<Radio className="h-4 w-4" />}
          accent="text-emerald-300"
        />
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <div className="space-y-5 xl:col-span-2">
          <Panel
            title="Event volume — last 24 h"
            subtitle="stacked by severity, hourly buckets"
            bodyClass="px-2 pb-3 pt-4"
            action={
              <div className="flex flex-wrap gap-1.5">
                <span className="chip sev-low">low</span>
                <span className="chip sev-medium">medium</span>
                <span className="chip sev-high">high</span>
                <span className="chip sev-critical">critical</span>
              </div>
            }
          >
            <ResponsiveContainer width="100%" height={250}>
              <AreaChart data={buckets} margin={{ top: 4, right: 12, left: -18, bottom: 0 }}>
                <defs>
                  <linearGradient id="gLow" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.5} />
                    <stop offset="100%" stopColor="#38bdf8" stopOpacity={0.04} />
                  </linearGradient>
                  <linearGradient id="gMed" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#fbbf24" stopOpacity={0.5} />
                    <stop offset="100%" stopColor="#fbbf24" stopOpacity={0.04} />
                  </linearGradient>
                  <linearGradient id="gHigh" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#fb923c" stopOpacity={0.5} />
                    <stop offset="100%" stopColor="#fb923c" stopOpacity={0.04} />
                  </linearGradient>
                  <linearGradient id="gCrit" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#f43f5e" stopOpacity={0.6} />
                    <stop offset="100%" stopColor="#f43f5e" stopOpacity={0.06} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="rgba(255,255,255,0.05)" vertical={false} />
                <XAxis dataKey="t" tick={AXIS} tickLine={false} axisLine={false} interval={3} />
                <YAxis tick={AXIS} tickLine={false} axisLine={false} width={40} />
                <Tooltip contentStyle={TOOLTIP} labelStyle={{ color: '#94a3b8' }} />
                <Area type="monotone" dataKey="low" stackId="1" stroke="#38bdf8" fill="url(#gLow)" strokeWidth={1.5} />
                <Area type="monotone" dataKey="medium" stackId="1" stroke="#fbbf24" fill="url(#gMed)" strokeWidth={1.5} />
                <Area type="monotone" dataKey="high" stackId="1" stroke="#fb923c" fill="url(#gHigh)" strokeWidth={1.5} />
                <Area type="monotone" dataKey="critical" stackId="1" stroke="#f43f5e" fill="url(#gCrit)" strokeWidth={1.5} />
              </AreaChart>
            </ResponsiveContainer>
          </Panel>

          <Panel title="Recent critical events" subtitle="credential acceptance and OT writes" bodyClass="divide-y divide-white/[0.05]">
            {critical.slice(0, 6).map((e) => (
              <div key={e.id} className="flex items-start gap-3 px-4 py-2.5">
                <span className="mt-0.5 font-mono text-[11px] text-slate-500">{clockTime(e.ts)}</span>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-[12.5px] text-slate-200">{e.message}</p>
                  <p className="mt-0.5 text-[11px] text-slate-500">
                    <span className="font-mono text-slate-400">{e.srcIp}</span> → {decoyById(e.decoy).persona} · {e.service}
                  </p>
                </div>
                <SeverityBadge severity={e.severity} />
              </div>
            ))}
            {critical.length === 0 && <p className="px-4 py-8 text-center text-xs text-slate-500">No critical events in this window.</p>}
          </Panel>
        </div>

        <div className="space-y-5">
          <Panel title="Decoys" subtitle="deception surface on decoy-net">
            <div className="divide-y divide-white/[0.05]">
              {DECOYS.map((d) => {
                const count = perDecoy.get(d.id) ?? 0
                const h = health.find((x) => x.id === d.id)
                return (
                  <div key={d.id} className="px-4 py-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="status-dot" style={{ background: d.accent }} />
                        <span className="text-[12.5px] font-medium text-slate-200">{d.name}</span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-400">{num(count)}</span>
                    </div>
                    <p className="mt-1 pl-3.5 text-[11px] text-slate-500">{d.persona} · {d.device}</p>
                    <p className="mt-1 pl-3.5 text-[10.5px] text-slate-600">
                      {h?.status ?? 'unknown'} · {h?.eventsPerMin ?? 0}/min · lag {h?.logLagS ?? 0}s
                    </p>
                  </div>
                )
              })}
            </div>
          </Panel>

          <Panel title="Top attackers" subtitle="by score">
            <div className="divide-y divide-white/[0.05]">
              {attackers.slice(0, 5).map((a) => (
                <div key={a.ip} className="flex items-center justify-between gap-3 px-4 py-2.5">
                  <div className="min-w-0">
                    <div className="font-mono text-[12px] text-slate-200">{a.ip}</div>
                    <div className="text-[10.5px] text-slate-500">
                      {a.country} · {a.decoys.length} decoy{a.decoys.length > 1 ? 's' : ''} · {ago(a.lastSeen)}
                    </div>
                  </div>
                  <span className={`font-mono text-sm font-semibold tabular-nums ${scoreTone(a.score)}`}>{a.score}</span>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  )
}
