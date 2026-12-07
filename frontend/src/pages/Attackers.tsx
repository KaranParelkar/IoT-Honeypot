import { useMemo, useState } from 'react'
import { Search } from 'lucide-react'
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import type { AttackEvent, Attacker } from '../lib/types'
import { decoyById } from '../lib/types'
import { demoAttackers } from '../lib/mock'
import { useApi } from '../lib/useApi'
import { Panel, SeverityBadge, Tag } from '../components/ui'
import { ago, clockTime, num, scoreTone } from '../lib/format'

type SortKey = 'score' | 'events' | 'lastSeen'

export default function Attackers() {
  const { data: attackers, live } = useApi<Attacker[]>('/api/attackers', demoAttackers(), { pollMs: 15000 })
  const [query, setQuery] = useState('')
  const [sort, setSort] = useState<SortKey>('score')
  const [selectedIp, setSelectedIp] = useState<string | null>(null)

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase()
    const filtered = attackers.filter(
      (a) => !q || a.ip.includes(q) || a.country.toLowerCase().includes(q) || a.asn.toLowerCase().includes(q) || a.tags.some((t) => t.includes(q)),
    )
    return [...filtered].sort((a, b) => {
      if (sort === 'events') return b.events - a.events
      if (sort === 'lastSeen') return a.lastSeen < b.lastSeen ? 1 : -1
      return b.score - a.score
    })
  }, [attackers, query, sort])

  const selected = attackers.find((a) => a.ip === selectedIp) ?? null
  const { data: selectedEvents } = useApi<AttackEvent[]>(
    selectedIp ? `/api/events?src=${encodeURIComponent(selectedIp)}&limit=8` : '/api/events?limit=8',
    [],
  )

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Attackers</h1>
          <p className="mt-0.5 text-xs text-slate-500">
            {live ? 'one row per source IP, live from the events table' : 'API unreachable — synthetic rows'}
          </p>
        </div>
        <span className="chip border-white/10 text-slate-400">{rows.length} sources</span>
      </header>

      <div className="panel flex flex-wrap items-center gap-2 px-3 py-2.5">
        <div className="relative min-w-[200px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="IP, country, ASN, tag…"
            className="w-full rounded-lg border border-white/[0.07] bg-black/20 py-1.5 pl-8 pr-3 text-[12.5px] text-slate-200 placeholder:text-slate-600 focus:border-emerald-400/40 focus:outline-none"
          />
        </div>
        <div className="flex items-center gap-1 text-[11px] text-slate-500">
          sort
          {(['score', 'events', 'lastSeen'] as SortKey[]).map((k) => (
            <button
              key={k}
              onClick={() => setSort(k)}
              className={`rounded-md px-2 py-1 ${sort === k ? 'bg-white/10 text-slate-100' : 'hover:text-slate-300'}`}
            >
              {k === 'lastSeen' ? 'recent' : k}
            </button>
          ))}
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_340px]">
        <Panel bodyClass="overflow-hidden">
          <div className="max-h-[calc(100vh-260px)] overflow-y-auto">
            <table className="w-full border-collapse text-left">
              <thead className="sticky top-0 z-[1] bg-[#0b0f17]">
                <tr className="text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="px-3 py-2 font-medium">source</th>
                  <th className="px-3 py-2 font-medium">geo / asn</th>
                  <th className="px-3 py-2 font-medium">score</th>
                  <th className="px-3 py-2 font-medium">events</th>
                  <th className="px-3 py-2 font-medium">decoys</th>
                  <th className="px-3 py-2 font-medium">last seen</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => (
                  <tr key={a.ip} onClick={() => setSelectedIp(a.ip)} className="trow cursor-pointer text-[12px]">
                    <td className="whitespace-nowrap px-3 py-2.5">
                      <div className="font-mono text-[12px] text-slate-200">{a.ip}</div>
                      <div className="mt-0.5 flex gap-1">
                        {a.tags.slice(0, 2).map((t) => (
                          <Tag key={t} tone={t === 'known-bad' || t === 'mirai' ? 'rose' : 'muted'}>
                            {t}
                          </Tag>
                        ))}
                      </div>
                    </td>
                    <td className="max-w-[190px] truncate px-3 py-2.5 text-[11px] text-slate-400">
                      <span className="font-mono text-slate-300">{a.country}</span> · {a.asn}
                    </td>
                    <td className={`px-3 py-2.5 font-mono text-sm font-semibold tabular-nums ${scoreTone(a.score)}`}>{a.score}</td>
                    <td className="px-3 py-2.5 font-mono text-[11.5px] tabular-nums text-slate-300">{num(a.events)}</td>
                    <td className="px-3 py-2.5">
                      <div className="flex -space-x-1">
                        {a.decoys.map((d) => (
                          <span
                            key={d}
                            title={decoyById(d).name}
                            className="h-4 w-4 rounded-full border border-[#0b0f17]"
                            style={{ background: decoyById(d).accent }}
                          />
                        ))}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 text-[11px] text-slate-500">{ago(a.lastSeen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {rows.length === 0 && <p className="px-4 py-10 text-center text-xs text-slate-500">No attacker matches “{query}”.</p>}
          </div>
        </Panel>

        <div className="space-y-4">
          {selected ? (
            <>
              <Panel title={selected.ip} subtitle={`${selected.country} · ${selected.asn}`}>
                <div className="px-4 py-3">
                  <div className="flex items-baseline justify-between">
                    <span className="text-[10.5px] uppercase tracking-wider text-slate-500">risk score</span>
                    <span className={`font-mono text-2xl font-semibold ${scoreTone(selected.score)}`}>{selected.score}</span>
                  </div>
                  <div className="mt-3">
                    <ResponsiveContainer width="100%" height={70}>
                      <AreaChart data={selected.series.map((v, i) => ({ h: i, v })) }>
                        <defs>
                          <linearGradient id="ag" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#34d399" stopOpacity={0.45} />
                            <stop offset="100%" stopColor="#34d399" stopOpacity={0.02} />
                          </linearGradient>
                        </defs>
                        <XAxis dataKey="h" hide />
                        <YAxis hide />
                        <Tooltip
                          contentStyle={{ background: '#0b0f17', border: '1px solid rgba(255,255,255,0.08)', borderRadius: 8, fontSize: 11 }}
                          labelFormatter={(v) => `${23 - Number(v)}h ago`}
                        />
                        <Area type="monotone" dataKey="v" stroke="#34d399" strokeWidth={1.5} fill="url(#ag)" />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                  <dl className="mt-2 space-y-1.5 text-[11.5px]">
                    <Row k="events" v={num(selected.events)} />
                    <Row k="sessions" v={num(selected.sessions)} />
                    <Row k="decoys touched" v={selected.decoys.map((d) => decoyById(d).name).join(', ')} />
                    <Row k="first seen" v={ago(selected.firstSeen)} />
                    <Row k="last seen" v={ago(selected.lastSeen)} />
                    <Row k="tags" v={selected.tags.join(', ')} />
                  </dl>
                  {selected.decoys.length > 1 && (
                    <p className="mt-3 rounded-lg border border-rose-400/20 bg-rose-400/[0.07] px-2.5 py-2 text-[11px] leading-relaxed text-rose-200">
                      Cross-decoy correlation: same source hit {selected.decoys.length} decoys — CORR-001 eligible.
                    </p>
                  )}
                </div>
              </Panel>

              <Panel title="Recent events" subtitle="this source only">
                <div className="divide-y divide-white/[0.05]">
                  {selectedEvents.map((e) => (
                    <div key={e.id} className="flex items-start gap-2 px-4 py-2">
                      <span className="mt-0.5 font-mono text-[10.5px] text-slate-600">{clockTime(e.ts)}</span>
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-[11.5px] text-slate-300">{e.message}</p>
                        <p className="text-[10px] text-slate-600">{decoyById(e.decoy).persona}</p>
                      </div>
                      <SeverityBadge severity={e.severity} />
                    </div>
                  ))}
                </div>
              </Panel>
            </>
          ) : (
            <Panel title="Attacker profile">
              <p className="px-4 py-12 text-center text-xs text-slate-500">Select an IP to see its score, history and decoys touched.</p>
            </Panel>
          )}
        </div>
      </div>
    </div>
  )
}

function Row({ k, v }: { k: string; v: string }) {
  return (
    <div className="flex items-baseline justify-between gap-3 border-b border-white/[0.04] pb-1">
      <dt className="text-[10.5px] uppercase tracking-wider text-slate-500">{k}</dt>
      <dd className="max-w-[190px] truncate text-right text-slate-200">{v}</dd>
    </div>
  )
}
