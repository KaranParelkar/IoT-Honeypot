import { useMemo, useState } from 'react'
import { Pause, Play, Trash2, Search } from 'lucide-react'
import { DECOYS, decoyById } from '../lib/types'
import type { AttackEvent, DecoyId, Severity } from '../lib/types'
import { useLiveEvents } from '../lib/useLiveEvents'
import { Panel, SeverityBadge, Tag } from '../components/ui'
import { clockTime, severityRank } from '../lib/format'

const SEVERITIES: Severity[] = ['low', 'medium', 'high', 'critical']

export default function LiveFeed() {
  const { events, state, paused, setPaused, clear } = useLiveEvents(250)
  const [query, setQuery] = useState('')
  const [minSev, setMinSev] = useState<Severity | 'all'>('all')
  const [decoyFilter, setDecoyFilter] = useState<DecoyId | 'all'>('all')
  const [selected, setSelected] = useState<AttackEvent | null>(null)

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return events.filter((e) => {
      if (decoyFilter !== 'all' && e.decoy !== decoyFilter) return false
      if (minSev !== 'all' && severityRank[e.severity] < severityRank[minSev]) return false
      if (!q) return true
      return (
        e.srcIp.includes(q) ||
        e.message.toLowerCase().includes(q) ||
        e.type.toLowerCase().includes(q) ||
        (e.username ?? '').toLowerCase().includes(q)
      )
    })
  }, [events, query, minSev, decoyFilter])

  const rate = useMemo(() => {
    const cutoff = Date.now() - 60_000
    return events.filter((e) => new Date(e.ts).getTime() >= cutoff).length
  }, [events])

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Live feed</h1>
          <p className="mt-0.5 text-xs text-slate-500">
            {state === 'live' ? 'streaming from /ws/events' : 'synthetic stream — WebSocket not built (Phase 4)'}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className={`chip ${paused ? 'border-amber-400/25 bg-amber-400/10 text-amber-300' : 'border-emerald-400/25 bg-emerald-400/10 text-emerald-300'}`}>
            {paused ? 'paused' : 'streaming'}
          </span>
          <span className="chip border-white/10 text-slate-400">{rate}/min</span>
          <span className="chip border-white/10 text-slate-400">{events.length} buffered</span>
        </div>
      </header>

      <div className="panel flex flex-wrap items-center gap-2 px-3 py-2.5">
        <div className="relative min-w-[180px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="source IP, username, event type…"
            className="w-full rounded-lg border border-white/[0.07] bg-black/20 py-1.5 pl-8 pr-3 text-[12.5px] text-slate-200 placeholder:text-slate-600 focus:border-emerald-400/40 focus:outline-none"
          />
        </div>

        <div className="flex items-center gap-1 rounded-lg border border-white/[0.07] p-0.5">
          <button
            onClick={() => setMinSev('all')}
            className={`rounded-md px-2 py-1 text-[11px] ${minSev === 'all' ? 'bg-white/10 text-slate-100' : 'text-slate-500 hover:text-slate-300'}`}
          >
            all
          </button>
          {SEVERITIES.map((s) => (
            <button
              key={s}
              onClick={() => setMinSev(s)}
              className={`rounded-md px-2 py-1 text-[11px] capitalize ${minSev === s ? 'bg-white/10 text-slate-100' : 'text-slate-500 hover:text-slate-300'}`}
            >
              {s}+
            </button>
          ))}
        </div>

        <select
          value={decoyFilter}
          onChange={(e) => setDecoyFilter(e.target.value as DecoyId | 'all')}
          className="rounded-lg border border-white/[0.07] bg-black/20 px-2 py-1.5 text-[11.5px] text-slate-300 focus:border-emerald-400/40 focus:outline-none"
        >
          <option value="all">all decoys</option>
          {DECOYS.map((d) => (
            <option key={d.id} value={d.id}>
              {d.name}
            </option>
          ))}
        </select>

        <button
          onClick={() => setPaused((p) => !p)}
          className="flex items-center gap-1.5 rounded-lg border border-white/[0.07] px-2.5 py-1.5 text-[11.5px] text-slate-300 hover:bg-white/[0.04]"
        >
          {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
          {paused ? 'resume' : 'pause'}
        </button>
        <button
          onClick={clear}
          className="flex items-center gap-1.5 rounded-lg border border-white/[0.07] px-2.5 py-1.5 text-[11.5px] text-slate-400 hover:bg-white/[0.04]"
        >
          <Trash2 className="h-3.5 w-3.5" />
          clear
        </button>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_320px]">
        <Panel bodyClass="overflow-hidden" title={`${filtered.length} events`} subtitle="newest first">
          <div className="max-h-[calc(100vh-290px)] overflow-y-auto">
            <table className="w-full border-collapse text-left">
              <thead className="sticky top-0 z-[1] bg-[#0b0f17]">
                <tr className="text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="px-3 py-2 font-medium">time</th>
                  <th className="px-3 py-2 font-medium">source</th>
                  <th className="px-3 py-2 font-medium">decoy</th>
                  <th className="px-3 py-2 font-medium">event</th>
                  <th className="px-3 py-2 font-medium">sev</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((e, i) => (
                  <tr
                    key={e.id}
                    onClick={() => setSelected(e)}
                    className={`trow cursor-pointer text-[12px] ${i === 0 && !paused ? 'row-enter' : ''}`}
                  >
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-slate-500">{clockTime(e.ts)}</td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11.5px] text-slate-300">{e.srcIp}</td>
                    <td className="whitespace-nowrap px-3 py-2 text-slate-400">
                      <span className="inline-flex items-center gap-1.5">
                        <span className="status-dot" style={{ background: decoyById(e.decoy).accent }} />
                        {decoyById(e.decoy).persona}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <div className="text-slate-200">{e.message}</div>
                      <div className="font-mono text-[10.5px] text-slate-600">
                        {e.type} · {e.proto}/{e.dstPort}
                      </div>
                    </td>
                    <td className="px-3 py-2">
                      <SeverityBadge severity={e.severity} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {filtered.length === 0 && <p className="px-4 py-10 text-center text-xs text-slate-500">No events match these filters.</p>}
          </div>
        </Panel>

        <div className="space-y-4">
          <Panel title="Event detail" subtitle="raw fields from the decoy log">
            {selected ? (
              <div className="space-y-2 px-4 py-3">
                <Field k="event" v={selected.type} />
                <Field k="time" v={new Date(selected.ts).toISOString()} />
                <Field k="source" v={`${selected.srcIp}:${selected.srcPort}`} mono />
                <Field k="destination" v={`${decoyById(selected.decoy).persona}:${selected.dstPort}/${selected.proto}`} mono />
                <Field k="service" v={selected.service} />
                <Field k="severity" v={`${selected.severity} · score ${selected.score}`} />
                <Field k="country" v={selected.country} />
                {selected.username && <Field k="username" v={selected.username} mono />}
                {selected.password && <Field k="password" v={selected.password} mono tone="rose" />}
                {selected.command && <Field k="command" v={selected.command} mono />}
                <div className="pt-1">
                  <Tag tone="muted">decoy log line → normalized event</Tag>
                </div>
              </div>
            ) : (
              <p className="px-4 py-10 text-center text-xs text-slate-500">Select a row to inspect its fields.</p>
            )}
          </Panel>
        </div>
      </div>
    </div>
  )
}

function Field({ k, v, mono, tone }: { k: string; v: string; mono?: boolean; tone?: 'rose' }) {
  return (
    <div className="flex items-baseline justify-between gap-3 border-b border-white/[0.04] pb-1.5">
      <span className="text-[10.5px] uppercase tracking-wider text-slate-500">{k}</span>
      <span className={`max-w-[190px] break-all text-right text-[11.5px] ${mono ? 'font-mono' : ''} ${tone === 'rose' ? 'text-rose-300' : 'text-slate-200'}`}>
        {v}
      </span>
    </div>
  )
}
