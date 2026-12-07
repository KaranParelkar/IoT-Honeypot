import { useMemo, useState } from 'react'
import { Download, Search } from 'lucide-react'
import type { Ioc, IocType } from '../lib/types'
import { decoyById } from '../lib/types'
import { demoIocs } from '../lib/mock'
import { useApi } from '../lib/useApi'
import { Panel, Tag } from '../components/ui'
import { ago, dateTime, num } from '../lib/format'

const TYPES: Array<IocType | 'all'> = ['all', 'ip', 'domain', 'url', 'sha256']

const pattern = (ioc: Ioc): string => {
  switch (ioc.type) {
    case 'ip':
      return `[ipv4-addr:value = '${ioc.value}']`
    case 'domain':
      return `[domain-name:value = '${ioc.value}']`
    case 'url':
      return `[url:value = '${ioc.value}']`
    case 'sha256':
      return `[file:hashes.'SHA-256' = '${ioc.value}']`
  }
}

export default function Iocs() {
  const { data: iocs, live } = useApi<Ioc[]>('/api/iocs', demoIocs())
  const [type, setType] = useState<IocType | 'all'>('all')
  const [query, setQuery] = useState('')
  const [onlyPending, setOnlyPending] = useState(false)
  const [selected, setSelected] = useState<Set<string>>(new Set())

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase()
    return iocs.filter((i) => {
      if (type !== 'all' && i.type !== type) return false
      if (onlyPending && i.exported) return false
      if (!q) return true
      return i.value.toLowerCase().includes(q) || i.tags.some((t) => t.includes(q))
    })
  }, [iocs, type, query, onlyPending])

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })

  const exportStix = () => {
    const chosen = rows.filter((r) => selected.size === 0 || selected.has(r.id))
    const now = new Date().toISOString()
    const bundle = {
      type: 'bundle',
      id: `bundle--${crypto.randomUUID()}`,
      spec_version: '2.1',
      objects: chosen.map((ioc) => ({
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--${crypto.randomUUID()}`,
        created: now,
        modified: now,
        name: `${ioc.type} from ${ioc.source}`,
        description: `Observed on the IoT honeypot (${ioc.source}). Defensive IOC, confidence ${ioc.confidence}.`,
        indicator_types: ['malicious-activity'],
        pattern: pattern(ioc),
        pattern_type: 'stix',
        valid_from: ioc.firstSeen,
        confidence: ioc.confidence,
        labels: ioc.tags,
      })),
    }
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `iocs-${chosen.length}-stix21.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Indicators of compromise</h1>
          <p className="mt-0.5 text-xs text-slate-500">
            hashes and URLs only — captured files are never executed, never re-uploaded
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="chip border-white/10 text-slate-400">{num(rows.length)} shown</span>
          <button
            onClick={exportStix}
            disabled={rows.length === 0}
            className="flex items-center gap-1.5 rounded-lg border border-emerald-400/25 bg-emerald-400/10 px-2.5 py-1.5 text-[11.5px] font-medium text-emerald-300 hover:bg-emerald-400/15 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Download className="h-3.5 w-3.5" />
            export STIX 2.1
          </button>
        </div>
      </header>

      <div className="panel flex flex-wrap items-center gap-2 px-3 py-2.5">
        <div className="relative min-w-[200px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="indicator value or tag…"
            className="w-full rounded-lg border border-white/[0.07] bg-black/20 py-1.5 pl-8 pr-3 text-[12.5px] text-slate-200 placeholder:text-slate-600 focus:border-emerald-400/40 focus:outline-none"
          />
        </div>
        <div className="flex items-center gap-1 rounded-lg border border-white/[0.07] p-0.5">
          {TYPES.map((t) => (
            <button
              key={t}
              onClick={() => setType(t)}
              className={`rounded-md px-2 py-1 text-[11px] ${type === t ? 'bg-white/10 text-slate-100' : 'text-slate-500 hover:text-slate-300'}`}
            >
              {t}
            </button>
          ))}
        </div>
        <label className="flex cursor-pointer items-center gap-2 text-[11.5px] text-slate-400">
          <input
            type="checkbox"
            checked={onlyPending}
            onChange={(e) => setOnlyPending(e.target.checked)}
            className="h-3.5 w-3.5 accent-emerald-400"
          />
          not yet shared
        </label>
      </div>

      <Panel bodyClass="overflow-hidden" title="Indicator table" subtitle={live ? 'from /api/iocs' : 'synthetic examples (Phase 3 not built)'}>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="border-b border-white/[0.06] text-[10px] uppercase tracking-wider text-slate-500">
                <th className="w-8 px-3 py-2" />
                <th className="px-3 py-2 font-medium">type</th>
                <th className="px-3 py-2 font-medium">value</th>
                <th className="px-3 py-2 font-medium">confidence</th>
                <th className="px-3 py-2 font-medium">source</th>
                <th className="px-3 py-2 font-medium">first seen</th>
                <th className="px-3 py-2 font-medium">shared</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((ioc) => (
                <tr key={ioc.id} className="trow text-[12px]">
                  <td className="px-3 py-2.5">
                    <input
                      type="checkbox"
                      checked={selected.has(ioc.id)}
                      onChange={() => toggle(ioc.id)}
                      className="h-3.5 w-3.5 accent-emerald-400"
                    />
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5">
                    <Tag tone="muted">{ioc.type}</Tag>
                  </td>
                  <td className="max-w-[380px] px-3 py-2.5">
                    <div className="truncate font-mono text-[11.5px] text-slate-200" title={ioc.value}>
                      {ioc.value}
                    </div>
                    <div className="mt-0.5 flex flex-wrap gap-1">
                      {ioc.tags.map((t) => (
                        <Tag key={t} tone="muted">
                          {t}
                        </Tag>
                      ))}
                    </div>
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="flex items-center gap-2">
                      <div className="h-1 w-16 overflow-hidden rounded-full bg-white/[0.06]">
                        <div
                          className={`h-full rounded-full ${ioc.confidence >= 90 ? 'bg-rose-400' : ioc.confidence >= 70 ? 'bg-amber-400' : 'bg-sky-400'}`}
                          style={{ width: `${ioc.confidence}%` }}
                        />
                      </div>
                      <span className="font-mono text-[11px] text-slate-400">{ioc.confidence}</span>
                    </div>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 text-[11px] text-slate-400">
                    {ioc.source === 'correlation' ? 'correlation' : decoyById(ioc.source).name}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 text-[11px] text-slate-500" title={dateTime(ioc.firstSeen)}>
                    {ago(ioc.firstSeen)}
                  </td>
                  <td className="px-3 py-2.5">
                    {ioc.exported ? <Tag tone="emerald">STIX sent</Tag> : <Tag tone="muted">pending</Tag>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {rows.length === 0 && <p className="px-4 py-10 text-center text-xs text-slate-500">No indicators match these filters.</p>}
      </Panel>

      <p className="px-1 text-[11px] leading-relaxed text-slate-600">
        Export builds the bundle in the browser from the rows above (selected rows, or all filtered when nothing is selected).
        Phase 6 replaces this with the server-side exporter that pushes to Percept XDR and records delivery receipts.
      </p>
    </div>
  )
}
