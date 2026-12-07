import { useMemo } from 'react'
import { Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { DECOYS, decoyById } from '../lib/types'
import type {
  Analysis,
  DecoyHealth,
  Detection,
  DeviceInventory,
  HourBucket,
  PipelineStage,
  RuleCatalog,
} from '../lib/types'
import { demoEvents, demoHealth, demoPipeline, hourlyBuckets } from '../lib/mock'
import { useApi } from '../lib/useApi'
import { Panel, SeverityBadge, StatusDot, Tag } from '../components/ui'

const EMPTY_RULES: RuleCatalog = {
  status: { source: '-', rules: 0, enabled: 0, evaluated: 0, hits: 0, error: null },
  rules: [],
}

const EMPTY_DEVICES: DeviceInventory = { subnet: '172.31.240.0/24', count: 0, devices: [] }

export default function Health() {
  const { data: health, live } = useApi<DecoyHealth[]>('/api/health/decoys', demoHealth(), { pollMs: 15000 })
  const { data: pipeline } = useApi<PipelineStage[]>('/api/health/pipeline', demoPipeline(), { pollMs: 15000 })
  const { data: series } = useApi<HourBucket[]>('/api/series', hourlyBuckets(demoEvents()), { pollMs: 30000 })
  const { data: detections } = useApi<Detection[]>('/api/detections?limit=8', [], { pollMs: 10000 })
  const { data: analysis } = useApi<Analysis[]>('/api/analysis?limit=50', [], { pollMs: 20000 })
  const { data: catalog } = useApi<RuleCatalog>('/api/rules', EMPTY_RULES, { pollMs: 30000 })
  const { data: inventory } = useApi<DeviceInventory>('/api/devices', EMPTY_DEVICES, { pollMs: 60000 })

  const verdictByIp = useMemo(() => {
    const map = new Map<string, Analysis>()
    for (const row of analysis) map.set(row.srcIp, row)
    return map
  }, [analysis])

  const ingest = useMemo(
    () => series.map((b) => ({ t: b.t, events: b.low + b.medium + b.high + b.critical })),
    [series],
  )

  const deviceRows = inventory.devices.length
    ? inventory.devices
    : DECOYS.map((d) => {
        const h = health.find((x) => x.id === d.id)
        return {
          decoy: d.id,
          hostname: h?.hostname ?? d.persona,
          deviceClass: d.device,
          vendor: h?.vendor ?? '-',
          model: h?.model ?? '-',
          firmware: h?.version ?? '-',
          mac: h?.mac ?? '—',
          macVendor: h?.vendor ?? '-',
          ip: h?.ip ?? '—',
          services: [],
          note: '',
        }
      })

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Health</h1>
          <p className="mt-0.5 text-xs text-slate-500">
            decoy processes, log freshness, rule engine and local-model triage
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Tag tone="emerald">network isolated</Tag>
          <Tag tone={catalog.status.rules ? 'default' : 'muted'}>{catalog.status.rules} rules</Tag>
          <Tag tone={live ? 'emerald' : 'muted'}>{live ? 'live telemetry' : 'demo values'}</Tag>
        </div>
      </header>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {DECOYS.map((d) => {
          const h = health.find((x) => x.id === d.id)
          const ok = h?.status === 'healthy'
          return (
            <div key={d.id} className="panel px-4 py-3.5">
              <div className="flex items-start justify-between">
                <div>
                  <div className="flex items-center gap-2">
                    <StatusDot status={h?.status ?? 'down'} />
                    <span className="text-[13px] font-medium text-slate-200">{d.name}</span>
                  </div>
                  <div className="mt-0.5 text-[10.5px] text-slate-500">
                    {h?.vendor && h?.model ? `${h.vendor} ${h.model}` : d.persona}
                  </div>
                </div>
                <span
                  className={`chip ${
                    ok
                      ? 'border-emerald-400/20 bg-emerald-400/10 text-emerald-300'
                      : 'border-amber-400/20 bg-amber-400/10 text-amber-300'
                  }`}
                >
                  {h?.status ?? 'unknown'}
                </span>
              </div>

              <dl className="mt-3 space-y-2 text-[11px]">
                <Metric k="events/min" v={String(h?.eventsPerMin ?? 0)} />
                <Metric
                  k="log lag"
                  v={`${h?.logLagS ?? 0}s`}
                  tone={(h?.logLagS ?? 0) > 10 ? 'text-amber-300' : 'text-slate-200'}
                />
                <Metric k="firmware" v={h?.version ?? '—'} />
                <Metric k="address" v={h?.ip ?? '—'} className="font-mono text-[10.5px]" />
              </dl>

              <div className="mt-3 space-y-2">
                <Bar
                  label="cpu"
                  pct={h?.cpuPct ?? 0}
                  tone={(h?.cpuPct ?? 0) > 70 ? 'bg-rose-400' : 'bg-emerald-400'}
                />
                <Bar
                  label="mem"
                  pct={Math.min(100, ((h?.memMb ?? 0) / 512) * 100)}
                  tone="bg-sky-400"
                  note={`${h?.memMb ?? 0} MB`}
                />
              </div>
            </div>
          )
        })}
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Panel
          title="Ingest rate — last 24 h"
          subtitle="normalized events per hour"
          className="xl:col-span-2"
          bodyClass="px-2 pb-3 pt-4"
        >
          <ResponsiveContainer width="100%" height={220}>
            <LineChart data={ingest} margin={{ top: 4, right: 12, left: -18, bottom: 0 }}>
              <XAxis
                dataKey="t"
                tick={{ stroke: '#334155', fontSize: 10 }}
                tickLine={false}
                axisLine={false}
                interval={3}
              />
              <YAxis tick={{ stroke: '#334155', fontSize: 10 }} tickLine={false} axisLine={false} width={40} />
              <Tooltip
                contentStyle={{
                  background: '#0b0f17',
                  border: '1px solid rgba(255,255,255,0.08)',
                  borderRadius: 10,
                  fontSize: 11,
                }}
                labelStyle={{ color: '#94a3b8' }}
              />
              <Line type="monotone" dataKey="events" stroke="#34d399" strokeWidth={1.8} dot={false} />
            </LineChart>
          </ResponsiveContainer>
        </Panel>

        <Panel title="Pipeline" subtitle="what is actually running">
          <div className="divide-y divide-white/[0.05]">
            {pipeline.map((p) => (
              <div key={p.name} className="flex items-center justify-between gap-3 px-4 py-2.5">
                <div className="flex items-center gap-2">
                  <StatusDot status={p.state} />
                  <span className="text-[12px] text-slate-200">{p.name}</span>
                </div>
                <span className="text-right text-[10.5px] text-slate-500">{p.detail}</span>
              </div>
            ))}
          </div>
          <p className="border-t border-white/[0.06] px-4 py-2.5 text-[10.5px] leading-relaxed text-slate-600">
            A stage reading <span className="font-mono">warn</span> is wired but not healthy — for the rule engine
            that means no rule file loaded, for the LLM that Ollama is unreachable.
          </p>
        </Panel>
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Panel
          title="Flagged activity"
          subtitle="rule hits, enriched with the local model verdict"
          className="xl:col-span-2"
          bodyClass="overflow-x-auto"
        >
          {detections.length === 0 ? (
            <p className="px-4 py-8 text-center text-[12px] text-slate-500">
              no rule has fired yet — attack the decoys and this fills in
            </p>
          ) : (
            <table className="w-full border-collapse text-left text-[12px]">
              <thead>
                <tr className="border-b border-white/[0.06] text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="px-4 py-2 font-medium">time</th>
                  <th className="px-4 py-2 font-medium">rule</th>
                  <th className="px-4 py-2 font-medium">source</th>
                  <th className="px-4 py-2 font-medium">severity</th>
                  <th className="px-4 py-2 font-medium">ai verdict</th>
                </tr>
              </thead>
              <tbody>
                {detections.map((d) => {
                  const ai = verdictByIp.get(d.srcIp)
                  return (
                    <tr key={d.id} className="trow">
                      <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-slate-500">
                        {new Date(d.ts).toLocaleTimeString('en-GB', { hour12: false })}
                      </td>
                      <td className="px-4 py-2.5">
                        <div className="text-slate-200">{d.ruleName}</div>
                        <div className="font-mono text-[10px] text-slate-600">
                          {d.ruleId} · {d.decoy}
                          {d.occurrences > 1 ? ` · x${d.occurrences}` : ''}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-slate-300">
                        {d.srcIp}
                      </td>
                      <td className="px-4 py-2.5">
                        <SeverityBadge severity={d.severity} />
                      </td>
                      <td className="px-4 py-2.5 text-[11px]">
                        {ai ? (
                          <span
                            className={
                              ai.verdict === 'malicious'
                                ? 'text-rose-300'
                                : ai.verdict === 'suspicious'
                                  ? 'text-amber-300'
                                  : 'text-emerald-300'
                            }
                          >
                            {ai.verdict} · {ai.confidence}%
                          </span>
                        ) : (
                          <span className="text-slate-600">pending</span>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
          <p className="border-t border-white/[0.06] px-4 py-2.5 text-[10.5px] text-slate-600">
            Rules run on the ingest path in{' '}
            <span className="font-mono">backend/rules/detections.yml</span>. The verdict column comes from the local
            Ollama model; it never blocks detection.
          </p>
        </Panel>

        <Panel title="Rule engine" subtitle="loaded catalog">
          <div className="grid grid-cols-2 gap-2 px-4 py-3">
            <Stat label="rules" value={String(catalog.status.rules)} />
            <Stat label="evaluated" value={String(catalog.status.evaluated)} />
            <Stat label="hits" value={String(catalog.status.hits)} />
            <Stat label="errors" value={catalog.status.error ? '1' : '0'} />
          </div>
          <div className="max-h-64 divide-y divide-white/[0.05] overflow-y-auto border-t border-white/[0.06]">
            {catalog.rules.slice(0, 12).map((r) => (
              <div key={r.id} className="flex items-center justify-between gap-2 px-4 py-2">
                <div className="min-w-0">
                  <div className="truncate text-[11.5px] text-slate-300">{r.name}</div>
                  <div className="font-mono text-[10px] text-slate-600">
                    {r.id}
                    {r.threshold ? ` · ${r.threshold.count}/${r.threshold.windowS}s` : ''}
                  </div>
                </div>
                <Tag tone={r.severity === 'critical' ? 'rose' : r.severity === 'high' ? 'amber' : 'muted'}>
                  {r.hits}
                </Tag>
              </div>
            ))}
            {catalog.rules.length === 0 && (
              <p className="px-4 py-6 text-center text-[11px] text-slate-600">rule catalog unavailable</p>
            )}
          </div>
        </Panel>
      </div>

      <Panel
        title="Deception inventory"
        subtitle={`what recon sees on ${inventory.subnet}`}
        bodyClass="overflow-x-auto"
      >
        <table className="w-full border-collapse text-left text-[12px]">
          <thead>
            <tr className="border-b border-white/[0.06] text-[10px] uppercase tracking-wider text-slate-500">
              <th className="px-4 py-2 font-medium">decoy</th>
              <th className="px-4 py-2 font-medium">hostname</th>
              <th className="px-4 py-2 font-medium">device</th>
              <th className="px-4 py-2 font-medium">ip</th>
              <th className="px-4 py-2 font-medium">mac (vendor oui)</th>
            </tr>
          </thead>
          <tbody>
            {deviceRows.map((d) => (
              <tr key={d.decoy} className="trow">
                <td className="whitespace-nowrap px-4 py-2.5">
                  <span className="inline-flex items-center gap-2 text-slate-200">
                    <span className="status-dot" style={{ background: decoyById(d.decoy).accent }} />
                    {decoyById(d.decoy).name}
                  </span>
                </td>
                <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11.5px] text-slate-300">
                  {d.hostname}
                </td>
                <td className="px-4 py-2.5 text-slate-400">
                  {d.vendor === '-' ? d.deviceClass : `${d.vendor} ${d.model}`}
                </td>
                <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-slate-400">{d.ip}</td>
                <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-slate-500">
                  {d.mac}
                  {d.macVendor && d.macVendor !== '-' ? (
                    <span className="ml-2 text-slate-600">{d.macVendor}</span>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </div>
  )
}

function Metric({
  k,
  v,
  tone = 'text-slate-200',
  className = '',
}: {
  k: string
  v: string
  tone?: string
  className?: string
}) {
  return (
    <div className="flex items-baseline justify-between border-b border-white/[0.04] pb-1">
      <dt className="text-[10px] uppercase tracking-wider text-slate-500">{k}</dt>
      <dd className={`font-mono text-[11.5px] ${tone} ${className}`}>{v}</dd>
    </div>
  )
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-2.5 py-2">
      <div className="text-[9.5px] uppercase tracking-wider text-slate-500">{label}</div>
      <div className="font-mono text-[15px] text-slate-200">{value}</div>
    </div>
  )
}

function Bar({ label, pct, tone, note }: { label: string; pct: number; tone: string; note?: string }) {
  return (
    <div>
      <div className="mb-1 flex justify-between text-[10px] text-slate-500">
        <span className="uppercase tracking-wider">{label}</span>
        <span className="font-mono">{note ?? `${Math.round(pct)}%`}</span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
        <div className={`h-full rounded-full ${tone}`} style={{ width: `${Math.max(2, Math.min(100, pct))}%` }} />
      </div>
    </div>
  )
}
