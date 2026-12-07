import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { ChevronLeft, ChevronRight, Pause, Play, RotateCcw } from 'lucide-react'
import type { ReplaySession } from '../lib/types'
import { decoyById } from '../lib/types'
import { demoSessions } from '../lib/mock'
import { useApi } from '../lib/useApi'
import { Panel, Tag } from '../components/ui'
import { ago, clockTime, duration } from '../lib/format'

export default function Replay() {
  const { data: liveSessions, live } = useApi<ReplaySession[]>('/api/sessions?limit=50', demoSessions(), {
    pollMs: 20000,
  })
  const sessions = liveSessions.length ? liveSessions : demoSessions()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [step, setStep] = useState(0)
  const [playing, setPlaying] = useState(false)

  // Derived, not initialised once: the page first renders with the demo fallback
  // and then swaps in live sessions, so a stored id can point at nothing.
  // Default to a session that actually has a transcript - the newest event is
  // often just a port-scanner connection with no commands to replay.
  const sessionId =
    selectedId && sessions.some((s) => s.id === selectedId)
      ? selectedId
      : (sessions.find((s) => s.commands.length > 0) ?? sessions[0]).id

  const session = sessions.find((s) => s.id === sessionId) ?? sessions[0]
  const total = session.commands.length

  useEffect(() => {
    setStep(0)
    setPlaying(false)
  }, [sessionId])

  useEffect(() => {
    if (!playing) return
    const t = window.setTimeout(() => setStep((s) => Math.min(total, s + 1)), 900)
    return () => window.clearTimeout(t)
  }, [playing, step, total])

  useEffect(() => {
    if (playing && step >= total) setPlaying(false)
  }, [playing, step, total])

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Session replay</h1>
          <p className="mt-0.5 text-xs text-slate-500">
            Cowrie shell sessions reconstructed from the JSON log — read-only, nothing is re-executed
          </p>
        </div>
        <span className="chip border-white/10 text-slate-400">
          {sessions.length} sessions{live ? '' : ' (demo)'}
        </span>
      </header>

      <div className="grid gap-4 xl:grid-cols-[300px_1fr]">
        <Panel title="Sessions" subtitle="newest first" bodyClass="divide-y divide-white/[0.05]">
          {sessions.map((s) => {
            const active = s.id === sessionId
            const d = decoyById(s.decoy)
            return (
              <button
                key={s.id}
                onClick={() => setSelectedId(s.id)}
                className={`block w-full px-4 py-2.5 text-left transition ${active ? 'bg-emerald-400/[0.07]' : 'hover:bg-white/[0.03]'}`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 text-[11px] text-slate-300">
                    <span className="status-dot" style={{ background: d.accent }} />
                    {d.persona}
                  </span>
                  <span className="text-[10px] text-slate-500">{ago(s.start)}</span>
                </div>
                <div className="mt-1 font-mono text-[12px] text-slate-200">{s.srcIp}</div>
                <div className="mt-0.5 text-[10.5px] text-slate-500">
                  {s.commands.length} commands · {duration(s.durationS)}
                </div>
              </button>
            )
          })}
        </Panel>

        <div className="space-y-4">
          <Panel
            title={`${session.srcIp} → ${decoyById(session.decoy).persona}`}
            subtitle={`${clockTime(session.start)} · ${duration(session.durationS)} · ${session.commands.length} commands`}
            action={
              <div className="flex items-center gap-1">
                <IconBtn onClick={() => setStep((s) => Math.max(0, s - 1))} disabled={step === 0} label="previous">
                  <ChevronLeft className="h-3.5 w-3.5" />
                </IconBtn>
                <IconBtn onClick={() => setPlaying((p) => !p)} label={playing ? 'pause' : 'play'}>
                  {playing ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                </IconBtn>
                <IconBtn onClick={() => setStep((s) => Math.min(total, s + 1))} disabled={step >= total} label="next">
                  <ChevronRight className="h-3.5 w-3.5" />
                </IconBtn>
                <IconBtn
                  onClick={() => {
                    setStep(0)
                    setPlaying(false)
                  }}
                  label="reset"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                </IconBtn>
              </div>
            }
            bodyClass="p-0"
          >
            <div className="min-h-[340px] rounded-b-[14px] bg-[#05070b] px-4 py-3 font-mono text-[12px] leading-relaxed">
              <div className="mb-2 text-[10.5px] text-slate-600">
                {decoyById(session.decoy).persona} \
                {session.decoy === 'cowrie' ? 'telnet/ssh honeypot' : session.decoy} · logged {ago(session.start)}
              </div>

              {session.commands.slice(0, step).map((c, i) => (
                <div key={i} className="mb-1.5">
                  <div className="text-emerald-400">
                    <span className="text-slate-600">{clockTime(c.ts)} </span>
                    <span className="text-sky-400">root@{decoyById(session.decoy).persona}</span>
                    <span className="text-slate-500">:~# </span>
                    {c.input}
                  </div>
                  {c.output && <pre className="whitespace-pre-wrap text-slate-400">{c.output}</pre>}
                </div>
              ))}

              {step < total ? (
                <div className="text-emerald-400">
                  <span className="text-slate-600">·····  </span>
                  <span className="text-sky-400">root@{decoyById(session.decoy).persona}</span>
                  <span className="text-slate-500">:~# </span>
                  <span className="caret" />
                </div>
              ) : (
                <div className="text-[11px] text-slate-600">
                  — session closed ({duration(session.durationS)}), {total} commands recorded —
                </div>
              )}
            </div>
          </Panel>

          <div className="flex flex-wrap items-center justify-between gap-3 px-1">
            <div className="flex items-center gap-2">
              <Tag tone="muted">
                step {step}/{total}
              </Tag>
              <Tag tone={step >= total ? 'emerald' : 'default'}>{step >= total ? 'complete' : 'in progress'}</Tag>
            </div>
            <input
              type="range"
              min={0}
              max={total}
              value={step}
              onChange={(e) => {
                setPlaying(false)
                setStep(Number(e.target.value))
              }}
              className="h-1 w-full max-w-[320px] cursor-pointer"
            />
          </div>
        </div>
      </div>
    </div>
  )
}

function IconBtn({
  children,
  onClick,
  disabled,
  label,
}: {
  children: ReactNode
  onClick: () => void
  disabled?: boolean
  label: string
}) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      aria-label={label}
      title={label}
      className="rounded-md border border-white/[0.08] p-1.5 text-slate-300 hover:bg-white/[0.05] disabled:opacity-30"
    >
      {children}
    </button>
  )
}
