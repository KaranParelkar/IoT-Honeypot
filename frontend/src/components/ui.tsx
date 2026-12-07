import type { ReactNode } from 'react'
import type { Severity } from '../lib/types'
import { severityClass } from '../lib/format'

export function Panel({
  title,
  subtitle,
  action,
  children,
  className = '',
  bodyClass = '',
}: {
  title?: string
  subtitle?: string
  action?: ReactNode
  children: ReactNode
  className?: string
  bodyClass?: string
}) {
  return (
    <section className={`panel ${className}`}>
      {(title || action) && (
        <header className="flex items-start justify-between gap-3 border-b border-white/[0.06] px-4 py-3">
          <div>
            {title && <h2 className="text-[13px] font-semibold tracking-wide text-slate-200">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-[11px] text-slate-500">{subtitle}</p>}
          </div>
          {action}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  )
}

export function StatCard({
  label,
  value,
  sub,
  icon,
  accent = 'text-slate-200',
}: {
  label: string
  value: string
  sub?: string
  icon: ReactNode
  accent?: string
}) {
  return (
    <div className="panel panel-hover px-4 py-3.5 transition">
      <div className="flex items-start justify-between">
        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-500">{label}</span>
        <span className="text-slate-600">{icon}</span>
      </div>
      <div className={`mt-2 font-mono text-2xl font-semibold tabular-nums ${accent}`}>{value}</div>
      {sub && <div className="mt-1 text-[11px] text-slate-500">{sub}</div>}
    </div>
  )
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`chip ${severityClass[severity]} font-medium uppercase tracking-wide`}>
      {severity === 'critical' ? 'crit' : severity}
    </span>
  )
}

export function Tag({ children, tone = 'default' }: { children: ReactNode; tone?: 'default' | 'emerald' | 'amber' | 'rose' | 'muted' }) {
  const tones = {
    default: 'text-slate-300 border-white/10 bg-white/[0.04]',
    emerald: 'text-emerald-300 border-emerald-400/20 bg-emerald-400/10',
    amber: 'text-amber-300 border-amber-400/20 bg-amber-400/10',
    rose: 'text-rose-300 border-rose-400/20 bg-rose-400/10',
    muted: 'text-slate-500 border-white/[0.06] bg-transparent',
  }
  return <span className={`chip ${tones[tone]}`}>{children}</span>
}

export function StatusDot({ status }: { status: 'healthy' | 'degraded' | 'down' | 'ok' | 'idle' | 'warn' }) {
  const color =
    status === 'healthy' || status === 'ok'
      ? 'bg-emerald-400'
      : status === 'degraded' || status === 'warn'
        ? 'bg-amber-400'
        : status === 'idle'
          ? 'bg-slate-500'
          : 'bg-rose-400'
  return <span className={`status-dot ${color}`} />
}

export function Meter({ pct, tone = 'emerald' }: { pct: number; tone?: 'emerald' | 'sky' | 'amber' | 'rose' }) {
  const colors = {
    emerald: 'bg-emerald-400',
    sky: 'bg-sky-400',
    amber: 'bg-amber-400',
    rose: 'bg-rose-400',
  }
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
      <div className={`h-full rounded-full ${colors[tone]}`} style={{ width: `${Math.max(2, Math.min(100, pct))}%` }} />
    </div>
  )
}

export function EmptyState({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 px-6 py-12 text-center">
      <p className="text-sm text-slate-400">{title}</p>
      {hint && <p className="text-[11px] text-slate-600">{hint}</p>}
    </div>
  )
}
