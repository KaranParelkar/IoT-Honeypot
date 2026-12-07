import { useEffect, useRef, useState } from 'react'

export interface ApiOptions {
  /** Re-fetch interval in ms. Omit for a one-shot read. */
  pollMs?: number
}

/**
 * Reads a backend endpoint and falls back to demo data when the API is absent
 * or unreachable. `live` is the honest signal the UI shows: false means what
 * you see is synthetic.
 */
export function useApi<T>(path: string, fallback: T, options: ApiOptions = {}) {
  const { pollMs } = options
  const [data, setData] = useState<T>(fallback)
  const [live, setLive] = useState(false)
  const fallbackRef = useRef(fallback)
  fallbackRef.current = fallback

  useEffect(() => {
    let cancelled = false
    let timer: number | undefined

    const load = () => {
      const ctrl = new AbortController()
      const abortTimer = window.setTimeout(() => ctrl.abort(), 4000)
      fetch(path, { signal: ctrl.signal, headers: { accept: 'application/json' } })
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
        .then((json: T) => {
          if (cancelled) return
          setData(json)
          setLive(true)
        })
        .catch(() => {
          /* backend absent — keep the last good data or the fallback */
        })
        .finally(() => {
          window.clearTimeout(abortTimer)
          if (!cancelled && pollMs) timer = window.setTimeout(load, pollMs)
        })
    }

    load()

    return () => {
      cancelled = true
      if (timer) window.clearTimeout(timer)
    }
  }, [path, pollMs])

  return { data, live }
}
