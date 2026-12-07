import { useCallback, useEffect, useRef, useState } from 'react'
import type { AttackEvent } from './types'
import { nextLiveEvent } from './mock'

export type StreamState = 'connecting' | 'live' | 'demo'

const RECONNECT_MS = 5000

/**
 * Live event stream from /ws/events (same origin, so it works whether the
 * dashboard is served by Vite or by the API container).
 *
 * Falls back to synthetic events when the backend is not reachable, and keeps
 * retrying in the background: restart the API and the feed goes live again
 * without a page reload.
 */
export function useLiveEvents(limit = 250) {
  const [events, setEvents] = useState<AttackEvent[]>([])
  const [paused, setPaused] = useState(false)
  const [state, setState] = useState<StreamState>('connecting')
  const pausedRef = useRef(paused)
  pausedRef.current = paused

  const clear = useCallback(() => setEvents([]), [])

  useEffect(() => {
    const explicit = import.meta.env.VITE_WS_URL as string | undefined
    const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws'
    const wsUrl = explicit || `${scheme}://${window.location.host}/ws/events`

    let stopped = false
    let socket: WebSocket | null = null
    let demoTimer: number | undefined
    let retryTimer: number | undefined

    const startDemo = () => {
      if (stopped || demoTimer) return
      setState('demo')
      setEvents((prev) =>
        prev.length
          ? prev
          : Array.from({ length: 24 }, () => nextLiveEvent()).sort((a, b) => (a.ts < b.ts ? 1 : -1)),
      )
      demoTimer = window.setInterval(() => {
        if (pausedRef.current) return
        setEvents((prev) => [nextLiveEvent(), ...prev].slice(0, limit))
      }, 4000)
    }

    const stopDemo = () => {
      if (demoTimer) window.clearInterval(demoTimer)
      demoTimer = undefined
    }

    const connect = () => {
      if (stopped) return
      try {
        socket = new WebSocket(wsUrl)
      } catch {
        startDemo()
        retryTimer = window.setTimeout(connect, RECONNECT_MS)
        return
      }

      socket.onopen = () => {
        stopDemo()
        setState('live')
        // Drop demo rows so the feed is only real traffic once connected.
        setEvents((prev) => prev.filter((e) => !e.id.startsWith('demo-')))
      }
      socket.onmessage = (msg) => {
        if (pausedRef.current) return
        try {
          const parsed = JSON.parse(msg.data as string) as AttackEvent
          if (!parsed || !parsed.id) return
          setEvents((prev) => (prev.some((e) => e.id === parsed.id) ? prev : [parsed, ...prev].slice(0, limit)))
        } catch {
          /* ignore malformed frame */
        }
      }
      socket.onerror = () => socket?.close()
      socket.onclose = () => {
        if (stopped) return
        startDemo()
        retryTimer = window.setTimeout(connect, RECONNECT_MS)
      }
    }

    connect()

    return () => {
      stopped = true
      stopDemo()
      if (retryTimer) window.clearTimeout(retryTimer)
      socket?.close()
    }
  }, [limit])

  return { events, state, paused, setPaused, clear }
}
