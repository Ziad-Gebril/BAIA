import { useEffect, useRef, useState } from 'react'

export function usePolling<T>(load: (signal: AbortSignal) => Promise<T>, key: string) {
  const loadRef = useRef(load)
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const [refreshKey, setRefreshKey] = useState(0)
  useEffect(() => { loadRef.current = load }, [load])
  useEffect(() => {
    let active = true
    let timer = 0
    let controller = new AbortController()
    const run = async () => {
      controller = new AbortController()
      try {
        const result = await loadRef.current(controller.signal)
        if (!active) return
        setData(result)
        setError('')
        setUpdatedAt(new Date())
      } catch (caught) {
        if (!active || (caught instanceof DOMException && caught.name === 'AbortError')) return
        setError(caught instanceof Error ? caught.message : 'Unable to load dashboard data.')
      } finally {
        if (active) {
          setLoading(false)
          timer = window.setTimeout(run, 15_000)
        }
      }
    }
    setLoading((current) => data === null || current)
    void run()
    return () => { active = false; window.clearTimeout(timer); controller.abort() }
  }, [key, refreshKey])
  return { data, error, loading, updatedAt, refresh: () => setRefreshKey((value) => value + 1) }
}
