import { isMessageKey, t, type MessageKey } from './i18n'

import { computed, onScopeDispose, provide, inject, ref, shallowReactive, watch, type InjectionKey } from 'vue'

import { ApiError, type Job, type PanelApi } from './api/panel'
import { validJobId } from './validation'

export type TerminalStatus = Job['status']
export type TerminalSnapshot = {
  status: TerminalStatus
  startedAt: string
  finishedAt?: string | null
  phase?: 'download' | 'activate'
  failure?: string
  summary?: string
  reload?: boolean
  job?: Job
}
export type UpdateLoader = (id: string, signal: AbortSignal) => Promise<TerminalSnapshot>
type Source = 'job' | 'update' | 'local'
export type JobTitle = string | { key: MessageKey; name?: string }

function isJobTitle(value: unknown): value is JobTitle {
  return typeof value === 'string' || (
    value !== null && typeof value === 'object' && 'key' in value && isMessageKey(value.key)
    && (!('name' in value) || typeof value.name === 'string')
  )
}

type Entry = {
  id: string
  source: Source
  title: JobTitle
  href: string
  startedAt: string
}
export type TerminalEntry = Entry & {
  snapshot?: TerminalSnapshot
  error?: string
  unavailable?: boolean
  updatePhases?: { phase: NonNullable<TerminalSnapshot['phase']>; at: string }[]
  localSite?: string
  retryAction?: () => void
}

export function terminalPending(snapshot?: TerminalSnapshot) {
  return !snapshot || snapshot.status === 'queued' || snapshot.status === 'running'
}

function createTerminalJobs(loadJob: PanelApi['job'], loadUpdate?: UpdateLoader) {
  const entries = shallowReactive(new Map<string, TerminalEntry>())
  const active = ref('')
  const selected = computed(() => entries.get(active.value))
  const pollers = new Map<string, AbortController>()
  let storageKey: string | undefined
  let localId = 0

  function persist() {
    if (!storageKey) return
    const jobs = [...entries.values()].filter(({ source }) => source !== 'local').slice(-20)
      .map(({ id, source, title, href, startedAt }) => ({ id, source, title, href, startedAt }))
    try {
      globalThis.sessionStorage?.setItem(storageKey, JSON.stringify(jobs))
    } catch { /* Tracking still works while the panel is open. */ }
  }

  function keyFor(source: Source, id: string) {
    return `${source}:${id}`
  }

  function change(entry: TerminalEntry, patch: Partial<TerminalEntry>) {
    const key = keyFor(entry.source, entry.id)
    const current = entries.get(key)
    if (current) entries.set(key, { ...current, ...patch })
  }

  function stop() {
    for (const controller of pollers.values()) controller.abort()
    pollers.clear()
  }

  function poll(key: string) {
    const entry = entries.get(key)
    if (!entry || entry.source === 'local' || !terminalPending(entry.snapshot) || pollers.has(key)
      || entry.unavailable || globalThis.document?.hidden) return
    if (entry.source === 'update' && !loadUpdate) return

    const controller = new globalThis.AbortController()
    const { signal } = controller
    pollers.set(key, controller)
    let timer: ReturnType<typeof globalThis.setTimeout> | undefined
    signal.addEventListener('abort', () => globalThis.clearTimeout(timer), { once: true })

    async function refresh(current: TerminalEntry) {
      try {
        let snapshot: TerminalSnapshot
        if (current.source === 'update' && loadUpdate) {
          snapshot = await loadUpdate(current.id, signal)
        } else {
          const job = await loadJob(current.id, signal)
          snapshot = { status: job.status, startedAt: job.created_at, finishedAt: job.finished_at, job }
        }
        if (signal.aborted) return
        const previous = current.updatePhases ?? []
        const phase = snapshot.phase
        const updatePhases = phase && !previous.some((event) => event.phase === phase)
          ? [...previous, { phase, at: new Date().toISOString() }] : previous
        change(current, { snapshot, error: undefined, updatePhases })
        if (!terminalPending(snapshot)) {
          pollers.delete(key)
          return
        }
      } catch (error) {
        if (signal.aborted) return
        if (error instanceof ApiError && [401, 403, 404].includes(error.status)) {
          change(current, { error: t('thisJobIsNoLongerAvailable'), unavailable: true })
          pollers.delete(key)
          return
        }
        change(current, { error: t('connectionInterruptedReconnectingToCheckProgress') })
      }
      timer = globalThis.setTimeout(() => {
        const latest = entries.get(key)
        if (latest) void refresh(latest)
      }, 1_000)
    }

    void refresh(entry)
  }

  function visibilityChanged() {
    if (globalThis.document?.hidden) stop()
    else for (const key of entries.keys()) poll(key)
  }

  function restore(userKey: string | null) {
    stop()
    entries.clear()
    active.value = ''
    storageKey = userKey ? `lpanel.terminal-jobs.${userKey}` : undefined
    if (!storageKey) return
    try {
      const saved: unknown = JSON.parse(globalThis.sessionStorage?.getItem(storageKey) ?? '[]')
      if (!Array.isArray(saved)) return
      for (const entry of saved.slice(-20)) {
        if (!entry || typeof entry.id !== 'string' || !isJobTitle(entry.title)
          || typeof entry.startedAt !== 'string' || typeof entry.href !== 'string'
          || (entry.href && !/^\/(?![/\\])/.test(entry.href))) continue
        if (entry.source === 'job' ? validJobId(entry.id)
          : entry.source === 'update' && loadUpdate && /^[a-f0-9]{32}$/.test(entry.id)) {
          entries.set(keyFor(entry.source, entry.id), {
            id: entry.id, source: entry.source, title: entry.title, href: entry.href, startedAt: entry.startedAt,
          })
        }
      }
    } catch { /* Invalid or unavailable session storage can be ignored. */ }
    visibilityChanged()
  }

  function track(id: string, title: JobTitle = '', href = '', open = true, source: 'job' | 'update' = 'job', job?: Job) {
    const key = keyFor(source, id)
    if (source === 'job' ? !validJobId(id) : !/^[a-f0-9]{32}$/.test(id)) return
    const existing = entries.get(key)
    if (!existing) {
      entries.set(key, {
        id, source, title, href, startedAt: new Date().toISOString(),
        ...(job ? { snapshot: { status: job.status, startedAt: job.created_at, finishedAt: job.finished_at, job } } : {}),
      })
      persist()
    } else if (typeof title !== 'string' && typeof existing.title === 'string' && existing.href === href) {
      change(existing, { title })
      persist()
    }
    if (open) active.value = key
    poll(key)
    return key
  }

  function local(title: string, retryAction: () => void) {
    const id = String(++localId)
    const startedAt = new Date().toISOString()
    const key = keyFor('local', id)
    entries.set(key, { id, source: 'local', title, href: '', startedAt, retryAction,
      snapshot: { status: 'running', startedAt } })
    active.value = key
    return (status: 'ok' | 'failed', detail: string) => {
      const entry = entries.get(key)
      if (!entry || !terminalPending(entry.snapshot)) return
      change(entry, {
        localSite: status === 'ok' ? detail : undefined,
        snapshot: { status, startedAt, finishedAt: new Date().toISOString(), failure: status === 'failed' ? detail : undefined },
      })
    }
  }

  function close(key = active.value) {
    if (active.value === key) active.value = ''
  }

  function dismiss(key: string) {
    const entry = entries.get(key)
    if (!entry || (terminalPending(entry.snapshot) && !entry.unavailable)) return
    pollers.get(key)?.abort()
    pollers.delete(key)
    entries.delete(key)
    close(key)
    persist()
  }

  globalThis.document?.addEventListener?.('visibilitychange', visibilityChanged)
  onScopeDispose(() => {
    stop()
    globalThis.document?.removeEventListener?.('visibilitychange', visibilityChanged)
  })

  return { entries, active, selected, restore, track, local, close, dismiss }
}

const terminalKey: InjectionKey<ReturnType<typeof createTerminalJobs>> = Symbol('terminal jobs')

export function provideTerminalJobs(userKey: () => string | null, loadJob: PanelApi['job'], loadUpdate?: UpdateLoader) {
  const terminal = createTerminalJobs(loadJob, loadUpdate)
  provide(terminalKey, terminal)
  watch(userKey, terminal.restore, { immediate: true })
  return terminal
}

export function useTerminalJobs() {
  const terminal = inject(terminalKey)
  if (!terminal) throw new Error(t('theInstallTerminalIsUnavailable'))
  return terminal
}

export function useManagedTerminalJob(getPendingId: () => string | null | undefined, title: JobTitle, href: string, settled: (job?: Job) => void) {
  const terminal = useTerminalJobs()
  const key = ref('')
  const job = computed(() => terminal.entries.get(key.value)?.snapshot?.job)
  const dismiss = () => terminal.dismiss(key.value)
  const failure = computed(() => {
    const snapshot = terminal.entries.get(key.value)?.snapshot
    return snapshot?.status === 'failed' ? snapshot.job?.error : undefined
  })
  const tracking = computed(() => {
    const entry = terminal.entries.get(key.value)
    return Boolean(entry && !entry.unavailable && terminalPending(entry.snapshot))
  })

  function track(id: string, label = title) {
    key.value = terminal.track(id, label, href) ?? ''
  }

  watch(getPendingId, (id) => {
    if (!id) return
    key.value = terminal.track(id, title, href, !terminal.entries.has(`job:${id}`)) ?? ''
  }, { immediate: true })
  watch(tracking, (pending, wasPending) => {
    if (!pending && wasPending) settled(job.value)
  })
  return { track, tracking, failure, dismiss }
}
