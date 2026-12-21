<script setup lang="ts">
import { ListChecks } from '@lucide/vue'
import Badge from './StatusPill.vue'
import Card from './PanelCard.vue'
import { computed, ref, useId, watch } from 'vue'

import { apiErrorMessage, type Job, type PanelApi } from '../api/panel'
import { useContextCommands } from '../command-search'
import { validJobId } from '../validation'

const props = defineProps<{ jobId: string; loadJob: PanelApi['job'] }>()
const emit = defineEmits<{ settled: [] }>()
const titleId = useId()
const pollInterval = 1_000
const job = ref<Job | null>(null)
const loadError = ref('')
useContextCommands(() => {
  const current = job.value
  return !loadError.value && current && String(current.id) === props.jobId ? [{
    label: `Job #${current.id}`, to: { name: 'job', params: { id: current.id } }, icon: ListChecks, keywords: 'job progress',
  }] : []
})
const retry = ref(0)
const labels: Record<Job['status'], string> = {
  queued: 'Queued',
  running: 'Running',
  ok: 'Completed',
  failed: 'Failed',
}
const statusTone = { queued: 'warning', running: 'info', ok: 'success', failed: 'danger' } as const
const installPhases = new Map([
  ['prepare', 'Preparing the installation'],
  ['tools', 'Preparing installation tools'],
  ['download', 'Downloading and verifying the release'],
  ['extract', 'Extracting the release'],
  ['composer_project', 'Creating the Laravel project'],
  ['create_database', 'Creating the database'],
  ['run', 'Running the application setup'],
  ['copy', 'Copying WordPress files and database'],
  ['write_file', 'Writing application settings'],
  ['set_docroot', 'Setting the document root'],
  ['cron', 'Setting up the scheduler'],
  ['queue_worker', 'Setting up the queue worker'],
  ['cleanup', 'Removing installation files'],
  ['publish', 'Publishing the application'],
  ['rollback', 'Rolling back installation changes'],
  ['rollback_complete', 'Rollback completed'],
  ['checking', 'Checking the installation outcome'],
  ['not_committed', 'No installation was published'],
])
const installProgress = computed(() => {
  if (job.value?.kind !== 'appinstall.run') return ''
  const { phase, step } = job.value.result ?? {}
  if (typeof phase !== 'string') return ''
  const label = installPhases.get(phase)
  if (!label) return ''
  return typeof step === 'number' && step > 0 ? `Step ${step} · ${label}` : label
})

const validId = computed(() => validJobId(props.jobId))
const pending = computed(() => !job.value || job.value.status === 'queued' || job.value.status === 'running')

watch([() => props.jobId, () => props.loadJob, retry], ([id, loadJob], _previous, onCleanup) => {
  job.value = null
  loadError.value = ''
  if (!validId.value) return

  const controller = new globalThis.AbortController()
  let timer: ReturnType<typeof globalThis.setTimeout> | undefined
  let request: globalThis.AbortController | undefined
  onCleanup(() => {
    controller.abort()
    request?.abort()
    globalThis.clearTimeout(timer)
    globalThis.document?.removeEventListener?.('visibilitychange', visibilityChanged)
  })

  function visibilityChanged() {
    globalThis.clearTimeout(timer)
    if (globalThis.document?.hidden) request?.abort()
    else if (pending.value && !loadError.value) void refresh()
  }

  async function refresh() {
    if (controller.signal.aborted || globalThis.document?.hidden) return
    const active = new globalThis.AbortController()
    request = active
    try {
      const current = await loadJob(id, active.signal)
      if (active.signal.aborted) return
      job.value = current
      if (pending.value) timer = globalThis.setTimeout(refresh, pollInterval)
      else emit('settled')
    } catch (error) {
      if (!active.signal.aborted) {
        loadError.value = apiErrorMessage(error, 'Could not load job progress.')
      }
    }
  }

  globalThis.document?.addEventListener?.('visibilitychange', visibilityChanged)
  void refresh()
}, { immediate: true })
</script>

<template>
  <Card class="job-card" :aria-labelledby="titleId">
    <h2 :id="titleId">{{ validId ? `Job #${jobId}` : 'Job progress' }}</h2>
    <p v-if="!validId" class="error" role="alert">Invalid job ID.</p>
    <template v-else>
      <p role="status">
        <Badge v-if="job" :tone="statusTone[job.status]">{{ labels[job.status] }}</Badge>
        <template v-else>{{ loadError ? 'Status unavailable' : 'Loading status…' }}</template>
      </p>
      <p v-if="installProgress" role="status">{{ installProgress }}</p>
      <progress v-if="pending && !loadError" aria-label="Job progress" />
      <p v-if="job?.status === 'failed'" class="error">{{ job.error || 'Job execution failed.' }}</p>
      <slot v-if="job" :job="job" />
      <p v-if="loadError" class="error" role="alert">{{ loadError }}</p>
      <button v-if="loadError" type="button" @click="retry++">Retry</button>
    </template>
  </Card>
</template>
