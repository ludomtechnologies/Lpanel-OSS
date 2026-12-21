<script setup lang="ts">
import { t, type MessageKey } from '../i18n'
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
    label: t('jobId', { id: current.id }), to: { name: 'job', params: { id: current.id } }, icon: ListChecks, keywords: 'job progress',
  }] : []
})
const retry = ref(0)
const labels: Record<Job['status'], string> = {
  get queued() { return t('queued') },
  get running() { return t('running') },
  get ok() { return t('completed') },
  get failed() { return t('failed') },
}
const statusTone = { queued: 'warning', running: 'info', ok: 'success', failed: 'danger' } as const
const installPhases = new Map<string, MessageKey>([
  ['prepare', 'preparingTheInstallation'],
  ['tools', 'preparingInstallationTools'],
  ['download', 'downloadingAndVerifyingTheRelease'],
  ['extract', 'extractingTheRelease'],
  ['composer_project', 'creatingTheLaravelProject'],
  ['create_database', 'creatingTheDatabase'],
  ['run', 'runningTheApplicationSetup'],
  ['copy', 'copyingWordpressFilesAndDatabase'],
  ['write_file', 'writingApplicationSettings'],
  ['set_docroot', 'settingTheDocumentRoot'],
  ['cron', 'settingUpTheScheduler'],
  ['queue_worker', 'settingUpTheQueueWorker'],
  ['cleanup', 'removingInstallationFiles'],
  ['publish', 'publishingTheApplication'],
  ['rollback', 'rollingBackInstallationChanges'],
  ['rollback_complete', 'rollbackCompleted'],
  ['checking', 'checkingTheInstallationOutcome'],
  ['not_committed', 'noInstallationWasPublished'],
])
const installProgress = computed(() => {
  if (job.value?.kind !== 'appinstall.run') return ''
  const { phase, step } = job.value.result ?? {}
  if (typeof phase !== 'string') return ''
  const message = installPhases.get(phase)
  if (!message) return ''
  const label = t(message)
  return typeof step === 'number' && step > 0 ? t('stepStepLabel', { step, label }) : label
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
        loadError.value = apiErrorMessage(error, t('couldNotLoadJobProgress'))
      }
    }
  }

  globalThis.document?.addEventListener?.('visibilitychange', visibilityChanged)
  void refresh()
}, { immediate: true })
</script>

<template>
  <Card class="job-card" :aria-labelledby="titleId">
    <h2 :id="titleId">{{ validId ? t('jobJobid', { jobId }) : t('jobProgress') }}</h2>
    <p v-if="!validId" class="error" role="alert">{{ t('invalidJobId') }}</p>
    <template v-else>
      <p role="status">
        <Badge v-if="job" :tone="statusTone[job.status]">{{ labels[job.status] }}</Badge>
        <template v-else>{{ loadError ? t('statusUnavailable') : t('loadingStatus') }}</template>
      </p>
      <p v-if="installProgress" role="status">{{ installProgress }}</p>
      <progress v-if="pending && !loadError" :aria-label="t('jobProgress')" />
      <p v-if="job?.status === 'failed'" class="error">{{ job.error || t('jobExecutionFailed') }}</p>
      <slot v-if="job" :job="job" />
      <p v-if="loadError" class="error" role="alert">{{ loadError }}</p>
      <button v-if="loadError" type="button" @click="retry++">{{ t('retry') }}</button>
    </template>
  </Card>
</template>
