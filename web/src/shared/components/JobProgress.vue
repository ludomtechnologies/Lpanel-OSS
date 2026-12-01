<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import { apiErrorMessage, type Job, type PanelApi } from '../api/panel'
import { validJobId } from '../validation'

const props = defineProps<{ jobId: string; loadJob: PanelApi['job'] }>()
const emit = defineEmits<{ settled: [] }>()
const pollInterval = 1_000
const job = ref<Job | null>(null)
const loadError = ref('')
const retry = ref(0)
const labels: Record<Job['status'], string> = {
  queued: 'Queued',
  running: 'Running',
  ok: 'Completed',
  failed: 'Failed',
}

const validId = computed(() => validJobId(props.jobId))
const pending = computed(() => !job.value || job.value.status === 'queued' || job.value.status === 'running')

watch([() => props.jobId, () => props.loadJob, retry], ([id, loadJob], _previous, onCleanup) => {
  job.value = null
  loadError.value = ''
  if (!validId.value) return

  const controller = new globalThis.AbortController()
  let timer: ReturnType<typeof globalThis.setTimeout> | undefined
  onCleanup(() => {
    controller.abort()
    globalThis.clearTimeout(timer)
  })

  async function refresh() {
    try {
      const current = await loadJob(id, controller.signal)
      if (controller.signal.aborted) return
      job.value = current
      if (pending.value) timer = globalThis.setTimeout(refresh, pollInterval)
      else emit('settled')
    } catch (error) {
      if (!controller.signal.aborted) {
        loadError.value = apiErrorMessage(error, 'Could not load job progress.')
      }
    }
  }

  void refresh()
}, { immediate: true })
</script>

<template>
  <section class="card" aria-labelledby="job-title">
    <h2 id="job-title">{{ validId ? `Job #${jobId}` : 'Job progress' }}</h2>
    <p v-if="!validId" class="error" role="alert">Invalid job ID.</p>
    <template v-else>
      <p role="status">{{ job ? labels[job.status] : loadError ? 'Status unavailable' : 'Loading status…' }}</p>
      <progress v-if="pending && !loadError" aria-label="Job progress" />
      <p v-if="job?.status === 'failed'" class="error">{{ job.error || 'Job execution failed.' }}</p>
      <p v-if="loadError" class="error" role="alert">{{ loadError }}</p>
      <button v-if="loadError" type="button" @click="retry++">Retry</button>
    </template>
  </section>
</template>
