<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed } from 'vue'

import type { Job, PanelApi } from '../../shared/api/panel'
import JobProgress from '../../shared/components/JobProgress.vue'
import { useTerminalJobs } from '../../shared/terminal-jobs'

const props = defineProps<{ jobId: string; loadJob: PanelApi['job'] }>()
const terminal = useTerminalJobs()
const install = computed(() => terminal.entries.has(`job:${props.jobId}`))

async function load(id: string, signal: globalThis.AbortSignal) {
  const job: Job = await props.loadJob(id, signal)
  if (!signal.aborted && job.kind === 'appinstall.run') {
    terminal.track(id, '', '', true, 'job', job)
  }
  return job
}
</script>

<template>
  <section v-if="install" class="card">
    <h2>{{ t('installationJobJobid', { jobId }) }}</h2>
    <button type="button" @click="terminal.track(jobId)">{{ t('openInstallationTerminal') }}</button>
  </section>
  <JobProgress v-else :job-id="jobId" :load-job="load" />
</template>
