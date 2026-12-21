<script setup lang="ts">
import { computed, ref, useId } from 'vue'

import { usePanelApi } from '../../shared/api/panel'
import JobProgress from '../../shared/components/JobProgress.vue'
import PanelCard from '../../shared/components/PanelCard.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi } from '../api'

const props = defineProps<{ siteId: number; active: boolean }>()
const api = useClientApi()
const { job } = usePanelApi()
const { data, pending, error, refresh } = useResource(
  signal => api.imageSettings(props.siteId, signal), 'Could not load image settings.',
)
const { busy, run } = useAction()
const title = useId()
const generateWebp = ref(false)
const jobId = ref('')
const running = ref(false)
const lastOptions = ref({ dry_run: false, webp: false })
const locked = computed(() => !props.active || busy.value || running.value)
const numbers = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 })

function length(value: unknown) {
  if (typeof value !== 'number') return ''
  return value >= 2 ** 20 ? `${numbers.format(value / 2 ** 20)} MiB` : `${numbers.format(value / 2 ** 10)} KiB`
}

function queue(operation: (signal: Parameters<typeof api.imageSettings>[1]) => Promise<{ job_id: string }>) {
  if (locked.value) return
  void run(async signal => {
    const queued = await operation(signal)
    if (!signal.aborted) {
      jobId.value = queued.job_id
      running.value = true
    }
  }, 'Could not queue the image job.')
}

function optimize(dryRun: boolean, offset = 0) {
  if (!offset) lastOptions.value = { dry_run: dryRun, webp: generateWebp.value }
  queue(signal => api.optimizeImages(props.siteId, { ...lastOptions.value, offset }, signal))
}

function settled() {
  running.value = false
  void refresh()
}
</script>

<template>
  <PanelCard id="site-image-optimization" :aria-labelledby="title">
    <h2 :id="title">Image optimization</h2>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p v-if="!data.available">The administrator must install the image optimization tools.</p>
        <template v-else>
          <p>Optimize JPEG and PNG files in this site’s document root. Originals are saved in your hosting account.</p>
          <label><input v-model="generateWebp" type="checkbox" :disabled="locked"> Generate WebP copies when smaller</label>
          <div class="client-heading">
            <button type="button" :disabled="locked" @click="optimize(true)">Estimate savings</button>
            <button type="button" :disabled="locked" @click="optimize(false)">Optimize images</button>
          </div>
        </template>
        <label v-if="data.available || data.webp_enabled">
          <input type="checkbox" role="switch" :checked="data.webp_enabled" :disabled="locked"
            @click.prevent="queue(signal => api.setWebpServing(siteId, !data?.webp_enabled, signal))">
          Serve generated WebP copies to compatible browsers
        </label>
      </template>
    </ResourceState>
    <JobProgress v-if="jobId" :key="jobId" :job-id="jobId" :load-job="job" @settled="settled">
      <template #default="{ job: current }">
        <template v-if="current.status === 'ok' && typeof current.result?.examined === 'number'">
          <p>{{ current.result.examined }} images checked. {{ current.result.optimized }} smaller files {{ current.result.dry_run ? 'estimated' : 'saved' }}.</p>
          <p>{{ current.result.dry_run ? 'Estimated reduction in served image size' : 'Reduction in served image size' }} {{ length(current.result.saved_bytes) }}.
            <template v-if="current.result.webp">{{ current.result.webp }} WebP copies, {{ length(current.result.webp_bytes) }} total.</template>
          </p>
          <p v-if="current.result.skipped">{{ current.result.skipped }} entries skipped.</p>
          <p v-if="current.result.partial">The job reached its processing limit. Results cover part of the site.</p>
          <button v-if="typeof current.result.next_offset === 'number'" type="button" :disabled="locked" @click="optimize(lastOptions.dry_run, current.result.next_offset)">Continue image scan</button>
          <p v-if="current.result.originals">Originals saved under <code>{{ current.result.originals }}</code> in your account home. Backups and WebP copies count toward your disk quota.</p>
        </template>
      </template>
    </JobProgress>
  </PanelCard>
</template>
