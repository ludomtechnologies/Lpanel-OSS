<script setup lang="ts">
import { formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'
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
  signal => api.imageSettings(props.siteId, signal), t('couldNotLoadImageSettings'),
)
const { busy, run } = useAction()
const title = useId()
const generateWebp = ref(false)
const jobId = ref('')
const running = ref(false)
const lastOptions = ref({ dry_run: false, webp: false })
const locked = computed(() => !props.active || busy.value || running.value)

function length(value: unknown) {
  if (typeof value !== 'number') return ''
  return value >= 2 ** 20 ? `${formatNumber(value / 2 ** 20, { maximumFractionDigits: 1 })} MiB` : `${formatNumber(value / 2 ** 10, { maximumFractionDigits: 1 })} KiB`
}

function queue(operation: (signal: Parameters<typeof api.imageSettings>[1]) => Promise<{ job_id: string }>) {
  if (locked.value) return
  void run(async signal => {
    const queued = await operation(signal)
    if (!signal.aborted) {
      jobId.value = queued.job_id
      running.value = true
    }
  }, t('couldNotQueueTheImageJob'))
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
    <h2 :id="title">{{ t('imageOptimization') }}</h2>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p v-if="!data.available">{{ t('theAdministratorMustInstallTheImageOptimization') }}</p>
        <template v-else>
          <p>{{ t('optimizeJpegAndPngFilesInThis') }}</p>
          <label><input v-model="generateWebp" type="checkbox" :disabled="locked"> {{ t('generateWebpCopiesWhenSmaller') }}</label>
          <div class="client-heading">
            <button type="button" :disabled="locked" @click="optimize(true)">{{ t('estimateSavings') }}</button>
            <button type="button" :disabled="locked" @click="optimize(false)">{{ t('optimizeImages') }}</button>
          </div>
        </template>
        <label v-if="data.available || data.webp_enabled">
          <input type="checkbox" role="switch" :checked="data.webp_enabled" :disabled="locked"
            @click.prevent="queue(signal => api.setWebpServing(siteId, !data?.webp_enabled, signal))">
          {{ t('serveGeneratedWebpCopiesToCompatibleBrowsers') }}
        </label>
      </template>
    </ResourceState>
    <JobProgress v-if="jobId" :key="jobId" :job-id="jobId" :load-job="job" @settled="settled">
      <template #default="{ job: current }">
        <template v-if="current.status === 'ok' && typeof current.result?.examined === 'number'">
          <p>{{ t('examinedImagesCheckedOptimizedSmallerFilesValue', { examined: current.result.examined, optimized: current.result.optimized, value: current.result.dry_run ? t('estimated') : t('saved') }) }}</p>
          <p>{{ current.result.dry_run ? t('estimatedReductionInServedImageSize') : t('reductionInServedImageSize') }} {{ length(current.result.saved_bytes) }}.
            <template v-if="current.result.webp">{{ t('webpWebpCopiesLengthTotal', { webp: current.result.webp, length: length(current.result.webp_bytes) }) }}</template>
          </p>
          <p v-if="current.result.skipped">{{ t('skippedEntriesSkipped', { skipped: current.result.skipped }) }}</p>
          <p v-if="current.result.partial">{{ t('theJobReachedItsProcessingLimitResults') }}</p>
          <button v-if="typeof current.result.next_offset === 'number'" type="button" :disabled="locked" @click="optimize(lastOptions.dry_run, current.result.next_offset)">{{ t('continueImageScan') }}</button>
          <p v-if="current.result.originals">{{ t('originalsSavedUnder') }} <code>{{ current.result.originals }}</code> {{ t('inYourAccountHomeBackupsAndWebp') }}</p>
        </template>
      </template>
    </JobProgress>
  </PanelCard>
</template>
