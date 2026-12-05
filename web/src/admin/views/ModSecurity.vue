<script setup lang="ts">
import { ref, watch } from 'vue'

import { usePanelApi } from '../../shared/api/panel'
import JobProgress from '../../shared/components/JobProgress.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAdminApi } from '../api'
import { useAction, useResource } from '../resource'

const api = useAdminApi()
const { job } = usePanelApi()
const { data, pending, error, refresh } = useResource(api.waf, 'Could not load ModSecurity status.')
const { busy, run } = useAction()
const jobId = ref<string>()
const tracking = ref(false)

function track(id: string) {
  jobId.value = id
  tracking.value = true
}

watch(() => data.value?.pending_job_id, (id) => {
  if (id) track(id)
})

function enable() {
  void run(async (signal) => {
    const result = await api.enableWaf(signal)
    if (!signal.aborted) track(result.job_id)
  }, 'Could not queue ModSecurity installation.')
}

async function settled() {
  tracking.value = false
  await refresh()
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="modsecurity-title">
    <h3 id="modsecurity-title">ModSecurity</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p v-if="data.enabled">Enabled. Clients can configure the OWASP Core Rule Set for their sites.</p>
        <p v-else-if="data.unavailable_reason">{{ data.unavailable_reason }}</p>
        <template v-else>
          <p>Install the distribution’s nginx connector and OWASP Core Rule Set to make the web firewall available to clients.</p>
          <button type="button" class="primary" :disabled="busy || tracking" @click="enable">
            {{ tracking ? 'Enabling…' : 'Enable ModSecurity' }}
          </button>
        </template>
      </template>
    </ResourceState>
    <JobProgress v-if="jobId" :job-id="jobId" :load-job="job" @settled="settled" />
  </section>
</template>
