<script setup lang="ts">
import { ref, watch } from 'vue'

import JobProgress from '../../shared/components/JobProgress.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { usePanelApi } from '../../shared/api/panel'
import { useAdminApi } from '../api'
import { useAction, useResource } from '../resource'

const api = useAdminApi()
const { job } = usePanelApi()
const { data, pending, error, refresh } = useResource(api.sshComponent, 'Could not load jailed SSH status.')
const { busy, run } = useAction()
const jobId = ref<string | null>(null)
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
    const result = await api.enableSshComponent(signal)
    if (!signal.aborted) track(result.job_id)
  }, 'Could not queue jailed SSH activation.')
}

async function settled() {
  tracking.value = false
  await refresh()
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="jailed-ssh-heading">
    <h3 id="jailed-ssh-heading">Jailed SSH</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p v-if="data.enabled">Listening on TCP port 2222. Enable SSH on the hosting plans that should allow it.</p>
        <p v-else-if="!data.available">The panel host needs OpenSSH and an Ed25519 host key.</p>
        <template v-else>
          <p v-if="data.recovery_pending">Activation was interrupted. Retry to restore the previous state and activate SSH.</p>
          <p v-else>Enable the listener and install the distribution’s static BusyBox tool for jailed sessions.</p>
          <button type="button" class="primary" :disabled="busy || tracking" @click="enable">
            {{ tracking ? 'Enabling…' : 'Enable jailed SSH' }}
          </button>
        </template>
      </template>
    </ResourceState>
    <JobProgress v-if="jobId" :job-id="jobId" :load-job="job" @settled="settled" />
  </section>
</template>
