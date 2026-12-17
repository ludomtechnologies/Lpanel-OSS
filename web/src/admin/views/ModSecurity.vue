<script setup lang="ts">
import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import StatusPill from '../../shared/components/StatusPill.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAdminApi } from '../api'
import { useAction, useSettingsResource } from '../resource'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.waf, 'Could not load ModSecurity status.')
const { busy, run } = useAction()

const { track, tracking } = useManagedTerminalJob(() => data.value?.pending_job_id, 'Installing ModSecurity', '/settings/modsecurity', settled)

function enable() {
  void run(async (signal) => {
    const result = await api.enableWaf(signal)
    if (!signal.aborted) track(result.job_id)
  }, 'Could not queue ModSecurity installation.')
}

async function settled() {
  await refresh()
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="modsecurity-title">
    <h3 id="modsecurity-title">ModSecurity</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p><StatusPill :tone="data.enabled ? 'success' : undefined">{{ data.enabled ? 'Enabled' : data.unavailable_reason ? 'Unavailable' : 'Disabled' }}</StatusPill></p>
        <p v-if="data.enabled">Clients can configure the OWASP Core Rule Set for their sites.</p>
        <p v-else-if="data.unavailable_reason">{{ data.unavailable_reason }}</p>
        <template v-else>
          <p>Install the distribution’s nginx connector and OWASP Core Rule Set to make the web firewall available to clients.</p>
          <button type="button" class="primary" :disabled="busy || tracking" @click="enable">
            {{ tracking ? 'Enabling…' : 'Enable ModSecurity' }}
          </button>
        </template>
      </template>
    </ResourceState>
  </section>
</template>
