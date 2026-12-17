<script setup lang="ts">
import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import StatusPill from '../../shared/components/StatusPill.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAdminApi } from '../api'
import { useAction, useSettingsResource } from '../resource'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.ftpSettings, 'Could not load FTPS settings.')
const { busy, run } = useAction()

const { track, tracking } = useManagedTerminalJob(() => data.value?.pending_job_id, 'Configuring FTPS', '/settings/ftp', settled)

async function settled() {
  await refresh()
}

function change(enabled: boolean) {
  void run(async (signal) => {
    const result = await api.setFtpEnabled(enabled, signal)
    if (!signal.aborted) track(result.job_id, enabled ? 'Enabling FTPS' : 'Disabling FTPS')
  }, 'Could not queue the FTPS change.')
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="ftp-heading">
    <h3 id="ftp-heading">FTP service</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <dl class="admin-details">
          <dt>Status</dt><dd><StatusPill :tone="data.running ? 'success' : data.enabled ? 'warning' : undefined">{{ data.running ? 'Running' : data.enabled ? 'Stopped' : data.installed ? 'Disabled' : 'Available to install' }}</StatusPill></dd>
          <dt>Host</dt><dd>{{ data.host }}</dd>
          <dt>Control port</dt><dd>{{ data.port }}</dd>
          <dt>Passive TCP ports</dt><dd>{{ data.passive_ports }}</dd>
        </dl>
        <p>Pure-FTPd uses explicit TLS and the system certificate for {{ data.host }}.</p>
        <div class="actions">
          <button v-if="!data.enabled" class="primary" type="button" :disabled="busy || tracking" @click="change(true)">
            {{ data.installed ? 'Enable FTPS' : 'Install and enable FTPS' }}
          </button>
          <template v-else>
            <button type="button" :disabled="busy || tracking" @click="change(true)">Restart FTPS</button>
            <button type="button" :disabled="busy || tracking" @click="change(false)">Disable FTPS</button>
          </template>
        </div>
      </template>
    </ResourceState>
  </section>
</template>
