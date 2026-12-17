<script setup lang="ts">
import StatusPill from '../../shared/components/StatusPill.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import { useAdminApi } from '../api'
import { useAction, useSettingsResource } from '../resource'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.sshComponent, 'Could not load jailed SSH status.')
const { busy, run } = useAction()

const { track, tracking } = useManagedTerminalJob(() => data.value?.pending_job_id, 'Installing jailed SSH', '/settings/ssh', settled)

function enable() {
  void run(async (signal) => {
    const result = await api.enableSshComponent(signal)
    if (!signal.aborted) track(result.job_id)
  }, 'Could not queue jailed SSH activation.')
}

async function settled() {
  await refresh()
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="jailed-ssh-heading">
    <h3 id="jailed-ssh-heading">Jailed SSH</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p><StatusPill :tone="data.enabled ? 'success' : undefined">{{ data.enabled ? 'Enabled' : data.recovery_pending ? 'Recovery pending' : data.available ? 'Disabled' : 'Unavailable' }}</StatusPill></p>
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
  </section>
</template>
