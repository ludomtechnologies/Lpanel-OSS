<script setup lang="ts">
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import { useAdminApi } from '../api'
import { useAction, useSettingsResource } from '../resource'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.webmailSettings, 'Could not load webmail settings.')
const { busy, run } = useAction()
const { track, tracking } = useManagedTerminalJob(() => data.value?.pending_job_id, 'Configuring webmail', '/settings/webmail', refresh)

function change(enabled: boolean) {
  void run(async (signal) => {
    const result = await api.setWebmailEnabled(enabled, signal)
    if (!signal.aborted) {
      const title = enabled ? (data.value?.enabled ? 'Refreshing webmail' : 'Enabling webmail') : 'Disabling webmail'
      track(result.job_id, title)
    }
  }, 'Could not queue the webmail change.')
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="webmail-heading">
    <h3 id="webmail-heading">Roundcube webmail</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <dl class="admin-details">
          <dt>Status</dt>
          <dd><StatusPill :tone="data.issue ? 'warning' : data.enabled ? 'success' : undefined">{{ data.issue ? 'Needs attention' : data.enabled ? 'Enabled' : data.installed ? 'Disabled' : 'Available to install' }}</StatusPill></dd>
          <template v-if="data.host"><dt>Hostname</dt><dd>{{ data.host }}</dd></template>
        </dl>
        <p v-if="data.issue" role="alert">{{ data.issue }}</p>
        <p v-if="!data.mail_hosting">Enable hosted mail before setting up webmail.</p>
        <p v-else-if="!data.enabled && data.host">Point {{ data.host }} at this server so the panel can issue its HTTPS certificate.</p>
        <p v-if="data.mail_hosting">Roundcube uses General &amp; branding settings and receives updates through the system package manager.</p>
        <div class="actions">
          <button v-if="!data.enabled" class="primary" type="button" :disabled="busy || tracking || !data.mail_hosting || !data.host" @click="change(true)">
            {{ data.installed ? 'Enable webmail' : 'Install and enable webmail' }}
          </button>
          <template v-else>
            <a v-if="data.url" class="button-link" :href="data.url" target="_blank" rel="noopener noreferrer">Open webmail</a>
            <button v-if="data.mail_hosting && data.host" type="button" :disabled="busy || tracking" @click="change(true)">Refresh configuration</button>
            <button type="button" :disabled="busy || tracking" @click="change(false)">Disable webmail</button>
          </template>
        </div>
      </template>
    </ResourceState>
  </section>
</template>
