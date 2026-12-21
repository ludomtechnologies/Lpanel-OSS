<script setup lang="ts">
import { ref } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import { useAdminApi, type AdminSchema } from '../api'
import { useAction, useSettingsResource } from '../resource'

type Entry = AdminSchema['AppStoreEntry']
type Change = AdminSchema['AppStoreEnable'] | AdminSchema['AppStoreInstall'] | AdminSchema['AppStoreAction']

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.appStore, 'Could not load the app store.')
const { busy, run } = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const { track, tracking } = useManagedTerminalJob(
  () => data.value?.pending_job_id, 'App store change', '/app-store', () => { void refresh() },
)
const domains = ref<Partial<Record<Entry['app'], string>>>({})
const volumeSizes = ref<Record<Entry['app'], number>>({ n8n: 1024, ghost: 1024, 'uptime-kuma': 1024 })
const logs = ref<{ name: string; text: string }>()
const setup = ref<{ name: string; username: string; password: string }>()

function appUrl(domain: string) {
  if (!globalThis.location?.origin) return undefined
  const url = new globalThis.URL(globalThis.location.origin)
  url.protocol = 'https:'
  url.hostname = domain
  url.port = ''
  return url.hostname === domain ? url.origin : undefined
}

function change(body: Change, label: string) {
  return run(async (signal) => {
    setup.value = undefined
    logs.value = undefined
    const job = await api.changeAppStore(body, signal)
    if (!signal.aborted) track(job.job_id, label)
  }, 'Could not queue the app store change.')
}

function install(row: Entry) {
  const domain = domains.value[row.app]?.trim()
  if (domain) void change({
    action: 'install', app: row.app, domain, volume_mib: volumeSizes.value[row.app],
  }, `Install ${row.name}`)
}

function confirm(row: Entry, action: 'publish' | 'remove') {
  const label = action === 'publish' ? 'Make public' : 'Remove'
  confirmation.value = {
    title: `${label} ${row.name}`,
    message: action === 'publish'
      ? 'Finish creating the app’s administrator account before removing setup protection.'
      : 'The app will go offline and its latest volume backup will be kept on this server.',
    action: label,
    danger: action === 'remove',
    run: () => { void change({ action, app: row.app }, `${label} ${row.name}`) },
  }
}

function readLogs(row: Entry) {
  return run(async (signal) => {
    const result = await api.appStoreLogs(row.app, signal)
    if (!signal.aborted) logs.value = { name: row.name, text: result.text }
  }, 'Could not read app logs.')
}

function readSetup(row: Entry) {
  return run(async (signal) => {
    const result = await api.appStoreSetup(row.app, signal)
    if (!signal.aborted) setup.value = { name: row.name, ...result }
  }, 'Could not read the setup credentials.')
}
</script>

<template>
  <PageHeader title="App store">
    <button type="button" :disabled="pending || busy || tracking" @click="refresh">Refresh</button>
  </PageHeader>
  <ResourceState :pending="pending" :error="error" @retry="refresh">
    <template v-if="data">
      <section v-if="!data.enabled" class="admin-surface">
        <p>Enable the app store to install the distribution’s Podman package and run catalog apps on this server.</p>
        <button class="primary" type="button" :disabled="busy || tracking" @click="change({ action: 'enable' }, 'Enable app store')">Enable app store</button>
      </section>
      <DataTable label="Catalog apps" :rows="data.entries" compact>
        <template #default="{ rows }">
          <thead role="rowgroup">
            <tr role="row"><th role="columnheader" scope="col">App</th><th role="columnheader" scope="col">Deployment</th><th role="columnheader" scope="col">Actions</th></tr>
          </thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="row in rows" :key="row.app">
              <th role="rowheader" scope="row">
                {{ row.name }} <span class="muted">{{ row.version }}</span>
                <details><summary>Catalog image</summary><code class="app-store-image">{{ row.image }}</code></details>
              </th>
              <td role="cell" data-label="Deployment">
                <template v-if="row.installed">
                  <a :href="appUrl(row.installed.domain)" target="_blank" rel="noopener noreferrer">{{ row.installed.domain }}</a>
                  <StatusPill :tone="row.installed.active ? 'success' : undefined">
                    {{ row.installed.active ? 'Running' : row.installed.running ? 'Unavailable' : 'Stopped' }}
                  </StatusPill>
                  <div v-if="row.installed.setup_required" class="muted">Setup protected</div>
                  <div class="muted">{{ row.installed.volume_mib }} MiB volume limit</div>
                </template>
                <span v-else>Available</span>
                <div v-if="row.backup" class="muted">Volume backup saved</div>
              </td>
              <td role="cell" data-label="Actions">
                <div v-if="row.installed" class="actions app-store-actions">
                  <button v-if="row.installed.running" type="button" :disabled="busy || tracking" @click="change({ action: 'stop', app: row.app }, `Stop ${row.name}`)">Stop</button>
                  <button v-if="!row.installed.active" type="button" :disabled="busy || tracking" @click="change({ action: 'start', app: row.app }, `Start ${row.name}`)">Start</button>
                  <button v-if="row.installed.image !== row.image" type="button" :disabled="busy || tracking" @click="change({ action: 'update', app: row.app }, `Update ${row.name}`)">Update</button>
                  <button type="button" :disabled="busy || tracking" @click="change({ action: 'backup', app: row.app }, `Back up ${row.name}`)">Back up</button>
                  <button type="button" :disabled="busy" @click="readLogs(row)">Logs</button>
                  <template v-if="row.installed.setup_required">
                    <button type="button" :disabled="busy || tracking" @click="readSetup(row)">Setup credentials</button>
                    <button type="button" :disabled="busy || tracking || !row.installed.active" @click="confirm(row, 'publish')">Make public</button>
                  </template>
                  <button type="button" :disabled="busy || tracking" @click="confirm(row, 'remove')">Remove</button>
                </div>
                <form v-else-if="data.enabled" class="actions app-store-actions" @submit.prevent="install(row)">
                  <input v-model="domains[row.app]" required maxlength="253" autocomplete="off" placeholder="app.example.com" :aria-label="`Domain for ${row.name}`">
                  <label>Volume limit (MiB)
                    <input v-model.number="volumeSizes[row.app]" type="number" required min="128" max="16384">
                  </label>
                  <button type="submit" :disabled="busy || tracking">Install</button>
                  <button v-if="row.logs_available" type="button" :disabled="busy" @click="readLogs(row)">Logs</button>
                </form>
              </td>
            </tr>
          </tbody>
        </template>
      </DataTable>
      <section v-if="setup" class="admin-surface">
        <h3>{{ setup.name }} setup credentials</h3>
        <p>Use these in the browser’s sign-in prompt. Then create the administrator account in the app.</p>
        <dl><dt>Username</dt><dd><code>{{ setup.username }}</code></dd><dt>Password</dt><dd><code>{{ setup.password }}</code></dd></dl>
        <button type="button" @click="setup = undefined">Hide credentials</button>
      </section>
      <section v-if="logs" class="admin-surface">
        <h3>{{ logs.name }} logs</h3>
        <pre class="app-store-logs">{{ logs.text || 'No log entries.' }}</pre>
        <button type="button" @click="logs = undefined">Close logs</button>
      </section>
    </template>
  </ResourceState>
  <ConfirmDialog v-if="confirmation" v-bind="confirmation" @close="closeConfirmation" @confirm="confirmAction" />
</template>

<style scoped>
.app-store-actions { flex-wrap: wrap; }
.app-store-image { overflow-wrap: anywhere; }
.app-store-logs { max-block-size: 32rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
