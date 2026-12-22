<script setup lang="ts">
import { t } from '../../shared/i18n'

import { ref } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useManagedTerminalJob, type JobTitle } from '../../shared/terminal-jobs'
import { useAdminApi, type AdminSchema } from '../api'
import { useAction, useSettingsResource } from '../resource'

type Entry = AdminSchema['AppStoreEntry']
type Change = AdminSchema['AppStoreEnable'] | AdminSchema['AppStoreInstall'] | AdminSchema['AppStoreAction']

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.appStore, () => t('couldNotLoadTheAppStore'))
const { busy, run } = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const { track, tracking } = useManagedTerminalJob(
  () => data.value?.pending_job_id, { key: 'appStoreChange' }, '/app-store', () => { void refresh() },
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

function change(body: Change, label: JobTitle) {
  return run(async (signal) => {
    setup.value = undefined
    logs.value = undefined
    const job = await api.changeAppStore(body, signal)
    if (!signal.aborted) track(job.job_id, label)
  }, t('couldNotQueueTheAppStoreChange'))
}

function install(row: Entry) {
  const domain = domains.value[row.app]?.trim()
  if (domain) void change({
    action: 'install', app: row.app, domain, volume_mib: volumeSizes.value[row.app],
  }, { key: 'installNamedApp', name: row.name })
}

function confirm(row: Entry, action: 'publish' | 'remove') {
  const label = action === 'publish' ? t('makePublic') : t('remove')
  const key = action === 'publish' ? 'makeNamedAppPublic' : 'removeNamedApp'
  confirmation.value = {
    title: t(key, { name: row.name }),
    message: action === 'publish'
      ? t('finishCreatingTheAppsAdministratorAccountBeforeRemovingSetup')
      : t('theAppWillGoOfflineAndItsLatestVolume'),
    action: label,
    danger: action === 'remove',
    run: () => { void change({ action, app: row.app }, { key, name: row.name }) },
  }
}

function readLogs(row: Entry) {
  return run(async (signal) => {
    const result = await api.appStoreLogs(row.app, signal)
    if (!signal.aborted) logs.value = { name: row.name, text: result.text }
  }, t('couldNotReadAppLogs'))
}

function readSetup(row: Entry) {
  return run(async (signal) => {
    const result = await api.appStoreSetup(row.app, signal)
    if (!signal.aborted) setup.value = { name: row.name, ...result }
  }, t('couldNotReadTheSetupCredentials'))
}
</script>

<template>
  <PageHeader :title="t('appStore')">
    <button type="button" :disabled="pending || busy || tracking" @click="refresh">{{ t('refresh') }}</button>
  </PageHeader>
  <ResourceState :pending="pending" :error="error" @retry="refresh">
    <template v-if="data">
      <section v-if="!data.enabled" class="admin-surface">
        <p>{{ t('enableTheAppStoreToInstallTheDistributionsPodman') }}</p>
        <button class="primary" type="button" :disabled="busy || tracking" @click="change({ action: 'enable' }, { key: 'enableAppStore' })">{{ t('enableAppStore') }}</button>
      </section>
      <DataTable :label="t('catalogApps')" :rows="data.entries" compact>
        <template #default="{ rows }">
          <thead role="rowgroup">
            <tr role="row"><th role="columnheader" scope="col">{{ t('app2') }}</th><th role="columnheader" scope="col">{{ t('deployment') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th></tr>
          </thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="row in rows" :key="row.app">
              <th role="rowheader" scope="row">
                {{ row.name }} <span class="muted">{{ row.version }}</span>
                <details><summary>{{ t('catalogImage') }}</summary><code class="app-store-image">{{ row.image }}</code></details>
              </th>
              <td role="cell" :data-label="t('deployment')">
                <template v-if="row.installed">
                  <a :href="appUrl(row.installed.domain)" target="_blank" rel="noopener noreferrer">{{ row.installed.domain }}</a>
                  <StatusPill :tone="row.installed.active ? 'success' : undefined">
                    {{ row.installed.active ? t('running') : row.installed.running ? t('unavailable') : t('stopped') }}
                  </StatusPill>
                  <div v-if="row.installed.setup_required" class="muted">{{ t('setupProtected') }}</div>
                  <div class="muted">{{ t('volumeMibMibVolumeLimit', { volume_mib: row.installed.volume_mib }) }}</div>
                </template>
                <span v-else>{{ t('available') }}</span>
                <div v-if="row.backup" class="muted">{{ t('volumeBackupSaved') }}</div>
              </td>
              <td role="cell" :data-label="t('actions')">
                <div v-if="row.installed" class="actions app-store-actions">
                  <button v-if="row.installed.running" type="button" :disabled="busy || tracking" @click="change({ action: 'stop', app: row.app }, { key: 'stopNamedApp', name: row.name })">{{ t('stop') }}</button>
                  <button v-if="!row.installed.active" type="button" :disabled="busy || tracking" @click="change({ action: 'start', app: row.app }, { key: 'startNamedApp', name: row.name })">{{ t('start') }}</button>
                  <button v-if="row.installed.image !== row.image" type="button" :disabled="busy || tracking" @click="change({ action: 'update', app: row.app }, { key: 'updateNamedApp', name: row.name })">{{ t('update') }}</button>
                  <button type="button" :disabled="busy || tracking" @click="change({ action: 'backup', app: row.app }, { key: 'backUpApp', name: row.name })">{{ t('backUp') }}</button>
                  <button type="button" :disabled="busy" @click="readLogs(row)">{{ t('logs') }}</button>
                  <template v-if="row.installed.setup_required">
                    <button type="button" :disabled="busy || tracking" @click="readSetup(row)">{{ t('setupCredentials') }}</button>
                    <button type="button" :disabled="busy || tracking || !row.installed.active" @click="confirm(row, 'publish')">{{ t('makePublic') }}</button>
                  </template>
                  <button type="button" :disabled="busy || tracking" @click="confirm(row, 'remove')">{{ t('remove') }}</button>
                </div>
                <form v-else-if="data.enabled" class="actions app-store-actions" @submit.prevent="install(row)">
                  <input v-model="domains[row.app]" required maxlength="253" autocomplete="off" placeholder="app.example.com" :aria-label="t('domainForName', { name: row.name })">
                  <label>{{ t('volumeLimitMib') }}
                    <input v-model.number="volumeSizes[row.app]" type="number" required min="128" max="16384">
                  </label>
                  <button type="submit" :disabled="busy || tracking">{{ t('install') }}</button>
                  <button v-if="row.logs_available" type="button" :disabled="busy" @click="readLogs(row)">{{ t('logs') }}</button>
                </form>
              </td>
            </tr>
          </tbody>
        </template>
      </DataTable>
      <section v-if="setup" class="admin-surface">
        <h3>{{ t('nameSetupCredentials', { name: setup.name }) }}</h3>
        <p>{{ t('useTheseInTheBrowsersSignInPromptThen') }}</p>
        <dl><dt>{{ t('username') }}</dt><dd><code>{{ setup.username }}</code></dd><dt>{{ t('password') }}</dt><dd><code>{{ setup.password }}</code></dd></dl>
        <button type="button" @click="setup = undefined">{{ t('hideCredentials') }}</button>
      </section>
      <section v-if="logs" class="admin-surface">
        <h3>{{ t('nameLogs', { name: logs.name }) }}</h3>
        <pre class="app-store-logs">{{ logs.text || t('noLogEntries') }}</pre>
        <button type="button" @click="logs = undefined">{{ t('closeLogs') }}</button>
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
