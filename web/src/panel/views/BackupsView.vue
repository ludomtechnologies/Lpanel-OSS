<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { formatDate, useAction, useResource } from '../../shared/resource'
import { useClientApi, type ClientSchema } from '../api'
import { restoreOptions, restoreSummary } from '../restore-flow'
import { wizardError } from '../../shared/wizard'
import WizardCard from '../../shared/components/WizardCard.vue'

type Account = ClientSchema['BackupAccountView']
type Archive = ClientSchema['ArchiveView']

const props = defineProps<{ accountId?: number }>()
const api = useClientApi()
const { data, pending, error, refresh } = useResource(api.backups, 'Could not load backups.', { keepDataOnError: true })
const accounts = computed(() => data.value?.filter(({ id }) => props.accountId === undefined || id === String(props.accountId)))
const restoreStatus = useResource(api.databaseRestoreStatus, 'Could not check database restore availability.')
const databaseRestoreAvailable = computed(() => !restoreStatus.pending.value && restoreStatus.data.value?.reason === null)
const { busy, run } = useAction()
const latestJob = ref<{ id: string; label: string }>()
const restoreError = ref('')
const restoring = ref<{ account: Account; archive: Archive }>()
const database = ref('')
const password = ref('')
const confirmingRestore = ref(false)
const restoreMessage = computed(() => restoring.value ? restoreSummary(restoring.value.account.username,
  formatDate(restoring.value.archive.created_at),
  restoring.value.archive.databases.find(({ id }) => id === database.value)?.name) : '')
watch([accounts, pending], ([accounts, loading], _, onCleanup) => {
  if (loading || !accounts?.some((account) => account.backups.some(isPending))) return
  const timer = globalThis.setTimeout(refresh, 3_000)
  onCleanup(() => globalThis.clearTimeout(timer))
})

function isPending(archive: Archive) {
  return archive.status === 'queued' || archive.status === 'running'
}

function create(account: Account) {
  return run(async (signal) => {
    const job = await api.createBackup(account.id, signal)
    if (signal.aborted) return
    latestJob.value = { id: job.job_id, label: 'Backup queued.' }
    await refresh()
  }, 'Could not queue the backup.')
}

function chooseRestore(account: Account, archive: Archive) {
  restoreError.value = ''
  restoring.value = { account, archive }
  database.value = ''
  password.value = ''
}

function closeRestore() {
  confirmingRestore.value = false
  restoring.value = undefined
  database.value = ''
  password.value = ''
}

function restore() {
  const selection = restoring.value
  if (!selection || (database.value && !databaseRestoreAvailable.value)) return
  confirmingRestore.value = false
  return run(async (signal) => {
    const body = database.value ? { database_id: database.value, password: password.value } : {}
    try {
      const job = await api.restoreBackup(selection.account.id, selection.archive.id, body, signal)
      if (signal.aborted) return
      closeRestore()
      latestJob.value = { id: job.job_id, label: 'Restore queued.' }
    } catch (error) {
      if (!signal.aborted) restoreError.value = wizardError(error, 'Check that the backup is ready and the database password is current, then try again.')
    }
  }, 'Could not start the restore. Check the backup and try again.', false)
}

async function refreshBackups() {
  await Promise.all([refresh(), restoreStatus.refresh()])
}

function size(bytes: number) {
  const megabytes = bytes / (1024 * 1024)
  return megabytes < 0.1 ? '< 0.1 MiB' : `${megabytes.toLocaleString(undefined, { maximumFractionDigits: 1 })} MiB`
}

const labels = { queued: 'Queued', running: 'In progress', ok: 'Ready', failed: 'Failed' }
const remoteLabels = { disabled: '—', pending: 'Uploading', uploaded: 'Uploaded', failed: 'Upload failed' }
</script>

<template>
  <section>
    <PageHeader title="Backups" description="Create an archive of your account files and databases, download it, or restore its contents.">
      <a class="button-link" href="#backup-dates">Restore a backup</a>
      <button type="button" :disabled="pending || busy" @click="refreshBackups">Refresh</button>
    </PageHeader>
    <p v-if="restoreStatus.data.value?.reason" class="notice" role="status">
      Database restore is unavailable because {{ restoreStatus.data.value.reason }}.
    </p>
    <ResourceState :pending="false" :error="restoreStatus.error.value" @retry="restoreStatus.refresh" />
    <p v-if="latestJob" class="notice" role="status">
      {{ latestJob.label }} <RouterLink :to="{ name: 'job', params: { id: latestJob.id } }">View job</RouterLink>
    </p>
    <WizardCard v-if="restoring" class="backup-form" focus-on-open :steps="['Choose a date', 'Choose what to restore', 'Confirm']"
      :step="confirmingRestore ? 2 : 1" :error="restoreError">
    <form method="post" @submit.prevent="confirmingRestore = true">
      <h2>Restore {{ restoring.account.username }}</h2>
      <p>From the backup created {{ formatDate(restoring.archive.created_at) }}.</p>
      <div class="form-scroll-area">
        <label class="field">Restore contents
          <select v-model="database" :disabled="busy" @change="password = ''">
            <option value="">Files in this hosting account</option>
            <option v-for="item in restoreOptions(restoring.archive, databaseRestoreAvailable)" :key="item.id" :value="item.id"
              :disabled="item.disabled">{{ item.name }}</option>
          </select>
        </label>
        <label v-if="database" class="field">Current database password
          <input v-model="password" type="password" autocomplete="off" minlength="16" maxlength="128" required :disabled="busy">
        </label>
        <p>To recover files and a database, restore each from the same date. File restores cover the hosting account.</p>
      </div>
      <div class="actions form-action-bar">
        <button class="primary" type="submit" :disabled="busy || (!!database && !databaseRestoreAvailable)">Restore {{ database ? 'database' : 'files' }}</button>
        <button type="button" :disabled="busy" @click="closeRestore">Cancel</button>
      </div>
    </form>
    </WizardCard>
    <ConfirmDialog v-if="restoring && confirmingRestore" :title="`Confirm restore for ${restoring.account.username}`"
      :message="restoreMessage" :action="database ? 'Confirm database restore' : 'Confirm file restore'"
      verification="RESTORE" danger @close="confirmingRestore = false" @confirm="restore" />

    <h2 id="backup-dates">Available backup dates</h2>
    <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
      <EmptyState v-if="!accounts?.length" title="You have no hosting accounts." />
      <section v-for="account in accounts" :key="account.id" class="surface backup-account">
        <div class="backup-heading">
          <div><h2>{{ account.username }}</h2><small>To restore, choose a backup date below.</small></div>
          <button class="primary" type="button"
            :disabled="busy || !account.available || account.backups.some(isPending)" @click="create(account)">Create backup</button>
        </div>
        <DataTable v-if="account.backups.length" :label="`Backups for ${account.username}`">
          <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Created</th><th role="columnheader" scope="col">Status</th><th role="columnheader" scope="col">Type</th><th role="columnheader" scope="col">Size</th><th role="columnheader" scope="col">Remote copy</th><th role="columnheader" scope="col">Actions</th></tr></thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="archive in account.backups" :key="archive.id">
              <td role="cell" data-label="Created">{{ formatDate(archive.created_at) }}</td>
              <td role="cell" data-label="Status">
                <RouterLink :to="{ name: 'job', params: { id: archive.job_id } }">{{ labels[archive.status] }}</RouterLink>
                <ul v-if="archive.databases.some((item) => item.restore_unsupported_reason || item.restore_storage_warning)">
                  <template v-for="item in archive.databases" :key="item.id">
                    <li v-if="item.restore_unsupported_reason"><strong>{{ item.name }}</strong> — Restore not supported for this database because {{ item.restore_unsupported_reason }}.</li>
                    <li v-if="item.restore_storage_warning"><strong>{{ item.name }}</strong> — Restore was unavailable at backup time because {{ item.restore_storage_warning }}.</li>
                  </template>
                </ul>
              </td>
              <td role="cell" data-label="Type">{{ archive.size_bytes ? (archive.base_archive ? 'Incremental' : 'Full') : '—' }}</td>
              <td role="cell" data-label="Size">{{ archive.size_bytes ? size(archive.size_bytes) : '—' }}</td>
              <td role="cell" data-label="Remote copy">{{ remoteLabels[archive.remote_status] }}</td>
              <td role="cell" data-label="Actions">
                <div v-if="archive.size_bytes" class="actions">
                  <a :href="`/api/client/backups/${account.id}/${archive.id}/download`">Download</a>
                  <a v-if="archive.base_archive" :href="`/api/client/backups/${account.id}/${archive.base_archive}/download`">Download required full backup</a>
                  <button type="button" :disabled="busy || !account.active || !account.available || account.backups.some(isPending)"
                    @click="chooseRestore(account, archive)">Restore</button>
                </div>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <EmptyState v-else title="No backups yet." />
      </section>
    </ResourceState>
  </section>
</template>

<style scoped>
.backup-account, .backup-form { margin-block: 1rem; }
.backup-heading { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 1rem; margin-block-end: 1rem; }
.backup-heading h2 { margin: 0; }
.backup-form .field { max-width: 24rem; }
@media (max-width: 800px) {
  .backup-heading {
    position: sticky;
    z-index: 1;
    inset-block-start: var(--top-bar-height);
    padding-block: var(--space-2);
    background: var(--surface);
  }
}
</style>
