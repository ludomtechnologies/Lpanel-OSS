<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { formatDate, useAction, useResource } from '../resource'

type Schedule = AdminSchema['ScheduleInput']
type Target = AdminSchema['S3Config'] | AdminSchema['SftpConfig']

const api = useAdminApi()
const toast = useToasts()
const schedules = useResource(api.backupSchedules, 'Could not load backup schedules.')
const target = useResource(api.backupTarget, 'Could not load the remote target.')
const restoreStatus = useResource(api.databaseRestoreStatus, 'Could not check database restore availability.')
const scheduleAction = useAction()
const targetAction = useAction()
const accountId = ref('')
const selected = computed(() => schedules.data.value?.find((row) => row.account_id === accountId.value))
const frequency = ref<Schedule['frequency']>('disabled')
const keep = ref(3)
const kind = ref<Target['kind']>('s3')
const prefix = ref('')
const region = ref('us-east-1')
const bucket = ref('')
const endpoint = ref('')
const accessKey = ref('')
const secretKey = ref('')
const host = ref('')
const port = ref(22)
const username = ref('')
const password = ref('')
const fingerprint = ref('')

watch(schedules.data, (rows) => {
  if (rows?.length && !rows.some((row) => row.account_id === accountId.value)) {
    accountId.value = rows[0]!.account_id
  }
})
watch(selected, (row) => {
  if (row) {
    frequency.value = row.frequency
    keep.value = row.keep
  }
})
watch(target.data, (current) => {
  if (!current) return
  kind.value = current.kind
  prefix.value = current.prefix ?? ''
  if (current.kind === 's3') {
    bucket.value = current.bucket
    endpoint.value = current.endpoint ?? ''
    region.value = current.region ?? 'us-east-1'
  } else {
    host.value = current.host
    port.value = current.port ?? 22
    username.value = current.username
    fingerprint.value = current.fingerprint
  }
})

function saveSchedule() {
  const id = accountId.value
  if (!id) return
  return scheduleAction.run(async (signal) => {
    const updated = await api.saveBackupSchedule(id, { frequency: frequency.value, keep: keep.value }, signal)
    if (signal.aborted) return
    schedules.data.value = schedules.data.value?.map((row) => row.account_id === id ? updated : row) ?? [updated]
    toast.show('Backup schedule saved.')
  }, 'Could not save the backup schedule.')
}

function clearCredentials() {
  accessKey.value = ''
  secretKey.value = ''
  password.value = ''
}

function saveTarget() {
  const body: Target = kind.value === 's3'
    ? { kind: 's3', prefix: prefix.value, bucket: bucket.value, region: region.value,
        endpoint: endpoint.value || null, access_key: accessKey.value, secret_key: secretKey.value }
    : { kind: 'sftp', prefix: prefix.value, host: host.value, port: port.value,
        username: username.value, fingerprint: fingerprint.value, password: password.value }
  return targetAction.run(async (signal) => {
    const saved = await api.saveBackupTarget(body, signal)
    if (signal.aborted) return
    clearCredentials()
    target.data.value = saved
    toast.show('Remote backup target saved.')
  }, 'Could not save the remote backup target.')
}

function removeTarget() {
  return targetAction.run(async (signal) => {
    await api.removeBackupTarget(signal)
    if (signal.aborted) return
    target.data.value = null
    clearCredentials()
    toast.show('Remote uploads disabled.')
  }, 'Could not remove the remote backup target.')
}
</script>

<template>
  <section>
    <PageHeader title="Backups" description="Manage automatic account backups, local retention, and off-server copies." />
    <p v-if="restoreStatus.data.value?.reason" class="notice" role="status">
      Database restore is unavailable because {{ restoreStatus.data.value.reason }}.
    </p>
    <ResourceState :pending="false" :error="restoreStatus.error.value" @retry="restoreStatus.refresh" />
    <section class="admin-surface">
      <h2>Account schedules</h2>
      <ResourceState :pending="schedules.pending.value" :error="schedules.error.value" @retry="schedules.refresh">
        <form v-if="selected" method="post" @submit.prevent="saveSchedule">
          <fieldset class="backup-fields" :disabled="scheduleAction.busy.value">
            <div class="form-grid">
              <label class="field">Hosting account
                <select v-model="accountId">
                  <option v-for="row in schedules.data.value" :key="row.account_id" :value="row.account_id">{{ row.username }}</option>
                </select>
              </label>
              <label class="field">Frequency
                <select v-model="frequency">
                  <option value="disabled">Manual only</option>
                  <option value="daily">Daily</option>
                  <option value="weekly">Weekly</option>
                </select>
              </label>
              <label class="field">Local archives to keep
                <input v-model.number="keep" type="number" min="1" max="30" step="1" required>
              </label>
            </div>
            <p v-if="selected.next_run_at">Next backup {{ formatDate(selected.next_run_at) }}</p>
            <button class="primary" type="submit">Save schedule</button>
          </fieldset>
        </form>
        <p v-else class="muted">No hosting accounts are available.</p>
      </ResourceState>
    </section>

    <section class="admin-surface remote-target">
      <h2>Remote backup target</h2>
      <p v-if="target.data.value">Uploading to {{ target.data.value.kind === 's3' ? target.data.value.bucket : target.data.value.host }}.</p>
      <p v-else-if="!target.pending.value && !target.error.value">Remote uploads are disabled.</p>
      <p>New backups are kept locally and copied to the configured target. Remote copies follow the retention policy on that destination.</p>
      <ResourceState :pending="target.pending.value" :error="target.error.value" @retry="target.refresh" />
      <form v-if="!target.pending.value" method="post" autocomplete="off" @submit.prevent="saveTarget">
          <fieldset class="backup-fields" :disabled="targetAction.busy.value">
            <div class="form-grid">
              <label class="field">Target type
                <select v-model="kind" @change="clearCredentials">
                  <option value="s3">S3-compatible storage</option>
                  <option value="sftp">SFTP</option>
                </select>
              </label>
              <label class="field">Remote prefix
                <input v-model.trim="prefix" maxlength="512">
                <small>For SFTP, enter an existing destination directory.</small>
              </label>
              <template v-if="kind === 's3'">
                <label class="field">Bucket<input v-model.trim="bucket" maxlength="63" required></label>
                <label class="field">Region<input v-model.trim="region" maxlength="64" required></label>
                <label class="field">Custom HTTPS endpoint<input v-model.trim="endpoint" type="url" placeholder="Use AWS S3 by default"></label>
                <label class="field">Access key<input v-model="accessKey" type="password" maxlength="256" required></label>
                <label class="field">Secret key<input v-model="secretKey" type="password" maxlength="256" required></label>
              </template>
              <template v-else>
                <label class="field">Host<input v-model.trim="host" required></label>
                <label class="field">Port<input v-model.number="port" type="number" min="1" max="65535" required></label>
                <label class="field">Username<input v-model.trim="username" maxlength="128" required></label>
                <label class="field">Password<input v-model="password" type="password" maxlength="1024" required></label>
                <label class="field">Host key fingerprint
                  <input v-model.trim="fingerprint" placeholder="SHA256:…" minlength="50" maxlength="50" required>
                </label>
              </template>
            </div>
            <div class="actions">
              <button class="primary" type="submit">Save target</button>
              <button v-if="target.data.value || target.error.value" type="button" @click="removeTarget">Disable uploads</button>
            </div>
          </fieldset>
      </form>
    </section>
  </section>
</template>

<style scoped>
.remote-target { margin-block-start: 1rem; }
.backup-fields { border: 0; margin: 0; min-inline-size: 0; padding: 0; }
.backup-fields .form-grid { margin-block-end: 1rem; }
</style>
