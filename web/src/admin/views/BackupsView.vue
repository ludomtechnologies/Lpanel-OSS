<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema, type BackupTargetInput } from '../api'
import { formatDate, useAction, useResource } from '../resource'

type Schedule = AdminSchema['ScheduleInput']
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
const kind = ref<BackupTargetInput['kind']>('s3')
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
const clientId = ref('')
const clientSecret = ref('')
const refreshToken = ref('')
const folderId = ref('')
const driveAuthorizationFailed = ref(false)
const destination = computed(() => {
  const current = target.data.value
  if (current?.kind === 'drive') return 'Google Drive'
  if (current?.kind === 's3') return current.bucket
  return current?.host
})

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
watch(target.data, (current, _, onCleanup) => {
  driveAuthorizationFailed.value = current?.kind === 'drive' && current.authorization_failed === true
  if (!current) return
  kind.value = current.kind
  prefix.value = 'prefix' in current ? current.prefix ?? '' : ''
  if (current.kind === 's3') {
    bucket.value = current.bucket
    endpoint.value = current.endpoint ?? ''
    region.value = current.region ?? 'us-east-1'
  } else if (current.kind === 'drive') {
    clientId.value = current.client_id
    folderId.value = current.folder_id
    const controller = new globalThis.AbortController()
    let checking = false
    const timer = globalThis.setInterval(async () => {
      if (checking || targetAction.busy.value) return
      checking = true
      try {
        const latest = await api.backupTarget(controller.signal)
        if (!controller.signal.aborted && target.data.value === current
          && latest?.kind === 'drive' && latest.client_id === current.client_id
          && latest.folder_id === current.folder_id) {
          driveAuthorizationFailed.value = latest.authorization_failed === true
        }
      } catch {
        // Keep the last known authorization state if the status request fails.
      } finally {
        checking = false
      }
    }, 30_000)
    onCleanup(() => {
      controller.abort()
      globalThis.clearInterval(timer)
    })
  } else {
    host.value = current.host
    port.value = current.port ?? (current.kind === 'sftp' ? 22 : 21)
    username.value = current.username
    if (current.kind === 'sftp') fingerprint.value = current.fingerprint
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
  clientSecret.value = ''
  refreshToken.value = ''
}

watch(kind, () => {
  clearCredentials()
  port.value = kind.value === 'sftp' ? 22 : 21
}, { flush: 'sync' })

function targetInput(): BackupTargetInput {
  const type = kind.value
  if (type === 's3') {
    return { kind: type, prefix: prefix.value, bucket: bucket.value, region: region.value,
      endpoint: endpoint.value || null, access_key: accessKey.value, secret_key: secretKey.value }
  }
  if (type === 'drive') {
    return { kind: type, client_id: clientId.value, ...(clientSecret.value ? { client_secret: clientSecret.value } : {}),
      refresh_token: refreshToken.value, folder_id: folderId.value }
  }
  const connection = { prefix: prefix.value, host: host.value, port: port.value,
    username: username.value, password: password.value }
  return type === 'sftp' ? { kind: type, ...connection, fingerprint: fingerprint.value } : { kind: type, ...connection }
}

function saveTarget() {
  const body = targetInput()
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
    <PageHeader title="Backups" description="Manage automatic account backups, local retention, and off-server copies.">
      <RouterLink :to="{ name: 'cpanel-import' }" class="button-link">Import from cPanel</RouterLink>
    </PageHeader>
    <p v-if="restoreStatus.data.value?.reason" class="notice" role="status">
      Database restore is unavailable because {{ restoreStatus.data.value.reason }}.
    </p>
    <ResourceState :pending="false" :error="restoreStatus.error.value" @retry="restoreStatus.refresh" />
    <section class="admin-surface">
      <h2 id="backup-schedules">Account schedules</h2>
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
      <h2 id="remote-backup-destination">Remote backup destination</h2>
      <p v-if="driveAuthorizationFailed" role="alert">Google Drive authorization failed. Authorize Drive access again and save the new refresh token below.</p>
      <p v-else-if="target.data.value?.kind === 'drive'">Google Drive is configured.</p>
      <p v-else-if="destination">Uploading to {{ destination }}.</p>
      <p v-else-if="!target.pending.value && !target.error.value">Remote uploads are disabled.</p>
      <p>New backups are kept locally and copied to the configured target.</p>
      <ResourceState :pending="target.pending.value" :error="target.error.value" @retry="target.refresh" />
      <form v-if="!target.pending.value" method="post" autocomplete="off" @submit.prevent="saveTarget">
          <fieldset class="backup-fields" :disabled="targetAction.busy.value">
            <div class="form-grid">
              <label class="field">Target type
                <select v-model="kind">
                  <option value="s3">S3-compatible storage</option>
                  <option value="sftp">SFTP</option>
                  <option value="ftps">FTPS (explicit TLS)</option>
                  <option value="ftp">FTP (unencrypted)</option>
                  <option value="drive">Google Drive</option>
                </select>
              </label>
              <label v-if="kind !== 'drive'" class="field">{{ kind === 's3' ? 'Remote prefix' : 'Destination directory' }}
                <input v-model.trim="prefix" maxlength="512">
                <small v-if="kind !== 's3'">Use an existing private directory. Leave blank to use the login directory.</small>
              </label>
              <template v-if="kind === 's3'">
                <label class="field">Bucket<input v-model.trim="bucket" maxlength="63" required></label>
                <label class="field">Region<input v-model.trim="region" maxlength="64" required></label>
                <label class="field">Custom HTTPS endpoint<input v-model.trim="endpoint" type="url" placeholder="Use AWS S3 by default"></label>
                <label class="field">Access key<input v-model="accessKey" type="password" maxlength="256" required></label>
                <label class="field">Secret key<input v-model="secretKey" type="password" maxlength="256" required></label>
              </template>
              <template v-else-if="kind === 'drive'">
                <label class="field">OAuth client ID<input v-model.trim="clientId" maxlength="256" required></label>
                <label class="field">OAuth client secret
                  <input v-model="clientSecret" type="password" maxlength="512">
                  <small v-if="target.data.value?.kind === 'drive' && target.data.value.client_id === clientId">Leave blank to keep the saved secret for this OAuth client.</small>
                </label>
                <label class="field">OAuth refresh token<input v-model="refreshToken" type="password" maxlength="2048" required></label>
                <label class="field">Drive folder ID<input v-model.trim="folderId" maxlength="256" required></label>
              </template>
              <template v-else>
                <label class="field">Host<input v-model.trim="host" required></label>
                <label class="field">Port<input v-model.number="port" type="number" min="1" max="65535" required></label>
                <label class="field">Username<input v-model.trim="username" maxlength="128" required></label>
                <label class="field">Password<input v-model="password" type="password" maxlength="1024" required></label>
                <label v-if="kind === 'sftp'" class="field">Host key fingerprint
                  <input v-model.trim="fingerprint" placeholder="SHA256:…" minlength="50" maxlength="50" required>
                </label>
              </template>
            </div>
            <p v-if="kind === 'ftp'">FTP sends the password and backup contents unencrypted.</p>
            <p v-if="kind === 'ftp' || kind === 'ftps'">The server must support passive transfers and MLSD directory listings.</p>
            <details v-if="kind === 'drive'">
              <summary>Set up Google Drive access</summary>
              <ol>
                <li>Enable the Drive API in your Google Cloud project. Create a web OAuth client and register the HTTPS URL for <code>developers.google.com/oauthplayground</code> as an authorized redirect URI.</li>
                <li>For an external OAuth app, set its publishing status to In production before obtaining the refresh token. Tokens issued for Drive access while the app is in Testing expire after seven days. If you already created a Testing token, obtain a new one after publishing.</li>
                <li>In the OAuth Playground settings, select offline access and use your own OAuth credentials. Under Drive API v3, authorize the scope ending in <code>drive.file</code> and exchange the authorization code for a refresh token.</li>
                <li>In the Playground, send a POST request over HTTPS to <code>www.googleapis.com/drive/v3/files</code> with a JSON body of <code>{"name":"LUDOM PANEL backups","mimeType":"application/vnd.google-apps.folder"}</code>. Use the returned <code>id</code> as the Drive folder ID.</li>
              </ol>
            </details>
            <p v-if="kind === 'ftp' || kind === 'ftps' || kind === 'drive'">Remote cleanup follows local retention and keeps the last verified recovery point for active accounts. Cleanup pauses when this destination is disabled or replaced.</p>
            <div class="actions">
              <button class="primary" type="submit">Save target</button>
              <button class="danger" v-if="target.data.value || target.error.value" type="button" @click="removeTarget">Disable uploads</button>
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
