<script setup lang="ts">
import { t } from '../../shared/i18n'

import { computed, ref, watch } from 'vue'

import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema, type BackupTargetInput } from '../api'
import { formatDate, useAction, useResource } from '../resource'

type Schedule = AdminSchema['ScheduleInput']
const api = useAdminApi()
const toast = useToasts()
const schedules = useResource(api.backupSchedules, () => t('couldNotLoadBackupSchedules'))
const target = useResource(api.backupTarget, () => t('couldNotLoadTheRemoteTarget'))
const restoreStatus = useResource(api.databaseRestoreStatus, () => t('couldNotCheckDatabaseRestoreAvailability'))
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
  if (current?.kind === 'drive') return t('googleDrive')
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
    toast.show(t('backupScheduleSaved'))
  }, t('couldNotSaveTheBackupSchedule'))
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
    toast.show(t('remoteBackupTargetSaved'))
  }, t('couldNotSaveTheRemoteBackupTarget'))
}

function removeTarget() {
  return targetAction.run(async (signal) => {
    await api.removeBackupTarget(signal)
    if (signal.aborted) return
    target.data.value = null
    clearCredentials()
    toast.show(t('remoteUploadsDisabled'))
  }, t('couldNotRemoveTheRemoteBackupTarget'))
}
</script>

<template>
  <section>
    <PageHeader :title="t('backups')" :description="t('manageAutomaticAccountBackupsLocalRetentionAndOffServer')">
      <RouterLink :to="{ name: 'cpanel-import' }" class="button-link">{{ t('importFromCpanel') }}</RouterLink>
    </PageHeader>
    <p v-if="restoreStatus.data.value?.reason" class="notice" role="status">
      {{ t('databaseRestoreIsUnavailableBecauseReason', { reason: restoreStatus.data.value.reason }) }}
    </p>
    <ResourceState :pending="false" :error="restoreStatus.error.value" @retry="restoreStatus.refresh" />
    <section class="admin-surface">
      <h2 id="backup-schedules">{{ t('accountSchedules') }}</h2>
      <ResourceState :pending="schedules.pending.value" :error="schedules.error.value" @retry="schedules.refresh">
        <form v-if="selected" method="post" @submit.prevent="saveSchedule">
          <fieldset class="backup-fields" :disabled="scheduleAction.busy.value">
            <div class="form-grid">
              <label class="field">{{ t('hostingAccount') }}
                <select v-model="accountId">
                  <option v-for="row in schedules.data.value" :key="row.account_id" :value="row.account_id">{{ row.username }}</option>
                </select>
              </label>
              <label class="field">{{ t('frequency') }}
                <select v-model="frequency">
                  <option value="disabled">{{ t('manualOnly') }}</option>
                  <option value="daily">{{ t('daily') }}</option>
                  <option value="weekly">{{ t('weekly') }}</option>
                </select>
              </label>
              <label class="field">{{ t('localArchivesToKeep') }}
                <input v-model.number="keep" type="number" min="1" max="30" step="1" required>
              </label>
            </div>
            <p v-if="selected.next_run_at">{{ t('nextBackupValue', { value: formatDate(selected.next_run_at) }) }}</p>
            <button class="primary" type="submit">{{ t('saveSchedule') }}</button>
          </fieldset>
        </form>
        <p v-else class="muted">{{ t('noHostingAccountsAreAvailable') }}</p>
      </ResourceState>
    </section>

    <section class="admin-surface remote-target">
      <h2 id="remote-backup-destination">{{ t('remoteBackupDestination') }}</h2>
      <p v-if="driveAuthorizationFailed" role="alert">{{ t('googleDriveAuthorizationFailedAuthorizeDriveAccessAgainAnd') }}</p>
      <p v-else-if="target.data.value?.kind === 'drive'">{{ t('googleDriveIsConfigured') }}</p>
      <p v-else-if="destination">{{ t('uploadingToDestination', { destination }) }}</p>
      <p v-else-if="!target.pending.value && !target.error.value">{{ t('remoteUploadsAreDisabled') }}</p>
      <p>{{ t('newBackupsAreKeptLocallyAndCopiedToThe') }}</p>
      <ResourceState :pending="target.pending.value" :error="target.error.value" @retry="target.refresh" />
      <form v-if="!target.pending.value" method="post" autocomplete="off" @submit.prevent="saveTarget">
          <fieldset class="backup-fields" :disabled="targetAction.busy.value">
            <div class="form-grid">
              <label class="field">{{ t('targetType') }}
                <select v-model="kind">
                  <option value="s3">{{ t('s3CompatibleStorage') }}</option>
                  <option value="sftp">SFTP</option>
                  <option value="ftps">{{ t('ftpsExplicitTls') }}</option>
                  <option value="ftp">{{ t('ftpUnencrypted') }}</option>
                  <option value="drive">{{ t('googleDrive') }}</option>
                </select>
              </label>
              <label v-if="kind !== 'drive'" class="field">{{ kind === 's3' ? t('remotePrefix') : t('destinationDirectory') }}
                <input v-model.trim="prefix" maxlength="512">
                <small v-if="kind !== 's3'">{{ t('useAnExistingPrivateDirectoryLeaveBlankToUse') }}</small>
              </label>
              <template v-if="kind === 's3'">
                <label class="field">{{ t('bucket') }}<input v-model.trim="bucket" maxlength="63" required></label>
                <label class="field">{{ t('region') }}<input v-model.trim="region" maxlength="64" required></label>
                <label class="field">{{ t('customHttpsEndpoint') }}<input v-model.trim="endpoint" type="url" :placeholder="t('useAwsS3ByDefault')"></label>
                <label class="field">{{ t('accessKey') }}<input v-model="accessKey" type="password" maxlength="256" required></label>
                <label class="field">{{ t('secretKey') }}<input v-model="secretKey" type="password" maxlength="256" required></label>
              </template>
              <template v-else-if="kind === 'drive'">
                <label class="field">{{ t('oauthClientId') }}<input v-model.trim="clientId" maxlength="256" required></label>
                <label class="field">{{ t('oauthClientSecret') }}
                  <input v-model="clientSecret" type="password" maxlength="512">
                  <small v-if="target.data.value?.kind === 'drive' && target.data.value.client_id === clientId">{{ t('leaveBlankToKeepTheSavedSecretForThis') }}</small>
                </label>
                <label class="field">{{ t('oauthRefreshToken') }}<input v-model="refreshToken" type="password" maxlength="2048" required></label>
                <label class="field">{{ t('driveFolderId') }}<input v-model.trim="folderId" maxlength="256" required></label>
              </template>
              <template v-else>
                <label class="field">{{ t('host') }}<input v-model.trim="host" required></label>
                <label class="field">{{ t('port2') }}<input v-model.number="port" type="number" min="1" max="65535" required></label>
                <label class="field">{{ t('username') }}<input v-model.trim="username" maxlength="128" required></label>
                <label class="field">{{ t('password') }}<input v-model="password" type="password" maxlength="1024" required></label>
                <label v-if="kind === 'sftp'" class="field">{{ t('hostKeyFingerprint') }}
                  <input v-model.trim="fingerprint" :placeholder="t('sha2562')" minlength="50" maxlength="50" required>
                </label>
              </template>
            </div>
            <p v-if="kind === 'ftp'">{{ t('ftpSendsThePasswordAndBackupContentsUnencrypted') }}</p>
            <p v-if="kind === 'ftp' || kind === 'ftps'">{{ t('theServerMustSupportPassiveTransfersAndMlsdDirectory') }}</p>
            <details v-if="kind === 'drive'">
              <summary>{{ t('setUpGoogleDriveAccess') }}</summary>
              <ol>
                <li>{{ t('enableTheDriveApiInYourGoogleCloudProject') }} <code>{{ t('developersGoogleComOauthplayground') }}</code> {{ t('asAnAuthorizedRedirectUri') }}</li>
                <li>{{ t('forAnExternalOauthAppSetItsPublishingStatus') }}</li>
                <li>{{ t('inTheOauthPlaygroundSettingsSelectOfflineAccessAnd') }} <code>{{ t('driveFile') }}</code> {{ t('andExchangeTheAuthorizationCodeForARefreshToken') }}</li>
                <li>{{ t('inThePlaygroundSendAPostRequestOverHttps') }} <code>{{ t('wwwGoogleapisComDriveV3Files') }}</code> {{ t('withAJsonBodyOf') }} <code>{{ t('nameLudomPanelBackupsMimetypeApplicationVndGoogleApps') }}</code>{{ t('useTheReturned') }} <code>{{ t('id') }}</code> {{ t('asTheDriveFolderId') }}</li>
              </ol>
            </details>
            <p v-if="kind === 'ftp' || kind === 'ftps' || kind === 'drive'">{{ t('remoteCleanupFollowsLocalRetentionAndKeepsTheLast') }}</p>
            <div class="actions">
              <button class="primary" type="submit">{{ t('saveTarget') }}</button>
              <button class="danger" v-if="target.data.value || target.error.value" type="button" @click="removeTarget">{{ t('disableUploads') }}</button>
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
