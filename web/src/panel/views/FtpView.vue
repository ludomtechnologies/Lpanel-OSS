<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref, watch } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'

const api = useClientApi()
const toast = useToasts()
const accounts = useResource(api.accounts, t('couldNotLoadYourHostingAccounts'))
const accountId = ref<number>()
const account = computed(() => accounts.data.value?.find(({ id }) => id === accountId.value)
  ?? accounts.data.value?.[0])
const loadedAccount = ref<number>()
const logins = useResource(async (signal) => {
  const id = account.value?.id
  if (id === undefined) return null
  const result = await api.ftpLogins(id, signal)
  if (!signal.aborted) loadedAccount.value = id
  return result
}, t('couldNotLoadFtpAccounts'))
const data = computed(() => loadedAccount.value === account.value?.id ? logins.data.value : null)
const { busy, run } = useAction()
const name = ref('')
const editor = ref<ClientSchema['FtpInput']>()
const editing = ref(false)
const removing = ref<ClientSchema['FtpLogin']>()
const active = computed(() => account.value?.status === 'active' && data.value?.enabled)
const freeSites = computed(() => data.value?.sites.filter(({ domain }) =>
  !data.value?.accounts.some((login) => login.site === domain && login.name !== (editing.value ? name.value : undefined))) ?? [])

function closeEditor() {
  editor.value = undefined
  name.value = ''
  editing.value = false
}

watch(() => account.value?.id, () => {
  closeEditor()
  removing.value = undefined
  loadedAccount.value = undefined
  void logins.refresh()
})

function openEditor(login?: ClientSchema['FtpLogin']) {
  editing.value = login !== undefined
  name.value = login?.name ?? ''
  const site = login ? data.value?.sites.find(({ domain }) => domain === login.site) : freeSites.value[0]
  if (!site || !data.value) return
  editor.value = {
    site_id: site.id,
    password: '',
    quota_mb: Math.min(login?.quota_mb ?? 1024, data.value.max_quota_mb),
    quota_files: login?.quota_files ?? 10000,
    sessions: login?.sessions ?? 2,
  }
}

function save() {
  const id = account.value?.id
  if (id === undefined || !editor.value || !active.value) return
  const body = { ...editor.value }
  editor.value.password = ''
  const login = name.value
  const update = editing.value
  void run(async (signal) => {
    if (update) await api.updateFtpLogin(id, login, body, signal)
    else await api.createFtpLogin(id, { ...body, name: login }, signal)
    if (!signal.aborted && account.value?.id === id) {
      closeEditor()
      toast.show(update ? t('ftpAccountUpdated') : t('ftpAccountCreated'))
      await logins.refresh()
    }
  }, t('couldNotSaveTheFtpAccount'))
}

function remove() {
  const id = account.value?.id
  const login = removing.value
  if (id === undefined || !login) return
  void run(async (signal) => {
    await api.deleteFtpLogin(id, login.name, signal)
    if (!signal.aborted && account.value?.id === id) {
      removing.value = undefined
      toast.show(t('ftpAccountRemoved'))
      await logins.refresh()
    }
  }, t('couldNotRemoveTheFtpAccount'))
}
</script>

<template>
  <section>
    <PageHeader :title="t('ftpAccounts')" :description="t('manageFtpsAccessToPrivateStagingDirectories')" />
    <ResourceState :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
      <EmptyState v-if="!account" :title="t('youHaveNoHostingAccounts')" />
      <template v-else>
        <label class="field">{{ t('hostingAccount') }}
          <select :value="account.id" :disabled="busy" @change="accountId = Number(($event.target as HTMLSelectElement).value)">
            <option v-for="row in accounts.data.value" :key="row.id" :value="row.id">{{ row.username }}</option>
          </select>
        </label>
        <ResourceState :pending="logins.pending.value" :error="logins.error.value" @retry="logins.refresh">
          <template v-if="data">
            <section class="client-surface">
              <p v-if="data.enabled">{{ t('connectTo') }} <code>{{ data.host }}:{{ data.port }}</code> {{ t('usingExplicitFtpOverTlsAndPassive') }}</p>
              <p v-else>{{ t('ftpsIsDisabledOnThisServer') }}</p>
              <p v-if="active">{{ t('lengthOfLimitFtpAccountsEachSite', { length: data.accounts.length, limit: data.limit }) }}</p>
              <EmptyState v-if="!data.accounts.length" :title="t('noFtpAccounts')" />
              <ul v-else>
                <li v-for="login in data.accounts" :key="login.name">
                  <strong>{{ login.username }}</strong> · <code>{{ login.directory }}</code>
                  <p>{{ t('quotambMibQuotafilesFilesSessionsConcurrentSessions', { quotaMb: login.quota_mb, quotaFiles: login.quota_files, sessions: login.sessions }) }}</p>
                  <div class="actions">
                    <button v-if="active" type="button" :disabled="busy" @click="openEditor(login)">{{ t('editName', { name: login.name }) }}</button>
                    <button class="danger" type="button" :disabled="busy" @click="removing = login">{{ t('removeName', { name: login.name }) }}</button>
                  </div>
                </li>
              </ul>
              <button v-if="active && freeSites.length && data.accounts.length < data.limit && !editor" class="primary" type="button" @click="openEditor()">{{ t('addFtpAccount') }}</button>
            </section>
            <form v-if="editor && active" class="client-surface client-form" @submit.prevent="save">
              <h3>{{ editing ? t('editFtpAccount') : t('addFtpAccount') }}</h3>
              <fieldset :disabled="busy" class="form-grid form-scroll-area">
                <label class="field">{{ t('loginName') }}<input v-model="name" :readonly="editing" required maxlength="24" pattern="[a-z][a-z0-9\-]{0,23}"></label>
                <label class="field">{{ t('siteStagingDirectory') }}
                  <select v-model="editor.site_id" required>
                    <option v-for="site in freeSites" :key="site.id" :value="site.id">{{ `.lpanel-ftp/${site.domain}` }}</option>
                  </select>
                </label>
                <label class="field">{{ editing ? t('newPassword') : t('password') }}
                  <input v-model="editor.password" type="password" autocomplete="new-password" required minlength="16" maxlength="128" pattern="[!-~]{16,128}">
                </label>
                <label class="field">{{ t('diskQuotaMib') }}<input v-model.number="editor.quota_mb" type="number" required min="1" :max="data.max_quota_mb"></label>
                <label class="field">{{ t('fileQuota') }}<input v-model.number="editor.quota_files" type="number" required min="1" max="100000"></label>
                <label class="field">{{ t('concurrentSessions') }}<input v-model.number="editor.sessions" type="number" required min="1" max="4"></label>
              </fieldset>
              <div class="actions form-action-bar">
                <button class="primary" type="submit" :disabled="busy">{{ t('saveFtpAccount') }}</button>
                <button type="button" :disabled="busy" @click="closeEditor">{{ t('cancel') }}</button>
              </div>
            </form>
          </template>
        </ResourceState>
      </template>
    </ResourceState>
    <ConfirmDialog v-if="removing && !busy" :title="t('removeFtpAccount')" :message="removing.username" :action="t('remove')" danger @close="removing = undefined" @confirm="remove" />
  </section>
</template>
