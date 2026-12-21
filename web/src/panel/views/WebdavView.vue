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
const logins = useResource(async (signal) => {
  const id = account.value?.id
  if (id === undefined) return null
  return { id, result: await api.webdavLogins(id, signal) }
}, t('couldNotLoadWebdavAccounts'))
const data = computed(() => logins.data.value?.id === account.value?.id ? logins.data.value?.result : undefined)
const { busy, run } = useAction()
const editor = ref<ClientSchema['WebdavCreate']>()
const editing = ref(false)
const removing = ref<ClientSchema['WebdavLoginView']>()

watch(() => account.value?.id, () => {
  editor.value = undefined
  removing.value = undefined
  void logins.refresh()
})

function openEditor(login?: ClientSchema['WebdavLoginView']) {
  const siteId = login?.site_id ?? data.value?.sites[0]?.id
  if (siteId === undefined) return
  editing.value = login !== undefined
  editor.value = {
    name: login?.name ?? '',
    site_id: siteId,
    read_only: login?.read_only ?? true,
    password: '',
  }
}

function save() {
  const id = account.value?.id
  if (id === undefined || !editor.value) return
  const body = { ...editor.value }
  editor.value.password = ''
  const update = editing.value
  void run(async (signal) => {
    if (update) {
      await api.updateWebdavLogin(id, body.name, {
        read_only: body.read_only,
        password: body.password || null,
      }, signal)
    } else {
      await api.createWebdavLogin(id, body, signal)
    }
    if (!signal.aborted && account.value?.id === id) {
      editor.value = undefined
      toast.show(update ? t('webdavAccountUpdated') : t('webdavAccountCreated'))
      await logins.refresh()
    }
  }, t('couldNotSaveTheWebdavAccount'))
}

function remove() {
  const id = account.value?.id
  const login = removing.value
  if (id === undefined || !login) return
  void run(async (signal) => {
    await api.deleteWebdavLogin(id, login.name, signal)
    if (!signal.aborted && account.value?.id === id) {
      removing.value = undefined
      toast.show(t('webdavAccessRemoved'))
      await logins.refresh()
    }
  }, t('couldNotRemoveTheWebdavAccount'))
}
</script>

<template>
  <section>
    <PageHeader :title="t('webdavAccounts')" :description="t('giveAWebdavClientAccessToA')" />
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
              <p v-if="data.logins.length">{{ t('useTheHttpsUrlUsernameAndPassword') }}</p>
              <p v-if="account.status !== 'active'">{{ t('webdavAccessIsPausedWhileThisHosting') }}</p>
              <p v-else-if="!data.sites.length">{{ t('enableHttpsOnOneOfYourSites') }}</p>
              <EmptyState v-if="!data.logins.length" :title="t('noWebdavAccounts')" />
              <ul v-else>
                <li v-for="login in data.logins" :key="login.name">
                  <strong>{{ login.name }}</strong> · {{ login.read_only ? t('readOnly') : t('readAndWrite') }}
                  <span v-if="!login.available"> {{ t('unavailable2') }}</span>
                  <p><code>{{ login.url }}</code></p>
                  <p>{{ t('folderInYourHomeDirectory') }} <code>{{ login.directory }}</code></p>
                  <details v-if="login.csrf_token">
                    <summary>{{ t('writeAccessToken') }}</summary>
                    <p>{{ t('useAWebdavClientThatCanSend') }} <code>X-CSRF-Token</code> {{ t('toThisValueForWriteRequests') }}</p>
                    <p><code>{{ login.csrf_token }}</code></p>
                  </details>
                  <div class="actions">
                    <button type="button" :disabled="busy" @click="openEditor(login)">{{ t('editName', { name: login.name }) }}</button>
                    <button class="danger" type="button" :disabled="busy" @click="removing = login">{{ t('removeName', { name: login.name }) }}</button>
                  </div>
                </li>
              </ul>
              <p v-if="data.logins.length >= data.limit">{{ t('thisHostingAccountHasReachedItsWebdav') }}</p>
              <button v-if="account.status === 'active' && data.sites.length && data.logins.length < data.limit && !editor"
                      class="primary" type="button" :disabled="busy" @click="openEditor()">{{ t('addWebdavAccount') }}</button>
            </section>
            <form v-if="editor" class="client-surface client-form" @submit.prevent="save">
              <h3>{{ editing ? t('editWebdavAccount') : t('addWebdavAccount') }}</h3>
              <fieldset :disabled="busy" class="form-grid form-scroll-area">
                <label class="field">{{ t('username') }}
                  <input v-model="editor.name" :readonly="editing" required maxlength="24" pattern="[a-z][a-z0-9\-]{0,23}">
                </label>
                <label v-if="!editing" class="field">{{ t('httpsSite') }}
                  <select v-model="editor.site_id" required>
                    <option v-for="site in data.sites" :key="site.id" :value="site.id">{{ site.domain }}</option>
                  </select>
                </label>
                <label class="field">{{ t('access') }}
                  <select v-model="editor.read_only">
                    <option :value="true">{{ t('readOnly') }}</option>
                    <option :value="false">{{ t('readAndWrite') }}</option>
                  </select>
                </label>
                <label class="field">{{ editing ? t('newPasswordOptional') : t('password') }}
                  <input v-model="editor.password" type="password" autocomplete="new-password" :required="!editing" minlength="16" maxlength="128" pattern="[!-~]{16,128}">
                  <small>{{ t('use16128PrintableAsciiCharactersWithout') }}</small>
                </label>
              </fieldset>
              <div class="actions form-action-bar">
                <button class="primary" type="submit" :disabled="busy">{{ t('saveWebdavAccount') }}</button>
                <button type="button" :disabled="busy" @click="editor = undefined">{{ t('cancel') }}</button>
              </div>
            </form>
          </template>
        </ResourceState>
      </template>
    </ResourceState>
    <ConfirmDialog v-if="removing && !busy" :title="t('removeWebdavAccess')"
                   :message="t('theFilesInDirectoryWillStayIn', { directory: removing.directory })"
                   :action="t('removeAccess')" danger @close="removing = undefined" @confirm="remove" />
  </section>
</template>
