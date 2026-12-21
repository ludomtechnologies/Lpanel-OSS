<script setup lang="ts">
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
const accounts = useResource(api.accounts, 'Could not load your hosting accounts.')
const accountId = ref<number>()
const account = computed(() => accounts.data.value?.find(({ id }) => id === accountId.value)
  ?? accounts.data.value?.[0])
const logins = useResource(async (signal) => {
  const id = account.value?.id
  if (id === undefined) return null
  return { id, result: await api.webdavLogins(id, signal) }
}, 'Could not load WebDAV accounts.')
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
      toast.show(update ? 'WebDAV account updated.' : 'WebDAV account created.')
      await logins.refresh()
    }
  }, 'Could not save the WebDAV account.')
}

function remove() {
  const id = account.value?.id
  const login = removing.value
  if (id === undefined || !login) return
  void run(async (signal) => {
    await api.deleteWebdavLogin(id, login.name, signal)
    if (!signal.aborted && account.value?.id === id) {
      removing.value = undefined
      toast.show('WebDAV access removed.')
      await logins.refresh()
    }
  }, 'Could not remove the WebDAV account.')
}
</script>

<template>
  <section>
    <PageHeader title="WebDAV accounts" description="Give a WebDAV client access to a private folder in your hosting account." />
    <ResourceState :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
      <EmptyState v-if="!account" title="You have no hosting accounts." />
      <template v-else>
        <label class="field">Hosting account
          <select :value="account.id" :disabled="busy" @change="accountId = Number(($event.target as HTMLSelectElement).value)">
            <option v-for="row in accounts.data.value" :key="row.id" :value="row.id">{{ row.username }}</option>
          </select>
        </label>
        <ResourceState :pending="logins.pending.value" :error="logins.error.value" @retry="logins.refresh">
          <template v-if="data">
            <section class="client-surface">
              <p v-if="data.logins.length">Use the HTTPS URL, username, and password in your WebDAV client. Transfers are limited to 16 MiB per file.</p>
              <p v-if="account.status !== 'active'">WebDAV access is paused while this hosting account is unavailable.</p>
              <p v-else-if="!data.sites.length">Enable HTTPS on one of your sites to add a WebDAV account.</p>
              <EmptyState v-if="!data.logins.length" title="No WebDAV accounts" />
              <ul v-else>
                <li v-for="login in data.logins" :key="login.name">
                  <strong>{{ login.name }}</strong> · {{ login.read_only ? 'Read only' : 'Read and write' }}
                  <span v-if="!login.available"> · Unavailable</span>
                  <p><code>{{ login.url }}</code></p>
                  <p>Folder in your home directory <code>{{ login.directory }}</code></p>
                  <details v-if="login.csrf_token">
                    <summary>Write access token</summary>
                    <p>Use a WebDAV client that can send a custom header. Set <code>X-CSRF-Token</code> to this value for write requests.</p>
                    <p><code>{{ login.csrf_token }}</code></p>
                  </details>
                  <div class="actions">
                    <button type="button" :disabled="busy" @click="openEditor(login)">Edit {{ login.name }}</button>
                    <button class="danger" type="button" :disabled="busy" @click="removing = login">Remove {{ login.name }}</button>
                  </div>
                </li>
              </ul>
              <p v-if="data.logins.length >= data.limit">This hosting account has reached its WebDAV account limit.</p>
              <button v-if="account.status === 'active' && data.sites.length && data.logins.length < data.limit && !editor"
                      class="primary" type="button" :disabled="busy" @click="openEditor()">Add WebDAV account</button>
            </section>
            <form v-if="editor" class="client-surface client-form" @submit.prevent="save">
              <h3>{{ editing ? 'Edit WebDAV account' : 'Add WebDAV account' }}</h3>
              <fieldset :disabled="busy" class="form-grid form-scroll-area">
                <label class="field">Username
                  <input v-model="editor.name" :readonly="editing" required maxlength="24" pattern="[a-z][a-z0-9\-]{0,23}">
                </label>
                <label v-if="!editing" class="field">HTTPS site
                  <select v-model="editor.site_id" required>
                    <option v-for="site in data.sites" :key="site.id" :value="site.id">{{ site.domain }}</option>
                  </select>
                </label>
                <label class="field">Access
                  <select v-model="editor.read_only">
                    <option :value="true">Read only</option>
                    <option :value="false">Read and write</option>
                  </select>
                </label>
                <label class="field">{{ editing ? 'New password (optional)' : 'Password' }}
                  <input v-model="editor.password" type="password" autocomplete="new-password" :required="!editing" minlength="16" maxlength="128" pattern="[!-~]{16,128}">
                  <small>Use 16–128 printable ASCII characters without spaces.</small>
                </label>
              </fieldset>
              <div class="actions form-action-bar">
                <button class="primary" type="submit" :disabled="busy">Save WebDAV account</button>
                <button type="button" :disabled="busy" @click="editor = undefined">Cancel</button>
              </div>
            </form>
          </template>
        </ResourceState>
      </template>
    </ResourceState>
    <ConfirmDialog v-if="removing && !busy" title="Remove WebDAV access?"
                   :message="`The files in ${removing.directory} will stay in your home directory.`"
                   action="Remove access" danger @close="removing = undefined" @confirm="remove" />
  </section>
</template>
