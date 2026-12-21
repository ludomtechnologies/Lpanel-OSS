<script setup lang="ts">
import { t } from '../i18n'
import { computed, nextTick, ref } from 'vue'

import { checkResponse, responseData, usePanelApi } from '../api/panel'
import type { components } from '../api/schema'
import AppDialog from '../components/AppDialog.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import DataTable from '../components/DataTable.vue'
import EmptyState from '../components/EmptyState.vue'
import PageHeader from '../components/PageHeader.vue'
import ResourceState from '../components/PanelResourceState.vue'
import StatusPill from '../components/StatusPill.vue'
import { useConfirmation } from '../confirmation'
import { formatDate, useAction, useResource } from '../resource'
import { useToasts } from '../toasts'

type Key = components['schemas']['ApiKeyView']
type Area = components['schemas']['ApiKeyArea']['area']
type Access = components['schemas']['ApiKeyArea']['permissions'][number]

const areaNames: Record<Area, string> = {
  get accounts() { return t('hostingAccounts') },
  get apps() { return t('appsAndRuntimes') },
  get audit() { return t('auditLog') },
  get backups() { return t('backups') },
  get databases() { return t('databases') },
  dns: 'DNS',
  get files() { return t('files') },
  get firewall() { return t('firewall') },
  get guard() { return t('guard') },
  get identity() { return t('accountIdentity') },
  get jobs() { return t('jobs') },
  get mail() { return t('mail') },
  get monitoring() { return t('monitoringAndUptime') },
  get orders() { return t('orders') },
  get plans() { return t('plans') },
  get servers() { return t('servers') },
  get sites() { return t('sitesAndSsl') },
  get system() { return t('panelSettingsToolsAndUpdates') },
}
const permissionNames = { get read() { return t('readOnly2') }, get full() { return t('fullAccess') } }

const { client } = usePanelApi()
const { data, pending, error, refresh } = useResource(
  async (signal) => responseData(await client.GET('/api/auth/api-keys', { signal })),
  t('couldNotLoadApiKeys'),
  { keepDataOnError: true },
)
const { busy, run } = useAction()
const toast = useToasts()
const { confirmation, confirmAction, closeConfirmation } = useConfirmation()

const createOpen = ref(false)
const name = ref('')
const expiresAt = ref('')
const allowedIps = ref('')
const selections = ref<Partial<Record<Area, Access | ''>>>({})
const reveal = ref('')
const secretInput = ref<globalThis.HTMLInputElement>()
const formError = ref('')
const hasScope = computed(() => Object.values(selections.value).some(Boolean))

function openCreation() {
  const expiry = new Date()
  expiry.setDate(expiry.getDate() + 30)
  expiresAt.value = new Date(expiry.getTime() - expiry.getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
  name.value = ''
  allowedIps.value = ''
  selections.value = {}
  formError.value = ''
  createOpen.value = true
}

function closeCreation() {
  if (busy.value) return
  reveal.value = ''
  createOpen.value = false
}

function createKey() {
  formError.value = ''
  const expiry = new Date(expiresAt.value)
  if (!Number.isFinite(expiry.getTime()) || expiry.getTime() <= Date.now()) {
    formError.value = t('setAnExpiryTimeInTheFuture')
    return
  }
  const scopes: components['schemas']['ApiKeyCreate']['scopes'] = {}
  for (const [area, access] of Object.entries(selections.value)) {
    if (access) scopes[area] = access
  }
  return run(async (signal) => {
    const created = responseData(await client.POST('/api/auth/api-keys', {
      signal,
      body: {
        name: name.value.trim(),
        scopes,
        expires_at: expiry.toISOString(),
        allowed_ips: allowedIps.value.split(/[\n,]+/).map((ip) => ip.trim()).filter(Boolean),
      },
    }))
    if (signal.aborted) return
    reveal.value = created.token
    if (data.value) data.value = { ...data.value, keys: [created.metadata, ...data.value.keys] }
    void refresh()
    await nextTick()
    secretInput.value?.focus?.()
    secretInput.value?.select?.()
  }, t('couldNotCreateTheApiKey'))
}

async function copyKey() {
  try {
    await globalThis.navigator.clipboard.writeText(reveal.value)
    toast.show(t('apiKeyCopied'))
  } catch {
    secretInput.value?.focus?.()
    secretInput.value?.select?.()
    toast.show(t('copyTheSelectedKeyManually'), 'error')
  }
}

function revoke(key: Key) {
  confirmation.value = {
    title: t('revokeName', { name: key.name }),
    message: t('requestsUsingThisKeyWillBeDenied'),
    action: t('revokeKey'),
    danger: true,
    run: () => run(async (signal) => {
      checkResponse(await client.DELETE('/api/auth/api-keys/{key_id}', {
        params: { path: { key_id: key.id } },
        signal,
      }))
      if (signal.aborted) return
      if (data.value) data.value = { ...data.value, keys: data.value.keys.filter(({ id }) => id !== key.id) }
      void refresh()
      toast.show(t('apiKeyRevoked'))
    }, t('couldNotRevokeTheApiKey')),
  }
}

function describeScopes(key: Key) {
  return data.value?.areas.flatMap(({ area }) => {
    const access = key.scopes[area]
    return access ? [`${areaNames[area]} (${permissionNames[access]})`] : []
  }).join(', ')
}
</script>

<template>
  <section>
    <PageHeader :title="t('apiKeys')" :description="t('createPersonalKeysForScriptsAndIntegrations')">
      <button type="button" class="primary" :disabled="!data || pending || busy" @click="openCreation">{{ t('createApiKey') }}</button>
      <template #secondary>
        <button type="button" :disabled="pending || busy" @click="refresh">{{ t('refresh') }}</button>
      </template>
    </PageHeader>

    <div class="card">
      <ResourceState :pending="pending && !data" :error="data ? '' : error" @retry="refresh">
        <p v-if="data && error" class="error" role="status">{{ error }}</p>
        <DataTable v-if="data?.keys.length" :label="t('personalApiKeys')" :rows="data.keys" :search-text="item => item.name" :sort-text="item => item.name" v-slot="{ rows: displayed }">
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">{{ t('name') }}</th>
              <th scope="col" role="columnheader">{{ t('permissions') }}</th>
              <th scope="col" role="columnheader">{{ t('allowedIps') }}</th>
              <th scope="col" role="columnheader">{{ t('expires') }}</th>
              <th scope="col" role="columnheader">{{ t('lastUsed') }}</th>
              <th scope="col" role="columnheader">{{ t('actions') }}</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <tr v-for="key in displayed" :key="key.id" role="row">
              <th role="rowheader" scope="row">{{ key.name }}</th>
              <td role="cell" :data-label="t('permissions')">{{ describeScopes(key) }}</td>
              <td role="cell" :data-label="t('allowedIps')">{{ key.allowed_ips.join(', ') || t('anyIp') }}</td>
              <td role="cell" :data-label="t('expires')">
                <span>{{ formatDate(key.expires_at) }}
                  <StatusPill v-if="new Date(key.expires_at).getTime() <= Date.now()" tone="warning">{{ t('expired') }}</StatusPill>
                </span>
              </td>
              <td role="cell" :data-label="t('lastUsed')">{{ key.last_used_at ? formatDate(key.last_used_at) : t('never') }}</td>
              <td role="cell" :data-label="t('actions')">
                <button type="button" class="danger" :disabled="busy" :aria-label="t('revokeName2', { name: key.name })" @click="revoke(key)">{{ t('revoke') }}</button>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <EmptyState v-else :title="t('noApiKeys')" />
      </ResourceState>
    </div>

    <AppDialog v-if="createOpen" :label="reveal ? t('copyYourApiKey') : t('createApiKey')" @close="closeCreation">
      <template v-if="reveal">
        <h2>{{ t('copyYourApiKey') }}</h2>
        <p>{{ t('saveThisKeyNowItIsShown') }} <code>Authorization: Bearer &lt;key></code> {{ t('header2') }}</p>
        <label class="field">
          {{ t('apiKey') }}
          <input ref="secretInput" :value="reveal" readonly autocomplete="off" spellcheck="false">
        </label>
        <div class="actions">
          <button type="button" class="primary" @click="copyKey">{{ t('copyKey') }}</button>
          <button type="button" :disabled="busy" @click="closeCreation">{{ t('done') }}</button>
        </div>
      </template>
      <form v-else @submit.prevent="createKey">
        <h2>{{ t('createApiKey') }}</h2>
        <fieldset :disabled="busy">
          <label class="field">
            {{ t('name') }}
            <input v-model.trim="name" maxlength="80" required autofocus>
          </label>
          <label class="field">
            {{ t('expiryLocalTime') }}
            <input v-model="expiresAt" type="datetime-local" required>
          </label>
          <label class="field">
            {{ t('allowedIpsOptional') }}
            <textarea v-model="allowedIps" rows="2" spellcheck="false" :placeholder="t('oneIpAddressOrCidrPerLine')" />
          </label>
          <fieldset>
            <legend>{{ t('permissions') }}</legend>
            <div class="permission-grid">
              <label v-for="{ area, permissions } in data?.areas" :key="area" class="field">
                {{ areaNames[area] }}
                <select v-model="selections[area]">
                  <option :value="undefined">{{ t('noAccess') }}</option>
                  <option v-for="access in permissions" :key="access" :value="access">{{ permissionNames[access] }}</option>
                </select>
              </label>
            </div>
          </fieldset>
          <p v-if="formError" class="error" role="alert">{{ formError }}</p>
          <div class="actions">
            <button type="submit" class="primary" :disabled="!hasScope || !name">{{ t('createKey') }}</button>
            <button type="button" @click="closeCreation">{{ t('cancel') }}</button>
          </div>
        </fieldset>
      </form>
    </AppDialog>

    <ConfirmDialog v-if="confirmation" v-bind="confirmation" @close="closeConfirmation" @confirm="confirmAction" />
  </section>
</template>

<style scoped>
.permission-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 12rem), 1fr));
  gap: 0 var(--space-3);
}
</style>
