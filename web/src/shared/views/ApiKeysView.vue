<script setup lang="ts">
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
  accounts: 'Hosting accounts',
  apps: 'Apps and runtimes',
  audit: 'Audit log',
  backups: 'Backups',
  databases: 'Databases',
  dns: 'DNS',
  files: 'Files',
  firewall: 'Firewall',
  guard: 'Guard',
  identity: 'Account identity',
  jobs: 'Jobs',
  mail: 'Mail',
  monitoring: 'Monitoring and uptime',
  orders: 'Orders',
  plans: 'Plans',
  servers: 'Servers',
  sites: 'Sites and SSL',
  system: 'Panel settings, tools, and updates',
}
const permissionNames = { read: 'Read-only', full: 'Full access' }

const { client } = usePanelApi()
const { data, pending, error, refresh } = useResource(
  async (signal) => responseData(await client.GET('/api/auth/api-keys', { signal })),
  'Could not load API keys.',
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
    formError.value = 'Set an expiry time in the future.'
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
  }, 'Could not create the API key.')
}

async function copyKey() {
  try {
    await globalThis.navigator.clipboard.writeText(reveal.value)
    toast.show('API key copied.')
  } catch {
    secretInput.value?.focus?.()
    secretInput.value?.select?.()
    toast.show('Copy the selected key manually.', 'error')
  }
}

function revoke(key: Key) {
  confirmation.value = {
    title: `Revoke ${key.name}?`,
    message: 'Requests using this key will be denied immediately.',
    action: 'Revoke key',
    danger: true,
    run: () => run(async (signal) => {
      checkResponse(await client.DELETE('/api/auth/api-keys/{key_id}', {
        params: { path: { key_id: key.id } },
        signal,
      }))
      if (signal.aborted) return
      if (data.value) data.value = { ...data.value, keys: data.value.keys.filter(({ id }) => id !== key.id) }
      void refresh()
      toast.show('API key revoked.')
    }, 'Could not revoke the API key.'),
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
    <PageHeader title="API keys" description="Create personal keys for scripts and integrations on this panel’s domain.">
      <button type="button" class="primary" :disabled="!data || pending || busy" @click="openCreation">Create API key</button>
      <template #secondary>
        <button type="button" :disabled="pending || busy" @click="refresh">Refresh</button>
      </template>
    </PageHeader>

    <div class="card">
      <ResourceState :pending="pending && !data" :error="data ? '' : error" @retry="refresh">
        <p v-if="data && error" class="error" role="status">{{ error }}</p>
        <DataTable v-if="data?.keys.length" label="Personal API keys" :rows="data.keys" :search-text="item => item.name" :sort-text="item => item.name" v-slot="{ rows: displayed }">
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">Name</th>
              <th scope="col" role="columnheader">Permissions</th>
              <th scope="col" role="columnheader">Allowed IPs</th>
              <th scope="col" role="columnheader">Expires</th>
              <th scope="col" role="columnheader">Last used</th>
              <th scope="col" role="columnheader">Actions</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <tr v-for="key in displayed" :key="key.id" role="row">
              <th role="rowheader" scope="row">{{ key.name }}</th>
              <td role="cell" data-label="Permissions">{{ describeScopes(key) }}</td>
              <td role="cell" data-label="Allowed IPs">{{ key.allowed_ips.join(', ') || 'Any IP' }}</td>
              <td role="cell" data-label="Expires">
                <span>{{ formatDate(key.expires_at) }}
                  <StatusPill v-if="new Date(key.expires_at).getTime() <= Date.now()" tone="warning">Expired</StatusPill>
                </span>
              </td>
              <td role="cell" data-label="Last used">{{ key.last_used_at ? formatDate(key.last_used_at) : 'Never' }}</td>
              <td role="cell" data-label="Actions">
                <button type="button" class="danger" :disabled="busy" :aria-label="`Revoke ${key.name}`" @click="revoke(key)">Revoke</button>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <EmptyState v-else title="No API keys" />
      </ResourceState>
    </div>

    <AppDialog v-if="createOpen" :label="reveal ? 'Copy your API key' : 'Create API key'" @close="closeCreation">
      <template v-if="reveal">
        <h2>Copy your API key</h2>
        <p>Save this key now. It is shown only once. Send it over HTTPS in the <code>Authorization: Bearer &lt;key&gt;</code> header.</p>
        <label class="field">
          API key
          <input ref="secretInput" :value="reveal" readonly autocomplete="off" spellcheck="false">
        </label>
        <div class="actions">
          <button type="button" class="primary" @click="copyKey">Copy key</button>
          <button type="button" :disabled="busy" @click="closeCreation">Done</button>
        </div>
      </template>
      <form v-else @submit.prevent="createKey">
        <h2>Create API key</h2>
        <fieldset :disabled="busy">
          <label class="field">
            Name
            <input v-model.trim="name" maxlength="80" required autofocus>
          </label>
          <label class="field">
            Expiry (local time)
            <input v-model="expiresAt" type="datetime-local" required>
          </label>
          <label class="field">
            Allowed IPs (optional)
            <textarea v-model="allowedIps" rows="2" spellcheck="false" placeholder="One IP address or CIDR per line" />
          </label>
          <fieldset>
            <legend>Permissions</legend>
            <div class="permission-grid">
              <label v-for="{ area, permissions } in data?.areas" :key="area" class="field">
                {{ areaNames[area] }}
                <select v-model="selections[area]">
                  <option :value="undefined">No access</option>
                  <option v-for="access in permissions" :key="access" :value="access">{{ permissionNames[access] }}</option>
                </select>
              </label>
            </div>
          </fieldset>
          <p v-if="formError" class="error" role="alert">{{ formError }}</p>
          <div class="actions">
            <button type="submit" class="primary" :disabled="!hasScope || !name">Create key</button>
            <button type="button" @click="closeCreation">Cancel</button>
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
