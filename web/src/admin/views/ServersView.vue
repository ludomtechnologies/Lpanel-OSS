<script setup lang="ts">
import { computed, onMounted, onScopeDispose, shallowRef } from 'vue'

import AppDialog from '../../shared/components/AppDialog.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { formatDate, useAction, useResource } from '../resource'

const api = useAdminApi()
const toast = useToasts()
const { data: directory, pending, error, refresh } = useResource(
  api.servers, 'Could not load servers.', { keepDataOnError: true },
)
const servers = computed(() => directory.value?.items)
const { busy, run } = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const enrollment = shallowRef<AdminSchema['NodeTokenView']>()

const typeLabel = { app: 'Node.js app', web: 'PHP web', lb: 'Load balancer' }
const health = {
  online: { label: 'Online', tone: 'success' },
  pending: { label: 'Pending', tone: 'info' },
  degraded: { label: 'Degraded', tone: 'warning' },
  offline: { label: 'Offline', tone: 'danger' },
} as const

let poll: ReturnType<typeof globalThis.setInterval> | undefined
onMounted(() => {
  poll = globalThis.setInterval(() => {
    if (!pending.value) void refresh()
  }, 15_000)
})
onScopeDispose(() => globalThis.clearInterval(poll))

function addServer() {
  return run(async (signal) => {
    const created = await api.createServerToken(signal)
    if (!signal.aborted) enrollment.value = created
  }, 'Could not create a server join token.')
}

function dismissToken() {
  enrollment.value = undefined
  void refresh()
}

async function copy(text: string, label: string) {
  try {
    await globalThis.navigator.clipboard.writeText(text)
    toast.show(`${label} copied.`)
  } catch {
    toast.show('Could not copy to the clipboard.', 'error')
  }
}

function removeServer(server: AdminSchema['NodeView']) {
  confirmation.value = {
    title: `Remove ${server.name}?`,
    message: 'The panel will revoke trust in this server. Services on the server will keep running.',
    action: 'Remove server',
    danger: true,
    run: () => run(async (signal) => {
      await api.removeServer(server.id, signal)
      if (signal.aborted) return
      if (directory.value) {
        directory.value = { ...directory.value, items: directory.value.items.filter(({ id }) => id !== server.id) }
      }
      await refresh()
      toast.show(`${server.name} removed.`)
    }, 'Could not remove the server.'),
  }
}
</script>

<template>
  <section>
    <PageHeader title="Servers" description="Manage additional app servers, PHP web servers, and load balancers.">
      <button class="primary" type="button" :disabled="busy" @click="addServer">Add server</button>
      <template #secondary>
        <a v-if="directory?.documentation_url" :href="directory.documentation_url">Server setup guide</a>
      </template>
    </PageHeader>
    <div class="admin-surface">
      <ResourceState :pending="pending && !servers" :error="servers ? '' : error" @retry="refresh">
        <p v-if="servers && error" class="error" role="status">{{ error }}</p>
        <DataTable v-if="servers?.length" label="Joined servers" :rows="servers" :search-text="item => [item.name, item.address, item.status].join(' ')" :sort-text="item => item.name" v-slot="{ rows: displayed }">
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">Name</th>
              <th scope="col" role="columnheader">Types</th>
              <th scope="col" role="columnheader">Address</th>
              <th scope="col" role="columnheader">Version</th>
              <th scope="col" role="columnheader">Health</th>
              <th scope="col" role="columnheader">Last seen</th>
              <th scope="col" role="columnheader">Actions</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <tr v-for="server in displayed" :key="server.id" role="row">
              <th scope="row" role="rowheader">{{ server.name }}</th>
              <td data-label="Types" role="cell">{{ server.types.map((type) => typeLabel[type]).join(', ') }}</td>
              <td data-label="Address" role="cell">
                <code>{{ server.address }}:{{ server.port }}</code>
                <p>{{ server.network === 'private' ? 'Private network' : 'Public network' }}</p>
              </td>
              <td data-label="Version" role="cell">{{ server.version }}</td>
              <td data-label="Health" role="cell">
                <StatusPill :tone="health[server.status].tone">{{ health[server.status].label }}</StatusPill>
              </td>
              <td data-label="Last seen" role="cell">{{ server.last_seen_at ? formatDate(server.last_seen_at) : 'Never' }}</td>
              <td data-label="Actions" role="cell">
                <button type="button" :disabled="busy" :aria-label="`Copy server ID for ${server.name}`" @click="copy(server.id, 'Server ID')">Copy ID</button>
                <button class="danger" type="button" :disabled="busy" :aria-label="`Remove ${server.name}`" @click="removeServer(server)">Remove</button>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p v-else-if="servers">No servers have joined yet.</p>
      </ResourceState>
    </div>

    <AppDialog v-if="enrollment" label="Add server" close-button @close="dismissToken">
      <h2>Add server</h2>
      <p>Install curl and minisign on the new server, run this command, then paste the join token when prompted.</p>
      <label class="field">Install command
        <textarea :value="enrollment.install_command" readonly rows="4" spellcheck="false" />
      </label>
      <button type="button" @click="copy(enrollment.install_command, 'Install command')">Copy command</button>
      <label class="field">One-time join token
        <textarea :value="enrollment.token" readonly rows="2" spellcheck="false" autocomplete="off" />
      </label>
      <button type="button" @click="copy(enrollment.token, 'Join token')">Copy token</button>
      <p>Expires {{ formatDate(enrollment.expires_at) }}. Save the token before closing this dialog.</p>
      <button class="primary" type="button" @click="dismissToken">Done</button>
    </AppDialog>

    <ConfirmDialog v-if="confirmation" v-bind="confirmation" @close="closeConfirmation" @confirm="confirmAction" />
  </section>
</template>
