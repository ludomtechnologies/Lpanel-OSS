<script setup lang="ts">
import { ref } from 'vue'

import { checkResponse, responseData, usePanelApi } from '../../shared/api/panel'
import type { components } from '../../shared/api/schema'
import Button from '../../shared/components/AppButton.vue'
import DataTable from '../../shared/components/DataTable.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import Card from '../../shared/components/PanelCard.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'

type Client = components['schemas']['ManagedUserView']
const api = usePanelApi().client
const toast = useToasts()
const { data, pending, error, refresh } = useResource(async (signal) => {
  const [clients, privileges] = await Promise.all([
    api.GET('/api/reseller/clients', { signal }).then(responseData),
    api.GET('/api/reseller/privileges', { signal }).then(responseData),
  ])
  return { clients, privileges }
}, 'Could not load your clients.')
const { busy, run } = useAction()
const form = ref<{ id?: number; name: string; email: string; status: Client['status'] }>()

function edit(client?: Client) {
  form.value = {
    id: client?.id, name: client?.name ?? '', email: client?.email ?? '', status: client?.status ?? 'active',
  }
}

function save() {
  if (!form.value) return
  const { id, name, email, status } = form.value
  void run(async (signal) => {
    if (id === undefined) {
      checkResponse(await api.POST('/api/reseller/clients', { signal, body: { name, email } }))
    } else {
      checkResponse(await api.PUT('/api/reseller/clients/{id}', {
        signal, params: { path: { id } }, body: { name, status },
      }))
    }
    if (signal.aborted) return
    form.value = undefined
    toast.show(id === undefined ? 'Client invitation request accepted.' : 'Client updated.')
    await refresh()
  }, 'Could not save the client.')
}
</script>

<template>
  <div class="reseller-layout">
    <PageHeader title="Clients" description="Invite clients and manage their access to your hosting plans.">
        <Button v-if="data?.privileges.can_manage_clients" variant="primary" :disabled="Boolean(form) || busy || data.clients.length >= data.privileges.max_clients" @click="edit()">Invite client</Button>
    </PageHeader>
    <ResourceState :pending="pending" :error="error" @retry="refresh" />
    <template v-if="data">
      <div class="actions">
        <span>{{ data.clients.length }} of {{ data.privileges.max_clients }} client slots used</span>
      </div>
      <Card v-if="form && data.privileges.can_manage_clients">
        <h2>{{ form.id === undefined ? 'Invite client' : 'Edit client' }}</h2>
        <form class="reseller-layout" @submit.prevent="save">
          <div class="client-grid">
            <label class="field">Name <input v-model="form.name" maxlength="128" required></label>
            <label v-if="form.id === undefined" class="field">Email <input v-model="form.email" type="email" maxlength="254" required></label>
            <label v-else class="field">Status
              <select v-model="form.status"><option value="active">Active</option><option value="disabled">Disabled</option></select>
            </label>
          </div>
          <div class="actions">
            <Button variant="primary" type="submit" :loading="busy">{{ form.id === undefined ? 'Send invitation' : 'Save client' }}</Button>
            <Button :disabled="busy" @click="form = undefined">Cancel</Button>
          </div>
        </form>
      </Card>
      <DataTable v-if="data.clients.length" label="Clients" :rows="data.clients" :search-text="item => [item.name, item.email, item.status].join(' ')" :sort-text="item => item.name" v-slot="{ rows: displayed }">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Client</th><th role="columnheader" scope="col">Status</th><th role="columnheader" v-if="data.privileges.can_manage_clients" scope="col">Actions</th></tr></thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="client in displayed" :key="client.id">
            <th role="rowheader" scope="row">{{ client.name }} <small>{{ client.email }}</small></th>
            <td role="cell" data-label="Status">{{ client.status === 'disabled' ? 'Disabled' : 'Active' }}</td>
            <td role="cell" v-if="data.privileges.can_manage_clients" data-label="Actions"><Button :disabled="busy || Boolean(form)" @click="edit(client)">Edit</Button></td>
          </tr>
        </tbody>
      </DataTable>
      <p v-else>No clients yet.</p>
    </template>
  </div>
</template>
