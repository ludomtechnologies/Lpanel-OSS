<script setup lang="ts">
import { t } from '../../shared/i18n'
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
}, t('couldNotLoadYourClients'))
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
    toast.show(id === undefined ? t('clientInvitationRequestAccepted') : t('clientUpdated'))
    await refresh()
  }, t('couldNotSaveTheClient'))
}
</script>

<template>
  <div class="reseller-layout">
    <PageHeader :title="t('clients')" :description="t('inviteClientsAndManageTheirAccessTo')">
        <Button v-if="data?.privileges.can_manage_clients" variant="primary" :disabled="Boolean(form) || busy || data.clients.length >= data.privileges.max_clients" @click="edit()">{{ t('inviteClient') }}</Button>
    </PageHeader>
    <ResourceState :pending="pending" :error="error" @retry="refresh" />
    <template v-if="data">
      <div class="actions">
        <span>{{ t('lengthOfMaxclientsClientSlotsUsed', { length: data.clients.length, maxClients: data.privileges.max_clients }) }}</span>
      </div>
      <Card v-if="form && data.privileges.can_manage_clients">
        <h2>{{ form.id === undefined ? t('inviteClient') : t('editClient') }}</h2>
        <form class="reseller-layout" @submit.prevent="save">
          <div class="client-grid">
            <label class="field">{{ t('name') }} <input v-model="form.name" maxlength="128" required></label>
            <label v-if="form.id === undefined" class="field">{{ t('email') }} <input v-model="form.email" type="email" maxlength="254" required></label>
            <label v-else class="field">{{ t('status') }}
              <select v-model="form.status"><option value="active">{{ t('active') }}</option><option value="disabled">{{ t('disabled') }}</option></select>
            </label>
          </div>
          <div class="actions">
            <Button variant="primary" type="submit" :loading="busy">{{ form.id === undefined ? t('sendInvitation') : t('saveClient') }}</Button>
            <Button :disabled="busy" @click="form = undefined">{{ t('cancel') }}</Button>
          </div>
        </form>
      </Card>
      <DataTable v-if="data.clients.length" :label="t('clients')" :rows="data.clients" :search-text="item => [item.name, item.email, item.status].join(' ')" :sort-text="item => item.name" v-slot="{ rows: displayed }">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('client') }}</th><th role="columnheader" scope="col">{{ t('status') }}</th><th role="columnheader" v-if="data.privileges.can_manage_clients" scope="col">{{ t('actions') }}</th></tr></thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="client in displayed" :key="client.id">
            <th role="rowheader" scope="row">{{ client.name }} <small>{{ client.email }}</small></th>
            <td role="cell" :data-label="t('status')">{{ client.status === 'disabled' ? t('disabled') : t('active') }}</td>
            <td role="cell" v-if="data.privileges.can_manage_clients" :data-label="t('actions')"><Button :disabled="busy || Boolean(form)" @click="edit(client)">{{ t('edit') }}</Button></td>
          </tr>
        </tbody>
      </DataTable>
      <p v-else>{{ t('noClientsYet') }}</p>
    </template>
  </div>
</template>
