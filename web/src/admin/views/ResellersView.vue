<script setup lang="ts">
import { ref } from 'vue'

import { checkResponse, responseData, usePanelApi } from '../../shared/api/panel'
import type { components } from '../../shared/api/schema'
import Button from '../../shared/components/AppButton.vue'
import DataTable from '../../shared/components/DataTable.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import Card from '../../shared/components/PanelCard.vue'
import PlanCapacityFields from '../../shared/components/PlanCapacityFields.vue'
import PhpPlanFields from '../../shared/components/PhpPlanFields.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'

type Reseller = components['schemas']['ResellerView']
type ResellerEdit = components['schemas']['ResellerEdit']
const api = usePanelApi().client
const loadPhp = async (signal: globalThis.AbortSignal) => responseData(await api.GET('/api/admin/system/info', { signal })).php_versions ?? []
const toast = useToasts()
const cursor = ref<string>()
const { data, pending, error, refresh } = useResource(async (signal) => responseData(
  await api.GET('/api/admin/resellers', { signal, params: { query: { before_id: cursor.value } } }),
), 'Could not load resellers.')
const { busy, run } = useAction()
const form = ref<{
  target?: Pick<Reseller, 'id' | 'revision'>
  email: string
  values: Omit<ResellerEdit, 'revision'>
}>()

function edit(reseller?: Reseller) {
  form.value = {
    target: reseller && { id: reseller.id, revision: reseller.revision },
    email: reseller?.email ?? '',
    values: {
      name: reseller?.name ?? '',
      status: reseller?.status ?? 'active',
      privileges: reseller ? { ...reseller.privileges } : {
        php_allowed_versions: [],
        can_manage_clients: true, can_manage_plans: true, max_clients: 0, max_plans: 0,
        disk_mb: 1, bandwidth_gb: 0, max_sites: 0, max_databases: 0, inode_limit: null, dedicated_ips: 0,
      },
    },
  }
}

function loadPage(beforeId?: string) {
  cursor.value = beforeId
  return refresh()
}

function save() {
  const current = form.value
  if (!current) return
  const { target, email, values } = current
  void run(async (signal) => {
    if (target) {
      const result = await api.PUT('/api/admin/resellers/{id}', {
        signal, params: { path: { id: target.id } }, body: { ...values, revision: target.revision },
      })
      if (result.response.status === 409 && !signal.aborted) await refresh()
      checkResponse(result)
    } else {
      checkResponse(await api.POST('/api/admin/resellers', {
        signal, body: { name: values.name, email, privileges: values.privileges },
      }))
    }
    if (signal.aborted) return
    form.value = undefined
    toast.show(target ? 'Reseller updated.' : 'Reseller invitation request accepted.')
    await (target ? refresh() : loadPage())
  }, 'Could not save the reseller.')
}
</script>

<template>
  <div class="reseller-layout">
    <PageHeader title="Resellers" description="Manage reseller access and hosting plan allocations.">
      <Button variant="primary" :disabled="Boolean(form) || busy" @click="edit()">Invite reseller</Button>
    </PageHeader>
    <Card v-if="form">
      <h2>{{ form.target ? 'Edit reseller' : 'Invite reseller' }}</h2>
      <form class="reseller-layout" @submit.prevent="save">
        <div class="form-grid">
          <label class="field">Name <input v-model="form.values.name" maxlength="128" required></label>
          <label v-if="!form.target" class="field">Email <input v-model="form.email" type="email" maxlength="254" required></label>
          <label v-else class="field">Status
            <select v-model="form.values.status"><option value="active">Active</option><option value="disabled">Disabled</option></select>
          </label>
        </div>
        <div class="actions">
          <label><input v-model="form.values.privileges.can_manage_clients" type="checkbox"> Manage clients</label>
          <label><input v-model="form.values.privileges.can_manage_plans" type="checkbox"> Manage plans</label>
        </div>
        <div class="form-grid">
          <label class="field">Client slots <input v-model.number="form.values.privileges.max_clients" type="number" min="0" max="1000" required></label>
          <label class="field">Plan slots <input v-model.number="form.values.privileges.max_plans" type="number" min="0" max="100" required></label>
        </div>
        <div>
          <h3>Resource allocation</h3>
          <PlanCapacityFields
            :capacity="form.values.privileges"
            totals
            @change="(key, value) => { if (form) form.values.privileges[key] = value }"
            @inodes="(value) => { if (form) form.values.privileges.inode_limit = value }"
          />
        </div>
        <PhpPlanFields :allowed="form.values.privileges.php_allowed_versions ?? []" :load="loadPhp"
          heading="PHP allocation" @update:allowed="selection => { if (form) form.values.privileges.php_allowed_versions = selection }" />
        <div class="actions">
          <Button variant="primary" type="submit" :loading="busy">Save reseller</Button>
          <Button :disabled="busy" @click="form = undefined">Cancel</Button>
        </div>
      </form>
    </Card>
    <ResourceState :pending="pending" :error="error" @retry="refresh" />
    <DataTable v-if="data?.items.length" label="Resellers" :rows="data.items" :search-text="item => [item.name, item.email, item.status].join(' ')" :sort-text="item => item.name" server-page v-slot="{ rows: displayed }">
      <thead><tr><th scope="col">Reseller</th><th scope="col">Status</th><th scope="col">Client slots</th><th scope="col">Plan slots</th><th scope="col">Actions</th></tr></thead>
      <tbody>
        <tr v-for="reseller in displayed" :key="reseller.id">
          <th scope="row">{{ reseller.name }} <small>#{{ reseller.id }} · {{ reseller.email }}</small></th>
          <td data-label="Status">{{ reseller.status === 'disabled' ? 'Disabled' : 'Active' }}</td>
          <td data-label="Client slots">{{ reseller.privileges.max_clients }}</td>
          <td data-label="Plan slots">{{ reseller.privileges.max_plans }}</td>
          <td data-label="Actions"><Button :disabled="busy || Boolean(form)" @click="edit(reseller)">Edit</Button></td>
        </tr>
      </tbody>
    </DataTable>
    <p v-else-if="!pending && !error">No resellers on this page.</p>
    <div v-if="cursor || data?.next_before_id" class="actions">
      <Button v-if="cursor" :disabled="pending || Boolean(form)" @click="loadPage()">First page</Button>
      <Button v-if="data?.next_before_id" :disabled="pending || Boolean(form)" @click="loadPage(data.next_before_id)">Next page</Button>
    </div>
  </div>
</template>
