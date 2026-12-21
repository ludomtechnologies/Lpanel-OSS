<script setup lang="ts">
import PageHeader from '../../shared/components/PageHeader.vue'
import Badge from '../../shared/components/StatusPill.vue'
import DataTable from '../../shared/components/DataTable.vue'
import RowActions from '../../shared/components/RowActions.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'

import { ApiError } from '../../shared/api/panel'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { formatDate, useAction, useResource } from '../resource'
import ResourceState from '../../shared/components/PanelResourceState.vue'

const orderTone = {
  pending: 'warning', approved: 'info', rejected: 'danger', provisioned: 'success', failed: 'danger',
} as const
const api = useAdminApi()
const toast = useToasts()
const pages = ref<(string | undefined)[]>([undefined])
const { data, pending, error, refresh } = useResource((signal) => api.orders(pages.value.at(-1), signal), 'Could not load orders.')
const { busy, run } = useAction()
const decision = ref<{ order: AdminSchema['OrderView']; approve: boolean } | null>(null)
const note = ref('')
const domain = ref('')
const job = ref<{ id: string; message: string } | null>(null)
const canEditDomain = computed(() => decision.value?.approve && decision.value.order.retry_mode === 'edit')
const decisionLabel = computed(() => {
  if (!decision.value?.approve) return 'Reject order'
  if (canEditDomain.value) return 'Edit and retry'
  return decision.value.order.status === 'failed' ? 'Retry provisioning' : 'Approve order'
})

function goTo(next: string | null) {
  if (next === null) pages.value.pop()
  else pages.value.push(next)
  void refresh()
}

function target(order: AdminSchema['OrderView']) {
  return order.upgrade_account_id ? `Hosting account #${order.upgrade_account_id}` : order.primary_domain
}

function choose(order: AdminSchema['OrderView'], approve: boolean) {
  note.value = order.admin_note ?? ''
  domain.value = order.primary_domain
  decision.value = { order, approve }
}

function submit() {
  const selection = decision.value
  if (!selection) return
  const approvalMessage = selection.order.upgrade_account_id ? 'Upgrade approved.' : 'Provisioning queued.'
  const body: AdminSchema['OrderDecision'] = {
    revision: selection.order.revision,
    admin_note: note.value.trim() || null,
  }
  const editedDomain = canEditDomain.value && domain.value !== selection.order.primary_domain ? domain.value : undefined
  void run(async (signal) => {
    try {
      if (selection.approve) {
        const result = await api.approveOrder(selection.order.id, { ...body, primary_domain: editedDomain }, signal)
        if (signal.aborted) return
        job.value = { id: result.job_id, message: approvalMessage }
      } else {
        await api.rejectOrder(selection.order.id, body, signal)
        if (signal.aborted) return
      }
    } catch (failure) {
      if (!signal.aborted && failure instanceof ApiError && failure.status === 409) {
        await refresh()
        if (signal.aborted) return
        const latest = data.value?.items.find(({ id }) => id === selection.order.id)
        if (editedDomain === undefined || latest?.revision !== selection.order.revision || latest.retry_mode !== 'edit') {
          decision.value = null
        }
      }
      throw failure
    }
    decision.value = null
    toast.show(selection.approve ? approvalMessage : 'Order rejected.')
    await refresh()
  }, 'Could not save the order decision.')
}
</script>

<template>
  <section>
    <PageHeader title="Orders" description="Review and process hosting orders and plan upgrades.">
      <button class="primary" type="button" :disabled="busy || pending || !!decision" @click="refresh">Refresh</button>
    </PageHeader>
    <p v-if="job" class="admin-banner" role="status">
      {{ job.message }} <RouterLink :to="{ name: 'job', params: { id: job.id } }">View job #{{ job.id }}</RouterLink>
    </p>
    <form v-if="decision" class="admin-surface admin-form" @submit.prevent="submit">
      <h3>{{ decisionLabel }} for {{ target(decision.order) }}</h3>
      <p>{{ decision.order.plan_snapshot.name }} (Plan ID {{ decision.order.plan_snapshot.id }})</p>
      <label v-if="canEditDomain" class="field">
        Primary domain
        <input v-model.trim="domain" type="text" maxlength="253" required :disabled="busy">
      </label>
      <label class="field">
        Admin note
        <textarea v-model="note" rows="3" maxlength="4096" :disabled="busy" />
      </label>
      <div class="actions">
        <button class="primary" type="submit" :disabled="busy">
          {{ decisionLabel }}
        </button>
        <button type="button" :disabled="busy" @click="decision = null">Cancel</button>
      </div>
    </form>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.items.length" label="Orders" :rows="data.items" :search-text="order => [target(order), order.plan_snapshot.name, order.status].join(' ')" :sort-text="target" server-page v-slot="{ rows: displayed }">
        <thead role="rowgroup">
          <tr role="row">
            <th role="columnheader" scope="col">Domain or account</th><th role="columnheader" scope="col">Client ID</th><th role="columnheader" scope="col">Plan</th>
            <th role="columnheader" scope="col">Received</th><th role="columnheader" scope="col">Status</th><th role="columnheader" scope="col">Admin note</th><th role="columnheader" scope="col">Actions</th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="order in displayed" :key="order.id">
            <th role="rowheader" scope="row"><span class="mono">{{ target(order) }}</span> <span v-if="order.upgrade_account_id">(upgrade)</span></th>
            <td class="mono" role="cell" data-label="Client ID">{{ order.user_id }}</td>
            <td role="cell" data-label="Plan">{{ order.plan_snapshot.name }} <span v-if="order.plan_id === null">(deleted)</span></td>
            <td role="cell" data-label="Received">{{ formatDate(order.created_at) }}</td>
            <td role="cell" data-label="Status">
              <Badge :tone="orderTone[order.status]">{{ order.status }}</Badge>
              <p v-if="order.status === 'pending' && !order.confirmed_at">Awaiting order confirmation</p>
              <p v-if="order.billing_status === 'unpaid'">Awaiting payment</p>
              <p v-else-if="order.billing_status === 'paid'">Invoice paid</p>
              <p v-if="order.provision_error">{{ order.provision_error }}</p>
            </td>
            <td role="cell" data-label="Admin note">{{ order.admin_note || '—' }}</td>
            <td role="cell" data-label="Actions">
              <RowActions v-if="order.status === 'pending'" :label="`Actions for ${target(order)}`">
                <button type="button" :disabled="busy || !!decision || !order.confirmed_at || order.billing_status === 'unpaid'" @click="choose(order, true)">Approve</button>
                <button type="button" :disabled="busy || !!decision" @click="choose(order, false)">Reject</button>
              </RowActions>
              <RowActions v-else-if="order.retry_mode" :label="`Actions for ${target(order)}`">
                <button type="button" :disabled="busy || !!decision || !order.confirmed_at" @click="choose(order, true)">
                  {{ order.retry_mode === 'edit' ? 'Edit and retry' : 'Retry provisioning' }}
                </button>
                <button v-if="order.retry_mode === 'edit'" type="button" :disabled="busy || !!decision" @click="choose(order, false)">Reject</button>
              </RowActions>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else title="No orders." />
    </ResourceState>
    <nav v-if="pages.length > 1 || data?.next_before_id != null" class="actions pagination" aria-label="Order pages">
      <button type="button" :disabled="busy || pending || !!decision || pages.length === 1" @click="goTo(null)">Previous</button>
      <span>Page {{ pages.length }}</span>
      <button type="button" :disabled="busy || pending || !!decision || data?.next_before_id == null"
        @click="data?.next_before_id != null && goTo(data.next_before_id)">Next</button>
    </nav>
  </section>
</template>
