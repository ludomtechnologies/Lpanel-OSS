<script setup lang="ts">
import { ref } from 'vue'
import { RouterLink } from 'vue-router'

import { ApiError } from '../../shared/api/panel'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { formatDate, useAction, useResource } from '../resource'
import ResourceState from '../../shared/components/ResourceState.vue'

const api = useAdminApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.orders, 'Could not load orders.')
const { busy, run } = useAction()
const decision = ref<{ order: AdminSchema['OrderView']; approve: boolean } | null>(null)
const note = ref('')
const job = ref<{ id: string; message: string } | null>(null)

function target(order: AdminSchema['OrderView']) {
  return order.upgrade_account_id ? `Hosting account #${order.upgrade_account_id}` : order.primary_domain
}

function choose(order: AdminSchema['OrderView'], approve: boolean) {
  note.value = order.admin_note ?? ''
  decision.value = { order, approve }
}

function submit() {
  const selection = decision.value
  if (!selection) return
  const approvalMessage = selection.order.upgrade_account_id ? 'Upgrade approved.' : 'Provisioning queued.'
  const body = { revision: selection.order.revision, admin_note: note.value.trim() || null }
  void run(async (signal) => {
    try {
      if (selection.approve) {
        const result = await api.approveOrder(selection.order.id, body)
        if (signal.aborted) return
        job.value = { id: result.job_id, message: approvalMessage }
      } else {
        await api.rejectOrder(selection.order.id, body)
        if (signal.aborted) return
      }
    } catch (failure) {
      if (!signal.aborted && failure instanceof ApiError && failure.status === 409) {
        decision.value = null
        await refresh()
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
    <div class="section-heading">
      <h2>Orders</h2>
      <button type="button" :disabled="busy || pending || !!decision" @click="refresh">Refresh</button>
    </div>
    <p v-if="job" class="admin-banner" role="status">
      {{ job.message }} <RouterLink :to="{ name: 'job', params: { id: job.id } }">View job #{{ job.id }}</RouterLink>
    </p>
    <form v-if="decision" class="admin-surface admin-form" @submit.prevent="submit">
      <h3>{{ decision.order.status === 'failed' ? 'Retry provisioning' : decision.approve ? 'Approve order' : 'Reject order' }} for {{ target(decision.order) }}</h3>
      <p>{{ decision.order.plan_snapshot.name }} (Plan ID {{ decision.order.plan_snapshot.id }})</p>
      <label class="field">
        Admin note
        <textarea v-model="note" rows="3" :disabled="busy" />
      </label>
      <div class="actions">
        <button class="primary" type="submit" :disabled="busy">
          {{ decision.order.status === 'failed' ? 'Retry provisioning' : decision.approve ? 'Approve order' : 'Reject order' }}
        </button>
        <button type="button" :disabled="busy" @click="decision = null">Cancel</button>
      </div>
    </form>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-if="data?.length" class="table-scroll">
        <table aria-label="Orders">
          <thead>
            <tr>
              <th scope="col">Domain or account</th><th scope="col">Client ID</th><th scope="col">Plan</th>
              <th scope="col">Received</th><th scope="col">Status</th><th scope="col">Admin note</th><th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="order in data" :key="order.id">
              <th scope="row">{{ target(order) }} <span v-if="order.upgrade_account_id">(upgrade)</span></th>
              <td>{{ order.user_id }}</td>
              <td>{{ order.plan_snapshot.name }} <span v-if="order.plan_id === null">(deleted)</span></td>
              <td>{{ formatDate(order.created_at) }}</td>
              <td>
                {{ order.status }}
                <p v-if="order.status === 'pending' && !order.confirmed_at">Awaiting order confirmation</p>
                <p v-if="order.provision_error">{{ order.provision_error }}</p>
              </td>
              <td>{{ order.admin_note || '—' }}</td>
              <td>
                <div v-if="order.status === 'pending'" class="actions">
                  <button type="button" :disabled="busy || !!decision || !order.confirmed_at" @click="choose(order, true)">Approve</button>
                  <button type="button" :disabled="busy || !!decision" @click="choose(order, false)">Reject</button>
                </div>
                <button v-else-if="order.status === 'failed'" type="button" :disabled="busy || !!decision || !order.confirmed_at" @click="choose(order, true)">
                  Retry provisioning
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="admin-empty">No orders.</p>
    </ResourceState>
  </section>
</template>
