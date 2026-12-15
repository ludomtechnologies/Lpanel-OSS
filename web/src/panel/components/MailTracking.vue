<script setup lang="ts">
import DataTable from '../../shared/components/DataTable.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'

const props = defineProps<{ siteId: number }>()
const api = useClientApi()
const { data, error, pending, refresh } = useResource(
  (signal) => api.mailTracking(props.siteId, signal),
  'Could not load mail delivery history.',
)
const labels = { sent: 'Delivered', deferred: 'Deferred', bounced: 'Bounced' }
</script>

<template>
  <section class="client-surface client-form" aria-labelledby="delivery-history-title">
    <h3 id="delivery-history-title">Delivery tracking</h3>
    <p>Incoming mailbox delivery attempts from the last seven days.</p>
    <div><button type="button" :disabled="pending" @click="refresh">Refresh deliveries</button></div>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.events.length" label="Delivery attempts">
        <thead role="rowgroup"><tr role="row">
          <th scope="col" role="columnheader">Time</th>
          <th scope="col" role="columnheader">Recipient</th>
          <th scope="col" role="columnheader">Queue ID</th>
          <th scope="col" role="columnheader">Status</th>
        </tr></thead>
        <tbody role="rowgroup">
          <tr v-for="(event, index) in data.events" :key="index" role="row">
            <td role="cell" data-label="Time">{{ new Date(event.timestamp * 1000).toLocaleString() }}</td>
            <th scope="row" role="rowheader">{{ event.recipient }}</th>
            <td role="cell" data-label="Queue ID">{{ event.queue_id }}</td>
            <td role="cell" data-label="Status">{{ labels[event.status] }} ({{ event.dsn }})</td>
          </tr>
        </tbody>
      </DataTable>
      <p v-else>No recent mailbox delivery attempts.</p>
      <p v-if="data?.truncated">Showing the most recent results within the log limit.</p>
    </ResourceState>
  </section>
</template>
