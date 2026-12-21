<script setup lang="ts">
import { formatDate } from '../../shared/format'
import { t } from '../../shared/i18n'
import DataTable from '../../shared/components/DataTable.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'

const props = defineProps<{ siteId: number }>()
const api = useClientApi()
const { data, error, pending, refresh } = useResource(
  (signal) => api.mailTracking(props.siteId, signal),
  t('couldNotLoadMailDeliveryHistory'),
)
const labels = { get sent() { return t('delivered') }, get deferred() { return t('deferred') }, get bounced() { return t('bounced') } }
</script>

<template>
  <section class="client-surface client-form" aria-labelledby="delivery-history-title">
    <h3 id="delivery-history-title">{{ t('deliveryTracking') }}</h3>
    <p>{{ t('incomingMailboxDeliveryAttemptsFromTheLast') }}</p>
    <div><button type="button" :disabled="pending" @click="refresh">{{ t('refreshDeliveries') }}</button></div>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.events.length" :label="t('deliveryAttempts')">
        <thead role="rowgroup"><tr role="row">
          <th scope="col" role="columnheader">{{ t('time') }}</th>
          <th scope="col" role="columnheader">{{ t('recipient') }}</th>
          <th scope="col" role="columnheader">{{ t('queueId') }}</th>
          <th scope="col" role="columnheader">{{ t('status') }}</th>
        </tr></thead>
        <tbody role="rowgroup">
          <tr v-for="(event, index) in data.events" :key="index" role="row">
            <td role="cell" :data-label="t('time')">{{ formatDate(event.timestamp * 1000) }}</td>
            <th scope="row" role="rowheader">{{ event.recipient }}</th>
            <td role="cell" :data-label="t('queueId')">{{ event.queue_id }}</td>
            <td role="cell" :data-label="t('status')">{{ labels[event.status] }} ({{ event.dsn }})</td>
          </tr>
        </tbody>
      </DataTable>
      <p v-else>{{ t('noRecentMailboxDeliveryAttempts') }}</p>
      <p v-if="data?.truncated">{{ t('showingTheMostRecentResultsWithinThe') }}</p>
    </ResourceState>
  </section>
</template>
