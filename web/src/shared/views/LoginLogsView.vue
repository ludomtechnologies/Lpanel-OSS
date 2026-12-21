<script setup lang="ts">
import { ref } from 'vue'
import { twoFactorLabel, useActivityApi } from '../api/activity'
import DataTable from '../components/DataTable.vue'
import EmptyState from '../components/EmptyState.vue'
import PageHeader from '../components/PageHeader.vue'
import ResourceState from '../components/PanelResourceState.vue'
import StatusPill from '../components/StatusPill.vue'
import { formatDate, useResource } from '../resource'

const api = useActivityApi()
const cursors = ref<string[]>([])
const { data, pending, error, refresh } = useResource(
  (signal) => api.loginLogs(cursors.value.at(-1), signal),
  'Could not load login logs.',
)
const sources = { panel: 'Panel', ssh: 'SSH', ftp: 'FTP', mail: 'Mail' }
const throttleLabels = { ip: 'Source IP throttled', pair: 'IP and sign-in name throttled' }

function next() {
  if (data.value?.next_before_id) {
    cursors.value.push(data.value.next_before_id)
    void refresh()
  }
}

function previous() {
  cursors.value.pop()
  void refresh()
}

function latest() {
  cursors.value = []
  void refresh()
}
</script>

<template>
  <section aria-labelledby="login-logs-title">
    <PageHeader title="Login logs" heading-id="login-logs-title" description="Sign-in activity from the past 30 days.">
      <button type="button" :disabled="pending" @click="latest">Refresh</button>
    </PageHeader>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.items.length" label="Login events" :rows="data.items" :search-text="item => [item.principal, item.ip, sources[item.source]].join(' ')" server-page v-slot="{ rows: displayed }">
        <thead role="rowgroup">
          <tr role="row">
            <th role="columnheader" scope="col">Time</th><th role="columnheader" scope="col">Service</th><th role="columnheader" scope="col">Sign-in name</th>
            <th role="columnheader" scope="col">IP address</th><th role="columnheader" scope="col">Result</th><th role="columnheader" scope="col">2FA</th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="event in displayed" :key="event.id">
            <td role="cell" data-label="Time">
              <template v-if="event.first_seen_at">
                <div>First seen {{ formatDate(event.first_seen_at) }}</div>
                <div>Last seen {{ formatDate(event.occurred_at) }}</div>
              </template>
              <template v-else>{{ formatDate(event.occurred_at) }}</template>
            </td>
            <td role="cell" data-label="Service">{{ sources[event.source] }}</td>
            <td role="cell" data-label="Sign-in name">{{ event.principal ?? 'Unknown' }}</td>
            <td role="cell" data-label="IP address" class="mono">{{ event.ip ?? '—' }}</td>
            <td role="cell" data-label="Result">
              <StatusPill :tone="event.success ? 'success' : 'danger'">
                {{ event.throttle_scope ? throttleLabels[event.throttle_scope] : event.success ? 'Succeeded' : 'Failed' }}
              </StatusPill>
              <div v-if="event.first_seen_at">{{ event.attempt_count }} {{ event.attempt_count === 1 ? 'attempt' : 'attempts' }}</div>
            </td>
            <td role="cell" data-label="2FA">{{ twoFactorLabel(event) }}</td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else title="No login events to display." />
      <nav v-if="cursors.length || data?.next_before_id" aria-label="Login log pages">
        <button type="button" :disabled="!cursors.length" @click="previous">Previous</button>
        <button type="button" :disabled="!data?.next_before_id" @click="next">Next</button>
      </nav>
    </ResourceState>
  </section>
</template>
