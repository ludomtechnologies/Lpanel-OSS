<script setup lang="ts">
import { t } from '../i18n'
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
  t('couldNotLoadLoginLogs'),
)
const sources = { get panel() { return t('panel') }, ssh: 'SSH', ftp: 'FTP', get mail() { return t('mail') } }
const throttleLabels = { get ip() { return t('sourceIpThrottled') }, get pair() { return t('ipAndSignInNameThrottled') } }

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
    <PageHeader :title="t('loginLogs')" heading-id="login-logs-title" :description="t('signInActivityFromThePast30')">
      <button type="button" :disabled="pending" @click="latest">{{ t('refresh') }}</button>
    </PageHeader>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.items.length" :label="t('loginEvents')" :rows="data.items" :search-text="item => [item.principal, item.ip, sources[item.source]].join(' ')" server-page v-slot="{ rows: displayed }">
        <thead role="rowgroup">
          <tr role="row">
            <th role="columnheader" scope="col">{{ t('time') }}</th><th role="columnheader" scope="col">{{ t('service') }}</th><th role="columnheader" scope="col">{{ t('signInName') }}</th>
            <th role="columnheader" scope="col">{{ t('ipAddress') }}</th><th role="columnheader" scope="col">{{ t('result') }}</th><th role="columnheader" scope="col">{{ t('value2fa') }}</th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="event in displayed" :key="event.id">
            <td role="cell" :data-label="t('time')">
              <template v-if="event.first_seen_at">
                <div>{{ t('firstSeenFormatdate', { formatDate: formatDate(event.first_seen_at) }) }}</div>
                <div>{{ t('lastSeenFormatdate', { formatDate: formatDate(event.occurred_at) }) }}</div>
              </template>
              <template v-else>{{ formatDate(event.occurred_at) }}</template>
            </td>
            <td role="cell" :data-label="t('service')">{{ sources[event.source] }}</td>
            <td role="cell" :data-label="t('signInName')">{{ event.principal ?? t('unknown') }}</td>
            <td role="cell" :data-label="t('ipAddress')" class="mono">{{ event.ip ?? '—' }}</td>
            <td role="cell" :data-label="t('result')">
              <StatusPill :tone="event.success ? 'success' : 'danger'">
                {{ event.throttle_scope ? throttleLabels[event.throttle_scope] : event.success ? t('succeeded') : t('failed') }}
              </StatusPill>
              <div v-if="event.first_seen_at">{{ event.attempt_count }} {{ event.attempt_count === 1 ? t('attempt') : t('attempts') }}</div>
            </td>
            <td role="cell" :data-label="t('value2fa')">{{ twoFactorLabel(event) }}</td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else :title="t('noLoginEventsToDisplay')" />
      <nav v-if="cursors.length || data?.next_before_id" :aria-label="t('loginLogPages')">
        <button type="button" :disabled="!cursors.length" @click="previous">{{ t('previous') }}</button>
        <button type="button" :disabled="!data?.next_before_id" @click="next">{{ t('next') }}</button>
      </nav>
    </ResourceState>
  </section>
</template>
