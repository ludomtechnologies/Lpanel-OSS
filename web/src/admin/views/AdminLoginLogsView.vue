<script setup lang="ts">
import { ChevronDown, ChevronRight, Globe, LockKeyhole, RefreshCw, Search, ShieldAlert } from '@lucide/vue'
import { ref, shallowRef } from 'vue'

import type { paths } from '../../shared/api/schema'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatTile from '../../shared/components/StatTile.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { formatDate, useResource } from '../../shared/resource'
import { browserLabel, dateBounds, relativeTime, useLogPages } from '../activity'
import { useAdminApi } from '../api'
import LogDates from '../components/LogDates.vue'
import LogDetails from '../components/LogDetails.vue'

type Query = NonNullable<paths['/api/admin/login-logs']['get']['parameters']['query']>
const api = useAdminApi()
const { cursors, expanded, before, move, reset, toggle } = useLogPages()
const query = shallowRef<Query>({})
const principal = ref('')
const ip = ref('')
const result = ref<Query['result']>()
const range = ref('')
const first = ref('')
const last = ref('')
const withTimeout = (signal: globalThis.AbortSignal) => globalThis.AbortSignal.any([signal, globalThis.AbortSignal.timeout(10_000)])
const { data, pending, error, refresh } = useResource(
  (signal) => api.loginLogs({ ...query.value, before_id: before.value }, withTimeout(signal)),
  'Could not load sign-in events.',
)
const summary = useResource((signal) => api.loginSummary(withTimeout(signal)), 'Could not load the sign-in summary.')
const sources = { panel: 'Panel', ssh: 'SSH', ftp: 'FTP', mail: 'Mail' }
const format = new Intl.NumberFormat()

function apply() {
  query.value = {
    principal: principal.value.trim() || undefined, ip: ip.value.trim() || undefined,
    result: result.value || undefined, ...dateBounds(range.value, first.value, last.value),
  }
  reset()
  void refresh()
}

function clear() {
  principal.value = ip.value = range.value = first.value = last.value = ''
  result.value = undefined
  apply()
}
</script>

<template>
  <section class="admin-log">
    <PageHeader title="Login logs" description="Review sign-ins and repeated failures across panel, SSH, FTP, and mail.">
      <button type="button" :disabled="pending" @click="reset(); refresh(); summary.refresh()"><RefreshCw :size="16" aria-hidden="true" /> Refresh</button>
    </PageHeader>
    <ResourceState :pending="summary.pending.value" :error="summary.error.value" @retry="summary.refresh">
      <div v-if="summary.data.value" class="log-kpis">
        <StatTile label="Failed logins" :value="format.format(summary.data.value.failed)" :icon="ShieldAlert" :hint="summary.data.value.approximate ? 'Last 24 hours · includes grouped attempts' : 'Last 24 hours'" />
        <StatTile label="Unique source IPs" :value="format.format(summary.data.value.unique_ips)" :icon="Globe" hint="Last 24 hours · recorded sources" />
        <StatTile label="Throttled sources" :value="format.format(summary.data.value.throttled)" :icon="LockKeyhole" hint="Last 24 hours · IP or sign-in rate limits" />
      </div>
    </ResourceState>
    <form class="admin-surface log-filters" aria-label="Login filters" @submit.prevent="apply">
      <label class="field log-search">User <input v-model="principal" type="search" maxlength="320" placeholder="Username or email"></label>
      <label class="field log-search">IP address <input v-model="ip" type="search" maxlength="64" placeholder="IPv4 or IPv6"></label>
      <label class="field">Result
        <select v-model="result">
          <option :value="undefined">All results</option><option value="success">Succeeded</option><option value="failed">Failed</option><option value="locked">Throttled</option>
        </select>
      </label>
      <LogDates v-model:range="range" v-model:first="first" v-model:last="last" />
      <div class="actions log-filter-actions">
        <button type="submit" class="primary"><Search :size="15" aria-hidden="true" /> Apply</button>
        <button type="button" @click="clear">Clear</button>
      </div>
    </form>
    <section class="admin-surface log-results" aria-label="Sign-in events">
      <ResourceState :pending="pending" :error="error" @retry="refresh">
        <DataTable v-if="data?.items.length" label="Login events" :rows="data.items" server-page compact v-slot="{ rows }">
          <thead><tr><th scope="col">Time</th><th scope="col">User</th><th scope="col">IP address</th><th scope="col">Browser / OS</th><th scope="col">Result</th><th scope="col"><span class="sr-only">Details</span></th></tr></thead>
          <tbody>
            <template v-for="event in rows" :key="event.id">
              <tr :class="{ 'log-repeated': (event.recent_ip_failures ?? 0) >= 3 }">
                <td data-label="Time"><time :datetime="event.occurred_at"><strong>{{ relativeTime(event.occurred_at) }}</strong><small>{{ formatDate(event.occurred_at) }}</small></time></td>
                <td data-label="User"><strong>{{ event.principal ?? 'Unknown' }}</strong><small>{{ sources[event.source] }}</small></td>
                <td data-label="IP address">
                  <code>{{ event.ip ?? '—' }}</code>
                  <small v-if="(event.recent_ip_failures ?? 0) >= 3" class="log-repeated-label">{{ format.format(event.recent_ip_failures!) }} failures in 24h</small>
                </td>
                <td data-label="Browser / OS">{{ browserLabel(event.user_agent) }}</td>
                <td data-label="Result">
                  <StatusPill :tone="event.success ? 'success' : event.throttle_scope ? 'warning' : 'danger'">
                    {{ event.throttle_scope ? 'Throttled' : event.success ? 'Succeeded' : 'Failed' }}
                  </StatusPill>
                  <small v-if="event.first_seen_at">{{ format.format(event.attempt_count) }} grouped attempts</small>
                </td>
                <td data-label="Details">
                  <button type="button" class="log-expand" :aria-expanded="expanded === event.id" :aria-label="`Details for login event ${event.id}`" @click="toggle(event.id)">
                    <ChevronDown v-if="expanded === event.id" :size="16" aria-hidden="true" /><ChevronRight v-else :size="16" aria-hidden="true" />
                  </button>
                </td>
              </tr>
              <tr v-if="expanded === event.id" class="log-detail-row"><td colspan="6">
                <LogDetails :fields="{
                  'Sign-in name': event.principal, 'Source': sources[event.source], 'IP address': event.ip,
                  'User agent': event.user_agent, 'First seen': formatDate(event.first_seen_at ?? event.occurred_at),
                  'Last seen': formatDate(event.occurred_at), 'Attempts': event.attempt_count,
                  'Throttle': event.throttle_scope === 'pair' ? 'IP and sign-in name' : event.throttle_scope === 'ip' ? 'Source IP' : undefined,
                  'Two-factor authentication': event.two_factor_used == null ? 'Unknown' : event.two_factor_used ? 'Used' : 'Not used',
                }" />
              </td></tr>
            </template>
          </tbody>
        </DataTable>
        <EmptyState v-else title="No matching sign-ins" description="Try clearing the filters. Sign-in history is retained for 30 days." />
        <nav v-if="cursors.length || data?.next_before_id" class="log-pages" aria-label="Login log pages">
          <span>Page {{ cursors.length + 1 }}</span>
          <div class="actions">
            <button type="button" :disabled="!cursors.length" @click="move(); refresh()">Previous</button>
            <button type="button" :disabled="!data?.next_before_id" @click="move(data?.next_before_id); refresh()">Next</button>
          </div>
        </nav>
      </ResourceState>
    </section>
  </section>
</template>
