<script setup lang="ts">
import { formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'

import { ChevronDown, ChevronRight, Globe, LockKeyhole, RefreshCw, Search, ShieldAlert } from '@lucide/vue'
import { ref, shallowRef } from 'vue'
import { twoFactorLabel } from '../../shared/api/activity'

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
  () => t('couldNotLoadSignInEvents'),
)
const summary = useResource((signal) => api.loginSummary(withTimeout(signal)), () => t('couldNotLoadTheSignInSummary'))
const sources = { get panel() { return t('panel') }, ssh: 'SSH', ftp: 'FTP', get mail() { return t('mail') } }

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
    <PageHeader :title="t('loginLogs')" :description="t('reviewSignInsAndRepeatedFailuresAcrossPanelSsh')">
      <button type="button" :disabled="pending" @click="reset(); refresh(); summary.refresh()"><RefreshCw :size="16" aria-hidden="true" /> {{ t('refresh') }}</button>
    </PageHeader>
    <ResourceState :pending="summary.pending.value" :error="summary.error.value" @retry="summary.refresh">
      <div v-if="summary.data.value" class="log-kpis">
        <StatTile :label="t('failedLogins')" :value="formatNumber(summary.data.value.failed)" :icon="ShieldAlert" :hint="summary.data.value.approximate ? t('last24HoursIncludesGroupedAttempts') : t('last24Hours')" />
        <StatTile :label="t('uniqueSourceIps')" :value="formatNumber(summary.data.value.unique_ips)" :icon="Globe" :hint="t('last24HoursRecordedSources')" />
        <StatTile :label="t('throttledSources')" :value="formatNumber(summary.data.value.throttled)" :icon="LockKeyhole" :hint="t('last24HoursIpOrSignInRateLimits')" />
      </div>
    </ResourceState>
    <form class="admin-surface log-filters" :aria-label="t('loginFilters')" @submit.prevent="apply">
      <label class="field log-search">{{ t('user') }} <input v-model="principal" type="search" maxlength="320" :placeholder="t('usernameOrEmail')"></label>
      <label class="field log-search">{{ t('ipAddress') }} <input v-model="ip" type="search" maxlength="64" :placeholder="t('ipv4OrIpv6')"></label>
      <label class="field">{{ t('result') }}
        <select v-model="result">
          <option :value="undefined">{{ t('allResults') }}</option><option value="success">{{ t('succeeded') }}</option><option value="failed">{{ t('failed') }}</option><option value="locked">{{ t('throttled') }}</option>
        </select>
      </label>
      <LogDates v-model:range="range" v-model:first="first" v-model:last="last" />
      <div class="actions log-filter-actions">
        <button type="submit" class="primary"><Search :size="15" aria-hidden="true" /> {{ t('apply') }}</button>
        <button type="button" @click="clear">{{ t('clear') }}</button>
      </div>
    </form>
    <section class="admin-surface log-results" :aria-label="t('signInEvents')">
      <ResourceState :pending="pending" :error="error" @retry="refresh">
        <DataTable v-if="data?.items.length" :label="t('loginEvents')" :rows="data.items" server-page compact v-slot="{ rows }">
          <thead><tr><th scope="col">{{ t('time') }}</th><th scope="col">{{ t('user') }}</th><th scope="col">{{ t('ipAddress') }}</th><th scope="col">{{ t('browserOs') }}</th><th scope="col">{{ t('result') }}</th><th scope="col"><span class="sr-only">{{ t('details') }}</span></th></tr></thead>
          <tbody>
            <template v-for="event in rows" :key="event.id">
              <tr :class="{ 'log-repeated': (event.recent_ip_failures ?? 0) >= 3 }">
                <td :data-label="t('time')"><time :datetime="event.occurred_at"><strong>{{ relativeTime(event.occurred_at) }}</strong><small>{{ formatDate(event.occurred_at) }}</small></time></td>
                <td :data-label="t('user')"><strong>{{ event.principal ?? t('unknown') }}</strong><small>{{ sources[event.source] }}</small></td>
                <td :data-label="t('ipAddress')">
                  <code>{{ event.ip ?? '—' }}</code>
                  <small v-if="(event.recent_ip_failures ?? 0) >= 3" class="log-repeated-label">{{ t('valueFailuresIn24h', { value: formatNumber(event.recent_ip_failures!) }) }}</small>
                </td>
                <td :data-label="t('browserOs')">{{ browserLabel(event.user_agent) }}</td>
                <td :data-label="t('result')">
                  <StatusPill :tone="event.success ? 'success' : event.throttle_scope ? 'warning' : 'danger'">
                    {{ event.throttle_scope ? t('throttled') : event.success ? t('succeeded') : t('failed') }}
                  </StatusPill>
                  <small v-if="event.first_seen_at">{{ t('valueGroupedAttempts', { value: formatNumber(event.attempt_count) }) }}</small>
                </td>
                <td :data-label="t('details')">
                  <button type="button" class="log-expand" :aria-expanded="expanded === event.id" :aria-label="t('detailsForLoginEventId', { id: event.id })" @click="toggle(event.id)">
                    <ChevronDown v-if="expanded === event.id" :size="16" aria-hidden="true" /><ChevronRight v-else :size="16" aria-hidden="true" />
                  </button>
                </td>
              </tr>
              <tr v-if="expanded === event.id" class="log-detail-row"><td colspan="6">
                <LogDetails :fields="{
                  [t('signInName')]: event.principal, [t('source')]: sources[event.source], [t('ipAddress')]: event.ip,
                  [t('userAgent')]: event.user_agent, [t('firstSeen')]: formatDate(event.first_seen_at ?? event.occurred_at),
                  [t('lastSeen')]: formatDate(event.occurred_at), [t('attempts2')]: event.attempt_count,
                  [t('throttle')]: event.throttle_scope === 'pair' ? t('ipAndSignInName') : event.throttle_scope === 'ip' ? t('sourceIp') : undefined,
                  [t('twoFactorAuthentication')]: twoFactorLabel(event),
                }" />
              </td></tr>
            </template>
          </tbody>
        </DataTable>
        <EmptyState v-else :title="t('noMatchingSignIns')" :description="t('tryClearingTheFiltersSignInHistoryIsRetained')" />
        <nav v-if="cursors.length || data?.next_before_id" class="log-pages" :aria-label="t('loginLogPages')">
          <span>{{ t('pageValue', { value: cursors.length + 1 }) }}</span>
          <div class="actions">
            <button type="button" :disabled="!cursors.length" @click="move(); refresh()">{{ t('previous') }}</button>
            <button type="button" :disabled="!data?.next_before_id" @click="move(data?.next_before_id); refresh()">{{ t('next') }}</button>
          </div>
        </nav>
      </ResourceState>
    </section>
  </section>
</template>
