<script setup lang="ts">
import { t } from '../../shared/i18n'

import { ChevronDown, ChevronRight, Download, RefreshCw, Search, UserRound } from '@lucide/vue'
import { ref, shallowRef } from 'vue'

import type { paths } from '../../shared/api/schema'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { formatDate, useAction, useResource } from '../../shared/resource'
import { auditTarget, dateBounds, initials, relativeTime, useLogPages } from '../activity'
import { useAdminApi } from '../api'
import LogDates from '../components/LogDates.vue'
import LogDetails from '../components/LogDetails.vue'

type Query = NonNullable<paths['/api/admin/audit-log']['get']['parameters']['query']>
const api = useAdminApi()
const { cursors, expanded, before, move, reset, toggle } = useLogPages()
const filters = shallowRef<Query>({})
const search = ref('')
const actor = ref('')
const action = ref('')
const category = ref('')
const result = ref<Query['result']>()
const range = ref('')
const first = ref('')
const last = ref('')
const { data, pending, error, refresh } = useResource(
  (signal) => api.auditLog({ ...filters.value, before_id: before.value }, globalThis.AbortSignal.any([signal, globalThis.AbortSignal.timeout(10_000)])),
  () => t('couldNotLoadTheAuditLog'),
)
const download = useAction()
const categories = ['account', 'api_key', 'auth', 'backup', 'db', 'guard', 'job', 'mail', 'order', 'plan', 'service', 'settings', 'site', 'ssl']
const labels = { get recorded() { return t('recorded') }, get requested() { return t('requested') }, get success() { return t('succeeded') }, get failed() { return t('failed') } }
const tones = { recorded: undefined, requested: 'info', success: 'success', failed: 'danger' } as const
const categoryTone = (event: string) => {
  const category = event.split('.')[0]
  return ['auth', 'guard', 'firewall'].includes(category) ? 'warning'
    : ['site', 'account', 'ssl', 'db'].includes(category) ? 'info' : undefined
}

function apply() {
  filters.value = {
    q: search.value.trim() || undefined, actor: actor.value.trim() || undefined,
    action: action.value.trim() || undefined, category: category.value || undefined,
    result: result.value || undefined, ...dateBounds(range.value, first.value, last.value),
  }
  reset()
  void refresh()
}

function clear() {
  search.value = actor.value = action.value = category.value = range.value = first.value = last.value = ''
  result.value = undefined
  apply()
}

function exportCsv() {
  return download.run(async (signal) => {
    const file = await api.exportAuditLog(filters.value, signal)
    const url = globalThis.URL.createObjectURL(file)
    const link = globalThis.document.createElement('a')
    link.href = url
    link.download = 'audit-log.csv'
    link.click()
    globalThis.setTimeout(() => globalThis.URL.revokeObjectURL(url), 1000)
  }, t('couldNotExportTheAuditLog'))
}
</script>

<template>
  <section class="admin-log">
    <PageHeader :title="t('auditLog')" :description="t('reviewAdministrativeActionsAndChangesAcrossThePanel')">
      <button type="button" :disabled="download.busy.value" :title="t('downloadUpTo2000EventsMatchingTheApplied')" @click="exportCsv">
        <Download :size="16" aria-hidden="true" /> {{ t('exportCsv') }}
      </button>
      <template #secondary>
        <button type="button" :disabled="pending" @click="reset(); refresh()"><RefreshCw :size="16" aria-hidden="true" /> {{ t('refresh') }}</button>
      </template>
    </PageHeader>
    <form class="admin-surface log-filters" :aria-label="t('auditFilters')" @submit.prevent="apply">
      <label class="field log-search">{{ t('search') }}
        <input v-model="search" type="search" maxlength="160" :placeholder="t('actionTargetOrIp')">
      </label>
      <label class="field">{{ t('actor') }} <input v-model="actor" type="text" maxlength="160" :placeholder="t('nameOrId')"></label>
      <label class="field">{{ t('action') }} <input v-model="action" type="text" maxlength="160" :placeholder="t('eGSiteCreate')"></label>
      <label class="field">{{ t('category') }}
        <input v-model.trim="category" list="audit-categories" maxlength="40" pattern="[a-zA-Z0-9_\-]+" :placeholder="t('allCategories')">
        <datalist id="audit-categories"><option v-for="key in categories" :key="key" :value="key" /></datalist>
      </label>
      <label class="field">{{ t('result') }}
        <select v-model="result"><option :value="undefined">{{ t('allResults') }}</option>
          <option v-for="(label, key) in labels" :key="key" :value="key">{{ label }}</option>
        </select>
      </label>
      <LogDates v-model:range="range" v-model:first="first" v-model:last="last" />
      <div class="actions log-filter-actions">
        <button type="submit" class="primary"><Search :size="15" aria-hidden="true" /> {{ t('apply') }}</button>
        <button type="button" @click="clear">{{ t('clear') }}</button>
      </div>
    </form>
    <section class="admin-surface log-results" :aria-label="t('recordedEvents')">
      <ResourceState :pending="pending" :error="error" @retry="refresh">
        <DataTable v-if="data?.items.length" :label="t('auditEvents')" :rows="data.items" server-page compact v-slot="{ rows }">
          <thead><tr><th scope="col">{{ t('time') }}</th><th scope="col">{{ t('actor') }}</th><th scope="col">{{ t('action') }}</th><th scope="col">{{ t('target') }}</th><th scope="col">{{ t('result') }}</th><th scope="col"><span class="sr-only">{{ t('details') }}</span></th></tr></thead>
          <tbody>
            <template v-for="event in rows" :key="event.id">
              <tr>
                <td :data-label="t('time')"><time :datetime="event.created_at"><strong>{{ relativeTime(event.created_at) }}</strong><small>{{ formatDate(event.created_at) }}</small></time></td>
                <td :data-label="t('actor')">
                  <div class="log-actor">
                    <span class="log-avatar" aria-hidden="true"><template v-if="event.actor">{{ initials(event.actor) }}</template><UserRound v-else :size="15" /></span>
                    <div><strong>{{ event.actor || (event.user_id ? t('user2') + event.user_id : t('system')) }}</strong><small v-if="event.ip">{{ event.ip }}</small></div>
                  </div>
                </td>
                <td :data-label="t('action')"><StatusPill :tone="categoryTone(event.action)"><code>{{ event.action }}</code></StatusPill></td>
                <td :data-label="t('target')"><RouterLink v-if="auditTarget(event.target, event.details)" :to="auditTarget(event.target, event.details)!">{{ event.target }}</RouterLink><span v-else>{{ event.target || '—' }}</span></td>
                <td :data-label="t('result')"><StatusPill :tone="tones[event.result ?? 'recorded']">{{ labels[event.result ?? 'recorded'] }}</StatusPill></td>
                <td :data-label="t('details')">
                  <button type="button" class="log-expand" :aria-expanded="expanded === String(event.id)" :aria-label="t('detailsForActionEventId', { action: event.action, id: event.id })" @click="toggle(String(event.id))">
                    <ChevronDown v-if="expanded === String(event.id)" :size="16" aria-hidden="true" /><ChevronRight v-else :size="16" aria-hidden="true" />
                  </button>
                </td>
              </tr>
              <tr v-if="expanded === String(event.id)" class="log-detail-row"><td colspan="6"><LogDetails :fields="event.details ?? {}" /></td></tr>
            </template>
          </tbody>
        </DataTable>
        <EmptyState v-else :title="t('noAuditEventsFound')" :description="t('tryADifferentDateRangeOrClearTheFilters')" />
        <nav v-if="cursors.length || data?.next_before_id" class="log-pages" :aria-label="t('auditLogPages')">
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
