<script setup lang="ts">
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
  'Could not load the audit log.',
)
const download = useAction()
const categories = ['account', 'api_key', 'auth', 'backup', 'db', 'guard', 'job', 'mail', 'order', 'plan', 'service', 'settings', 'site', 'ssl']
const labels = { recorded: 'Recorded', requested: 'Requested', success: 'Succeeded', failed: 'Failed' }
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
  }, 'Could not export the audit log.')
}
</script>

<template>
  <section class="admin-log">
    <PageHeader title="Audit log" description="Review administrative actions and changes across the panel.">
      <button type="button" :disabled="download.busy.value" title="Download up to 2,000 events matching the applied filters" @click="exportCsv">
        <Download :size="16" aria-hidden="true" /> Export CSV
      </button>
      <template #secondary>
        <button type="button" :disabled="pending" @click="reset(); refresh()"><RefreshCw :size="16" aria-hidden="true" /> Refresh</button>
      </template>
    </PageHeader>
    <form class="admin-surface log-filters" aria-label="Audit filters" @submit.prevent="apply">
      <label class="field log-search">Search
        <input v-model="search" type="search" maxlength="160" placeholder="Action, target or IP">
      </label>
      <label class="field">Actor <input v-model="actor" type="text" maxlength="160" placeholder="Name or ID"></label>
      <label class="field">Action <input v-model="action" type="text" maxlength="160" placeholder="e.g. site.create"></label>
      <label class="field">Category
        <input v-model.trim="category" list="audit-categories" maxlength="40" pattern="[a-zA-Z0-9_\-]+" placeholder="All categories">
        <datalist id="audit-categories"><option v-for="key in categories" :key="key" :value="key" /></datalist>
      </label>
      <label class="field">Result
        <select v-model="result"><option :value="undefined">All results</option>
          <option v-for="(label, key) in labels" :key="key" :value="key">{{ label }}</option>
        </select>
      </label>
      <LogDates v-model:range="range" v-model:first="first" v-model:last="last" />
      <div class="actions log-filter-actions">
        <button type="submit" class="primary"><Search :size="15" aria-hidden="true" /> Apply</button>
        <button type="button" @click="clear">Clear</button>
      </div>
    </form>
    <section class="admin-surface log-results" aria-label="Recorded events">
      <ResourceState :pending="pending" :error="error" @retry="refresh">
        <DataTable v-if="data?.items.length" label="Audit events" :rows="data.items" server-page compact v-slot="{ rows }">
          <thead><tr><th scope="col">Time</th><th scope="col">Actor</th><th scope="col">Action</th><th scope="col">Target</th><th scope="col">Result</th><th scope="col"><span class="sr-only">Details</span></th></tr></thead>
          <tbody>
            <template v-for="event in rows" :key="event.id">
              <tr>
                <td data-label="Time"><time :datetime="event.created_at"><strong>{{ relativeTime(event.created_at) }}</strong><small>{{ formatDate(event.created_at) }}</small></time></td>
                <td data-label="Actor">
                  <div class="log-actor">
                    <span class="log-avatar" aria-hidden="true"><template v-if="event.actor">{{ initials(event.actor) }}</template><UserRound v-else :size="15" /></span>
                    <div><strong>{{ event.actor || (event.user_id ? 'User #' + event.user_id : 'System') }}</strong><small v-if="event.ip">{{ event.ip }}</small></div>
                  </div>
                </td>
                <td data-label="Action"><StatusPill :tone="categoryTone(event.action)"><code>{{ event.action }}</code></StatusPill></td>
                <td data-label="Target"><RouterLink v-if="auditTarget(event.target, event.details)" :to="auditTarget(event.target, event.details)!">{{ event.target }}</RouterLink><span v-else>{{ event.target || '—' }}</span></td>
                <td data-label="Result"><StatusPill :tone="tones[event.result ?? 'recorded']">{{ labels[event.result ?? 'recorded'] }}</StatusPill></td>
                <td data-label="Details">
                  <button type="button" class="log-expand" :aria-expanded="expanded === String(event.id)" :aria-label="`Details for ${event.action} event ${event.id}`" @click="toggle(String(event.id))">
                    <ChevronDown v-if="expanded === String(event.id)" :size="16" aria-hidden="true" /><ChevronRight v-else :size="16" aria-hidden="true" />
                  </button>
                </td>
              </tr>
              <tr v-if="expanded === String(event.id)" class="log-detail-row"><td colspan="6"><LogDetails :fields="event.details ?? {}" /></td></tr>
            </template>
          </tbody>
        </DataTable>
        <EmptyState v-else title="No audit events found" description="Try a different date range or clear the filters." />
        <nav v-if="cursors.length || data?.next_before_id" class="log-pages" aria-label="Audit log pages">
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
