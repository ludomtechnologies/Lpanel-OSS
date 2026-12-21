<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import type { components } from '../api/schema'
import { useResource } from '../resource'
import DataTable from './DataTable.vue'
import EmptyState from './EmptyState.vue'
import ResourceState from './PanelResourceState.vue'
import UptimeIncidents from './UptimeIncidents.vue'

type UptimeRow = components['schemas']['UptimeRow']
type Signal = InstanceType<typeof globalThis.AbortController>['signal']
const props = defineProps<{
  load: (month: string, before: string | undefined, signal: Signal) => Promise<components['schemas']['UptimeReport']>
  loadIncidents: (target: string, before: number | undefined, signal: Signal) => Promise<components['schemas']['IncidentPage']>
}>()

const date = new Date()
const monthFormat = new Intl.DateTimeFormat(undefined, { month: 'long', year: 'numeric', timeZone: 'UTC' })
const months = Array.from({ length: 13 }, (_, i) => {
  const start = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() - i, 1))
  return { value: start.toISOString().slice(0, 7), label: monthFormat.format(start) }
})
const month = ref(months[0].value)
const cursor = ref<string>()
const selected = ref<UptimeRow>()
const { data, pending, error, refresh } = useResource(
  (signal) => props.load(month.value, cursor.value, signal),
  'Could not load the uptime report.',
)
const sections = computed(() => [
  { label: 'Sites', rows: data.value?.sites ?? [] },
  { label: 'Services', rows: data.value?.services ?? [] },
].filter(({ rows }) => rows.length))

watch(month, () => { cursor.value = undefined })
watch([month, cursor], refresh)

function duration(seconds: number) {
  if (seconds < 60) return `${seconds} s`
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min`
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor(seconds / 60) % 60
  return `${hours} h ${minutes} min`
}
</script>

<template>
  <section aria-labelledby="uptime-title">
    <div class="actions">
      <h2 id="uptime-title">Monthly uptime</h2>
      <button type="button" :disabled="pending" @click="refresh">Refresh uptime</button>
    </div>
    <label class="field">Report month
      <select v-model="month">
        <option v-for="entry in months" :key="entry.value" :value="entry.value">{{ entry.label }}</option>
      </select>
    </label>
    <p>Reports use UTC and count the time covered by checks.</p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-for="section in sections" :key="section.label">
        <h3>{{ section.label }}</h3>
        <DataTable :label="`${section.label} uptime`">
          <thead role="rowgroup">
            <tr role="row">
              <th role="columnheader" scope="col">Target</th><th role="columnheader" scope="col">Current status</th><th role="columnheader" scope="col">Uptime</th>
              <th role="columnheader" scope="col">Observed</th><th role="columnheader" scope="col">Downtime</th><th role="columnheader" scope="col">Incidents</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="row in section.rows" :key="row.key">
              <th role="rowheader" scope="row">{{ row.label }}</th>
              <td role="cell" data-label="Current status">
                {{ { up: 'Up', down: 'Down', unknown: 'Unknown' }[row.status] }}
                <small v-if="row.status !== 'up' && row.reason"> · {{ row.reason }}</small>
              </td>
              <td role="cell" data-label="Uptime">{{ row.uptime_percent === null ? '—' : `${row.uptime_percent.toFixed(2)}%` }}</td>
              <td role="cell" data-label="Observed">{{ duration(row.observed_seconds) }}</td>
              <td role="cell" data-label="Downtime">{{ duration(row.downtime_seconds) }}</td>
              <td role="cell" data-label="Incidents">
                <button type="button" :aria-label="`Incidents for ${row.label}`" @click="selected = row">View incidents</button>
              </td>
            </tr>
          </tbody>
        </DataTable>
      </div>
      <EmptyState v-if="!sections.length" title="No sites to report." />
      <div v-if="cursor || data?.next_before_id" class="actions">
        <button v-if="cursor" type="button" @click="cursor = undefined">First page</button>
        <button v-if="data?.next_before_id" type="button" @click="cursor = data.next_before_id ?? undefined">More sites</button>
      </div>
    </ResourceState>
    <UptimeIncidents v-if="selected" :key="selected.key" :target="selected" :load="loadIncidents" @close="selected = undefined" />
  </section>
</template>
