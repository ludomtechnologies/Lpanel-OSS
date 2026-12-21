<script setup lang="ts">
import { formatDate, formatNumber } from '../format'
import { t } from '../i18n'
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
const months = Array.from({ length: 13 }, (_, i) => {
  const start = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() - i, 1))
  return { value: start.toISOString().slice(0, 7), label: formatDate(start, { month: 'long', year: 'numeric', timeZone: 'UTC' }) }
})
const month = ref(months[0].value)
const cursor = ref<string>()
const selected = ref<UptimeRow>()
const { data, pending, error, refresh } = useResource(
  (signal) => props.load(month.value, cursor.value, signal),
  t('couldNotLoadTheUptimeReport'),
)
const sections = computed(() => [
  { label: t('sites'), rows: data.value?.sites ?? [] },
  { label: t('services'), rows: data.value?.services ?? [] },
].filter(({ rows }) => rows.length))

watch(month, () => { cursor.value = undefined })
watch([month, cursor], refresh)

function duration(seconds: number) {
  if (seconds < 60) return `${seconds} s`
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min`
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor(seconds / 60) % 60
  return t('hoursHMinutesMin', { hours, minutes })
}
</script>

<template>
  <section aria-labelledby="uptime-title">
    <div class="actions">
      <h2 id="uptime-title">{{ t('monthlyUptime') }}</h2>
      <button type="button" :disabled="pending" @click="refresh">{{ t('refreshUptime') }}</button>
    </div>
    <label class="field">{{ t('reportMonth') }}
      <select v-model="month">
        <option v-for="entry in months" :key="entry.value" :value="entry.value">{{ entry.label }}</option>
      </select>
    </label>
    <p>{{ t('reportsUseUtcAndCountTheTime') }}</p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-for="section in sections" :key="section.label">
        <h3>{{ section.label }}</h3>
        <DataTable :label="t('labelUptime', { label: section.label })">
          <thead role="rowgroup">
            <tr role="row">
              <th role="columnheader" scope="col">{{ t('target') }}</th><th role="columnheader" scope="col">{{ t('currentStatus') }}</th><th role="columnheader" scope="col">{{ t('uptime') }}</th>
              <th role="columnheader" scope="col">{{ t('observed') }}</th><th role="columnheader" scope="col">{{ t('downtime') }}</th><th role="columnheader" scope="col">{{ t('incidents') }}</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="row in section.rows" :key="row.key">
              <th role="rowheader" scope="row">{{ row.label }}</th>
              <td role="cell" :data-label="t('currentStatus')">
                {{ { up: t('up'), down: t('down'), unknown: t('unknown') }[row.status] }}
                <small v-if="row.status !== 'up' && row.reason"> · {{ row.reason }}</small>
              </td>
              <td role="cell" :data-label="t('uptime')">{{ row.uptime_percent === null ? '—' : formatNumber(row.uptime_percent / 100, { style: 'percent', minimumFractionDigits: 2, maximumFractionDigits: 2 }) }}</td>
              <td role="cell" :data-label="t('observed')">{{ duration(row.observed_seconds) }}</td>
              <td role="cell" :data-label="t('downtime')">{{ duration(row.downtime_seconds) }}</td>
              <td role="cell" :data-label="t('incidents')">
                <button type="button" :aria-label="t('incidentsForLabel', { label: row.label })" @click="selected = row">{{ t('viewIncidents') }}</button>
              </td>
            </tr>
          </tbody>
        </DataTable>
      </div>
      <EmptyState v-if="!sections.length" :title="t('noSitesToReport')" />
      <div v-if="cursor || data?.next_before_id" class="actions">
        <button v-if="cursor" type="button" @click="cursor = undefined">{{ t('firstPage') }}</button>
        <button v-if="data?.next_before_id" type="button" @click="cursor = data.next_before_id ?? undefined">{{ t('moreSites') }}</button>
      </div>
    </ResourceState>
    <UptimeIncidents v-if="selected" :key="selected.key" :target="selected" :load="loadIncidents" @close="selected = undefined" />
  </section>
</template>
