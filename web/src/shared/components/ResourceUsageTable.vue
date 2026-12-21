<script setup lang="ts">
import { formatNumber } from '../format'
import { t } from '../i18n'
import type { components } from '../api/schema'
import DataTable from './DataTable.vue'
import EmptyState from './EmptyState.vue'

defineProps<{ usage: components['schemas']['ResourceUsage'] }>()

function bytes(value: number | null) {
  if (value === null) return '—'
  const [unit, scale] = value >= 2 ** 30 ? ['GiB', 2 ** 30] : value >= 2 ** 20 ? ['MiB', 2 ** 20] : value >= 2 ** 10 ? ['KiB', 2 ** 10] : ['B', 1]
  return `${formatNumber(value / scale, { maximumFractionDigits: 1 })} ${unit}`
}

function cpu(value: number | null) {
  return value === null ? '—' : `${formatNumber(value / 1_000_000, { maximumFractionDigits: 3 })} s`
}
</script>

<template>
  <EmptyState v-if="!usage.supported" :title="t('resourceAccountingIsUnavailableOnThisServer')" />
  <EmptyState v-else-if="!usage.groups.length" :title="t('noAccountCgroupsAreCurrentlyReportingUsage')" />
  <template v-else>
    <p>{{ t('memoryAndTasksAreCurrentCpuTime') }}</p>
    <DataTable :label="t('accountResourceUsage')">
      <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('workload') }}</th><th role="columnheader" scope="col">{{ t('cpuTime') }}</th><th role="columnheader" scope="col">{{ t('memory') }}</th><th role="columnheader" scope="col">{{ t('diskReads') }}</th><th role="columnheader" scope="col">{{ t('diskWrites') }}</th><th role="columnheader" scope="col">{{ t('tasks') }}</th></tr></thead>
      <tbody role="rowgroup">
        <tr role="row" v-for="group in usage.groups" :key="group.label">
          <th role="rowheader" scope="row">{{ group.label }}</th>
          <td role="cell" :data-label="t('cpuTime')">{{ cpu(group.cpu_usec) }}</td><td role="cell" :data-label="t('memory')">{{ bytes(group.memory_bytes) }}</td>
          <td role="cell" :data-label="t('diskReads')">{{ bytes(group.read_bytes) }}</td><td role="cell" :data-label="t('diskWrites')">{{ bytes(group.write_bytes) }}</td>
          <td role="cell" :data-label="t('tasks')">{{ group.tasks == null ? '—' : formatNumber(group.tasks) }}</td>
        </tr>
      </tbody>
    </DataTable>
  </template>
</template>
