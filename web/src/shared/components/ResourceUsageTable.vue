<script setup lang="ts">
import type { components } from '../api/schema'
import DataTable from './DataTable.vue'
import EmptyState from './EmptyState.vue'

defineProps<{ usage: components['schemas']['ResourceUsage'] }>()

function bytes(value: number | null) {
  if (value === null) return '—'
  const [unit, scale] = value >= 2 ** 30 ? ['GiB', 2 ** 30] : value >= 2 ** 20 ? ['MiB', 2 ** 20] : value >= 2 ** 10 ? ['KiB', 2 ** 10] : ['B', 1]
  return `${(value / scale).toLocaleString(undefined, { maximumFractionDigits: 1 })} ${unit}`
}

function cpu(value: number | null) {
  return value === null ? '—' : `${(value / 1_000_000).toLocaleString(undefined, { maximumFractionDigits: 3 })} s`
}
</script>

<template>
  <EmptyState v-if="!usage.supported" title="Resource accounting is unavailable on this server." />
  <EmptyState v-else-if="!usage.groups.length" title="No account cgroups are currently reporting usage." />
  <template v-else>
    <p>Memory and tasks are current. CPU time and disk I/O accumulate over each cgroup’s lifetime.</p>
    <DataTable label="Account resource usage">
      <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Workload</th><th role="columnheader" scope="col">CPU time</th><th role="columnheader" scope="col">Memory</th><th role="columnheader" scope="col">Disk reads</th><th role="columnheader" scope="col">Disk writes</th><th role="columnheader" scope="col">Tasks</th></tr></thead>
      <tbody role="rowgroup">
        <tr role="row" v-for="group in usage.groups" :key="group.label">
          <th role="rowheader" scope="row">{{ group.label }}</th>
          <td role="cell" data-label="CPU time">{{ cpu(group.cpu_usec) }}</td><td role="cell" data-label="Memory">{{ bytes(group.memory_bytes) }}</td>
          <td role="cell" data-label="Disk reads">{{ bytes(group.read_bytes) }}</td><td role="cell" data-label="Disk writes">{{ bytes(group.write_bytes) }}</td>
          <td role="cell" data-label="Tasks">{{ group.tasks?.toLocaleString() ?? '—' }}</td>
        </tr>
      </tbody>
    </DataTable>
  </template>
</template>
