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
      <thead><tr><th scope="col">Workload</th><th scope="col">CPU time</th><th scope="col">Memory</th><th scope="col">Disk reads</th><th scope="col">Disk writes</th><th scope="col">Tasks</th></tr></thead>
      <tbody>
        <tr v-for="group in usage.groups" :key="group.label">
          <th scope="row">{{ group.label }}</th>
          <td>{{ cpu(group.cpu_usec) }}</td><td>{{ bytes(group.memory_bytes) }}</td>
          <td>{{ bytes(group.read_bytes) }}</td><td>{{ bytes(group.write_bytes) }}</td>
          <td>{{ group.tasks?.toLocaleString() ?? '—' }}</td>
        </tr>
      </tbody>
    </DataTable>
  </template>
</template>
