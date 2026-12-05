<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'

const api = useClientApi()
const accounts = useResource(api.accounts, 'Could not load hosting accounts.')
const available = computed(() => (accounts.data.value ?? [])
  .filter((account) => account.status !== 'deleting')
  .map((account) => ({ id: account.id_exact ?? account.id, username: account.username })))
const selected = ref<number | string>()
const usage = useResource((signal) => {
  return selected.value === undefined ? Promise.resolve(null) : api.resourceUsage(selected.value, signal)
}, 'Could not load resource usage.')

watch(available, (items) => {
  if (!items.some(({ id }) => id === selected.value)) selected.value = items[0]?.id
})
watch(selected, usage.refresh)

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
  <section>
    <PageHeader title="Resource usage" description="View CPU, memory and disk I/O for your account sessions and apps on the panel server.">
      <button type="button" :disabled="selected === undefined || usage.pending.value" @click="usage.refresh">Refresh</button>
    </PageHeader>
    <ResourceState :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
      <EmptyState v-if="!available.length" title="You have no available hosting accounts." />
      <template v-else>
        <label class="field">Hosting account
          <select v-model="selected">
            <option v-for="account in available" :key="account.id" :value="account.id">{{ account.username }}</option>
          </select>
        </label>
        <ResourceState :pending="usage.pending.value" :error="usage.error.value" @retry="usage.refresh">
          <EmptyState v-if="usage.data.value && !usage.data.value.supported" title="Resource accounting is unavailable on this server." />
          <EmptyState v-else-if="!usage.data.value?.groups.length" title="No account cgroups are currently reporting usage." />
          <template v-else>
            <p>Memory is current. CPU time and disk I/O accumulate over each cgroup’s lifetime. A dash indicates an unavailable counter.</p>
            <DataTable label="Account resource usage">
              <thead><tr><th scope="col">Workload</th><th scope="col">CPU time</th><th scope="col">Memory</th><th scope="col">Disk reads</th><th scope="col">Disk writes</th></tr></thead>
              <tbody>
                <tr v-for="group in usage.data.value.groups" :key="group.label">
                  <th scope="row">{{ group.label }}</th>
                  <td>{{ cpu(group.cpu_usec) }}</td><td>{{ bytes(group.memory_bytes) }}</td>
                  <td>{{ bytes(group.read_bytes) }}</td><td>{{ bytes(group.write_bytes) }}</td>
                </tr>
              </tbody>
            </DataTable>
          </template>
        </ResourceState>
      </template>
    </ResourceState>
  </section>
</template>
