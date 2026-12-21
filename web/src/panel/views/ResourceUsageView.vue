<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import ResourceUsageTable from '../../shared/components/ResourceUsageTable.vue'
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

</script>

<template>
  <section>
    <PageHeader title="Resource usage" description="View CPU, memory, disk I/O and tasks for your hosting account on the panel server.">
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
          <ResourceUsageTable v-if="usage.data.value" :usage="usage.data.value" />
        </ResourceState>
      </template>
    </ResourceState>
  </section>
</template>
