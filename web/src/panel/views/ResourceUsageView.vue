<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref, watch } from 'vue'

import ResourceUsageTable from '../../shared/components/ResourceUsageTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'

const api = useClientApi()
const accounts = useResource(api.accounts, t('couldNotLoadHostingAccounts'))
const available = computed(() => (accounts.data.value ?? [])
  .filter((account) => account.status !== 'deleting')
  .map((account) => ({ id: account.id_exact ?? account.id, username: account.username })))
const selected = ref<number | string>()
const usage = useResource((signal) => {
  return selected.value === undefined ? Promise.resolve(null) : api.resourceUsage(selected.value, signal)
}, t('couldNotLoadResourceUsage'))

watch(available, (items) => {
  if (!items.some(({ id }) => id === selected.value)) selected.value = items[0]?.id
})
watch(selected, usage.refresh)

</script>

<template>
  <section>
    <PageHeader :title="t('resourceUsage')" :description="t('viewCpuMemoryDiskIOAnd')">
      <button type="button" :disabled="selected === undefined || usage.pending.value" @click="usage.refresh">{{ t('refresh') }}</button>
    </PageHeader>
    <ResourceState :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
      <EmptyState v-if="!available.length" :title="t('youHaveNoAvailableHostingAccounts')" />
      <template v-else>
        <label class="field">{{ t('hostingAccount') }}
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
