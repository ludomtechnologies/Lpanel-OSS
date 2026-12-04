<script setup lang="ts">
import PageHeader from '../../shared/components/PageHeader.vue'
import { computed, ref } from 'vue'

import EmptyState from '../../shared/components/EmptyState.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'
import SiteApps from './SiteApps.vue'
import SiteRuntime from './SiteRuntime.vue'

const api = useClientApi()
const { data, pending, error, refresh } = useResource(async (signal) => {
  const [sites, accounts] = await Promise.all([api.sites(signal), api.accounts(signal)])
  return { sites, accounts }
}, 'Could not load your sites.')
const siteId = ref<number>()
const selected = computed(() => data.value?.sites.find(({ id }) => id === siteId.value) ?? data.value?.sites[0])
const active = computed(() => data.value?.accounts.some(
  ({ id, status }) => id === selected.value?.account_id && status === 'active',
) ?? false)
</script>

<template>
  <section aria-labelledby="apps-title">
    <PageHeader title="Installed apps" description="Manage installed apps, hosted runtimes, and Redis on your sites." heading-id="apps-title" />
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="selected">
        <div class="client-surface client-form site-picker">
          <label class="field">Site
            <select :value="selected.id" @change="siteId = Number(($event.target as HTMLSelectElement).value)">
              <option v-for="site in data?.sites" :key="site.id" :value="site.id">{{ site.domain }}</option>
            </select>
          </label>
        </div>
        <SiteRuntime :key="`runtime-${selected.id}`" :site-id="selected.id" :active="active" />
        <SiteApps :key="selected.id" :site="selected" :active="active" />
      </template>
      <EmptyState v-else title="You have no sites yet.">
        <RouterLink class="button-link" :to="{ name: 'sites' }">Manage sites</RouterLink>
      </EmptyState>
    </ResourceState>
  </section>
</template>
