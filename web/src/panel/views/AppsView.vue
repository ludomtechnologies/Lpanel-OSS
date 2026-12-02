<script setup lang="ts">
import { computed, ref } from 'vue'

import ResourceState from '../../shared/components/ResourceState.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'
import SiteApps from './SiteApps.vue'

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
    <div class="client-heading"><h2 id="apps-title">Installed apps</h2></div>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="selected">
        <div class="client-surface">
          <label class="field">Site
            <select :value="selected.id" @change="siteId = Number(($event.target as HTMLSelectElement).value)">
              <option v-for="site in data?.sites" :key="site.id" :value="site.id">{{ site.domain }}</option>
            </select>
          </label>
        </div>
        <SiteApps :key="selected.id" :site="selected" :active="active" />
      </template>
      <p v-else class="client-surface">You have no sites yet.</p>
    </ResourceState>
  </section>
</template>
