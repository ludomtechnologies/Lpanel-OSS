<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref } from 'vue'

import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'
import SiteGitRepositories from './SiteGitRepositories.vue'

const api = useClientApi()
const { data, pending, error, refresh } = useResource(async (signal) => {
  const [sites, accounts] = await Promise.all([api.sites(signal), api.accounts(signal)])
  return { sites, accounts }
}, t('couldNotLoadYourSites'))
const siteId = ref<number>()
const selected = computed(() => data.value?.sites.find(({ id }) => id === siteId.value) ?? data.value?.sites[0])
const active = computed(() => selected.value?.pending_action === null && data.value?.accounts.some(
  ({ id, status }) => id === selected.value?.account_id && status === 'active',
))
</script>

<template>
  <section aria-labelledby="git-title">
    <PageHeader :title="t('gitRepositories')" :description="t('clonePrivateRepositoriesAndPublishADirectory')" heading-id="git-title" />
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="selected">
        <div class="client-surface client-form">
          <label class="field">{{ t('site2') }}
            <select :value="selected.id" @change="siteId = Number(($event.target as HTMLSelectElement).value)">
              <option v-for="site in data?.sites" :key="site.id" :value="site.id">{{ site.domain }}</option>
            </select>
          </label>
        </div>
        <SiteGitRepositories :key="selected.id" :site-id="selected.id" :active="Boolean(active)" />
      </template>
      <EmptyState v-else :title="t('youHaveNoSitesYet')">
        <RouterLink class="button-link" :to="{ name: 'sites' }">{{ t('manageSites') }}</RouterLink>
      </EmptyState>
    </ResourceState>
  </section>
</template>
