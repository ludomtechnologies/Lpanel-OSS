<script setup lang="ts">
import { ArrowUpRight, ChevronDown } from '@lucide/vue'
import { computed, defineAsyncComponent, ref, shallowRef, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'

import { useContextCommands } from '../../shared/command-search'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'
import { siteSettingCommands } from '../site-settings'
import { siteRoute, siteTabGroups, siteTabs, type SiteTab } from '../site-tabs'
import InstallAppWizard from '../components/InstallAppWizard.vue'
import SiteOverview from './SiteOverview.vue'

const SiteCopy = defineAsyncComponent(() => import('../components/SiteCopy.vue'))
const SiteEditing = defineAsyncComponent(() => import('./SitesView.vue'))
const Dns = defineAsyncComponent(() => import('../../shared/views/DnsView.vue'))
const Ssl = defineAsyncComponent(() => import('./SslView.vue'))
const Runtime = defineAsyncComponent(() => import('./SiteRuntime.vue'))
const Apps = defineAsyncComponent(() => import('./SiteApps.vue'))
const Files = defineAsyncComponent(() => import('../../shared/components/FileManager.vue'))
const Git = defineAsyncComponent(() => import('./SiteGitRepositories.vue'))
const Cron = defineAsyncComponent(() => import('./CronJobsView.vue'))
const Backups = defineAsyncComponent(() => import('./BackupsView.vue'))
const Waf = defineAsyncComponent(() => import('./WafView.vue'))
const Images = defineAsyncComponent(() => import('../components/SiteImages.vue'))
const PageCache = defineAsyncComponent(() => import('../../shared/components/PageCacheSettings.vue'))
const Tools = defineAsyncComponent(() => import('./SiteToolsView.vue'))
const Uptime = defineAsyncComponent(() => import('./UptimeView.vue'))
const Traffic = defineAsyncComponent(() => import('../../shared/views/TrafficView.vue'))
const ErrorLogs = defineAsyncComponent(() => import('../../shared/views/SiteErrorLogs.vue'))

const route = useRoute()
const api = useClientApi()
const id = computed(() => Number(route.params.id))
const tab = computed(() => siteTabs.find(({ id }) => id === route.params.tab) ?? siteTabs[0])
const { data, pending, error, refresh } = useResource(async (signal) => {
  const [accounts, sites] = await Promise.all([api.accounts(signal), api.sites(signal)])
  return { accounts, sites }
}, 'Could not load this site.', { keepDataOnError: true })
const site = computed(() => data.value?.sites.find((site) => site.id === id.value))
const account = computed(() => data.value?.accounts.find(({ id }) => id === site.value?.account_id))
const active = computed(() => account.value?.status === 'active')
const ready = computed(() => site.value?.pending_action === null)
useContextCommands(() => {
  const current = site.value
  if (!current || !account.value || error.value) return []
  return [
    ...siteTabs.map((tab) => ({ label: `${tab.label} (current site)`, to: siteRoute(current.id, tab.id), icon: tab.icon,
      keywords: `${current.domain} ${'keywords' in tab ? tab.keywords : ''}` })),
    ...siteSettingCommands(current, `${current.domain} (current site)`),
  ]
})
const visitUrl = computed(() => {
  if (!site.value || !globalThis.location?.origin) return undefined
  const url = new globalThis.URL(globalThis.location.origin)
  url.protocol = 'https:'
  url.host = site.value.domain
  url.port = ''
  return url.hostname === site.value.domain ? url.href : undefined
})
const groups = siteTabGroups.map(({ label, tabs }) => ({ label, tabs: tabs as readonly SiteTab[] }))
const activeGroup = computed(() => groups.find(({ tabs }) => tabs.includes(tab.value.id)))
const openGroup = shallowRef<typeof groups[number]>()
watch([id, tab], () => {
  const group = activeGroup.value
  openGroup.value = group && group.tabs.length > 1 ? group : undefined
}, { immediate: true })
const groupTabs = computed(() => siteTabs.filter(({ id }) => openGroup.value?.tabs.includes(id)))
const installing = ref(false)
watch([id, tab, () => route.query.install], () => {
  installing.value = tab.value.id === 'apps' && typeof route.query.install === 'string' && /^\d+$/.test(route.query.install)
}, { immediate: true })

function installerClosed() {
  installing.value = false
  void refresh()
}
</script>

<template>
  <section class="easy-touch">
    <PageHeader :title="site?.domain ?? 'Site details'" :description="site ? `Hosting account ${account?.username ?? site.account_id}` : 'Manage a hosted site and its services.'">
      <a v-if="visitUrl && ready" class="button-link primary" :href="visitUrl" target="_blank" rel="noopener noreferrer">
        Visit site <ArrowUpRight :size="15" aria-hidden="true" />
      </a>
    </PageHeader>
    <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
      <template v-if="site && account">
        <nav class="site-tabs" :aria-label="`Sections for ${site.domain}`">
          <div class="site-tab-groups">
            <template v-for="group in groups" :key="group.label">
              <RouterLink v-if="group.tabs.length === 1" :to="siteRoute(site.id, group.tabs[0])">{{ group.label }}</RouterLink>
              <button v-else type="button" class="ghost" :class="{ 'site-group-active': activeGroup === group }"
                :aria-expanded="openGroup === group" aria-controls="site-tab-links"
                @click="openGroup = openGroup === group ? undefined : group">
                {{ group.label }}<ChevronDown :size="15" aria-hidden="true" />
              </button>
            </template>
          </div>
          <div id="site-tab-links" :hidden="!openGroup" class="site-tab-links" role="group" :aria-label="openGroup?.label">
            <RouterLink v-for="item in groupTabs" :key="item.id" :to="siteRoute(site.id, item.id)" :data-site-tab="item.id">
              {{ item.id === 'runtime' ? 'PHP settings' : item.label }}
            </RouterLink>
          </div>
        </nav>
        <div :key="`${site.id}-${tab.id}`" class="site-tab-content">
          <template v-if="tab.id === 'overview'">
            <SiteOverview :site="site" :account="account" />
            <SiteCopy v-if="active && ready && data" :key="site.id" :site="site" :sites="data.sites" />
          </template>
          <template v-else-if="tab.id === 'domains'">
            <SiteEditing :scope="{ id: site.id, editor: 'domains' }" @changed="refresh" />
            <RouterLink class="button-link primary" :to="{ name: 'connect-domain', query: { site: site.id } }">Connect domain</RouterLink>
            <details class="easy-advanced"><summary>Advanced domain settings</summary>
              <Dns :domain="site.domain" />
              <Tools :site-id="site.id" />
            </details>
          </template>
          <Ssl v-else-if="tab.id === 'ssl'" :site-id="site.id" />
          <template v-else-if="tab.id === 'runtime'">
            <SiteEditing :scope="{ id: site.id, editor: 'php' }" @changed="refresh" />
            <PageCache v-if="ready || site.pending_action === 'configure_page_cache'" :site-id="site.id" @changed="refresh" />
            <Images v-if="ready" :site-id="site.id" :active="active" />
            <RouterLink :to="siteRoute(site.id, 'apps')">Manage hosted apps and Redis</RouterLink>
          </template>
          <template v-else-if="tab.id === 'apps'">
            <Runtime :key="site.id" :site-id="site.id" :active="active && ready" />
            <button v-if="active" class="primary" type="button" @click="installing = true">Install app</button>
            <Apps :site="site" :active="active" />
            <InstallAppWizard v-if="active && installing" :site="site" @close="installerClosed" />
          </template>
          <Files v-else-if="tab.id === 'files'" :account-id="String(account.id)" :initial-folder="`web/${site.domain}/public_html`" />
          <Git v-else-if="tab.id === 'git'" :site-id="site.id" :active="active && ready" />
          <Cron v-else-if="tab.id === 'cron'" :account-id="account.id" />
          <Backups v-else-if="tab.id === 'backups'" :account-id="account.id" />
          <Waf v-else-if="tab.id === 'security'" :site-id="site.id" />
          <Uptime v-else-if="tab.id === 'uptime'" :site-id="site.id" />
          <Traffic v-else-if="tab.id === 'traffic'" :site-id="String(site.id)" />
          <ErrorLogs v-else-if="tab.id === 'error-logs'" :site-id="String(site.id)" />
        </div>
      </template>
      <EmptyState v-else title="Site unavailable" text="This site could not be found in your hosting accounts.">
        <RouterLink class="button-link primary" :to="{ name: 'sites' }">View your sites</RouterLink>
      </EmptyState>
    </ResourceState>
  </section>
</template>
