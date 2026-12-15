<script setup lang="ts">
import { ArrowUpRight } from '@lucide/vue'
import { computed, defineAsyncComponent, ref, watch, watchPostEffect } from 'vue'
import { RouterLink, useRoute } from 'vue-router'

import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'
import { advancedSiteTabs, siteRoute, siteTabs } from '../site-tabs'
import InstallAppWizard from '../components/InstallAppWizard.vue'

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
const Tools = defineAsyncComponent(() => import('./SiteToolsView.vue'))
const Uptime = defineAsyncComponent(() => import('./UptimeView.vue'))
const Traffic = defineAsyncComponent(() => import('../../shared/views/TrafficView.vue'))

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
const visitUrl = computed(() => {
  if (!site.value || !globalThis.location?.origin) return undefined
  const url = new globalThis.URL(globalThis.location.origin)
  url.protocol = 'https:'
  url.host = site.value.domain
  url.port = ''
  return url.hostname === site.value.domain ? url.href : undefined
})
const advancedLink = ref(false)
watch(tab, (item) => { if (advancedSiteTabs.includes(item.id)) advancedLink.value = true }, { immediate: true })
const installing = ref(false)
const navigation = ref<globalThis.HTMLElement>()
watchPostEffect(() => {
  const current = tab.value.id
  const list = navigation.value
  const link = list?.querySelector?.<globalThis.HTMLElement>(`[data-site-tab="${current}"]`)
  if (!list || !link || list.scrollWidth <= list.clientWidth) return
  const bounds = list.getBoundingClientRect()
  const target = link.getBoundingClientRect()
  if (target.left < bounds.left || target.right > bounds.right) {
    list.scrollLeft += target.left - bounds.left - (bounds.width - target.width) / 2
  }
})
watch([id, tab], () => { installing.value = false })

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
        <nav ref="navigation" class="site-tabs" :aria-label="`Sections for ${site.domain}`">
          <RouterLink v-for="item in siteTabs.filter(({ id }) => advancedLink || !advancedSiteTabs.includes(id))" :key="item.id" :to="siteRoute(site.id, item.id)" :data-site-tab="item.id">
            {{ item.label }}
          </RouterLink>
          <button type="button" class="ghost" :aria-expanded="advancedLink" @click="advancedLink = !advancedLink">Advanced</button>
        </nav>
        <div :key="`${site.id}-${tab.id}`" class="site-tab-content">
          <section v-if="tab.id === 'overview'" class="client-surface">
            <h3>Website at a glance</h3>
            <dl class="site-summary">
              <div><dt>Status</dt><dd><StatusPill :tone="active && ready ? 'success' : 'warning'">{{ !ready ? 'We’re applying a change' : active ? 'Ready to use' : 'Ask your provider to activate hosting' }}</StatusPill></dd></div>
              <div><dt>Security certificate (HTTPS)</dt><dd><RouterLink :to="siteRoute(site.id, 'ssl')">{{ site.ssl_enabled ? 'Secure browsing is on' : site.ssl_pending ? 'We’re requesting a free certificate' : 'Set up secure browsing' }}</RouterLink></dd></div>
              <div><dt>Website addresses</dt><dd><RouterLink :to="siteRoute(site.id, 'domains')">{{ 1 + site.aliases.length + site.pointers.length }} attached</RouterLink></dd></div>
            </dl>
            <div class="actions">
              <RouterLink class="button-link" :to="siteRoute(site.id, 'files')">Open file manager</RouterLink>
              <RouterLink class="button-link" :to="{ name: 'connect-domain', query: { site: site.id } }">Connect domain</RouterLink>
              <RouterLink v-if="site.app_install_job_id" :to="{ name: 'job', params: { id: site.app_install_job_id } }">Installation job</RouterLink>
            </div>
          </section>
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
            <Runtime :site-id="site.id" :active="active" />
          </template>
          <template v-else-if="tab.id === 'apps'">
            <button v-if="active" class="primary" type="button" @click="installing = true">Install app</button>
            <Apps :site="site" :active="active" />
            <InstallAppWizard v-if="installing" :site="site" @close="installerClosed" />
          </template>
          <Files v-else-if="tab.id === 'files'" :account-id="String(account.id)" :initial-folder="`web/${site.domain}/public_html`" />
          <Git v-else-if="tab.id === 'git'" :site-id="site.id" :active="active && ready" />
          <Cron v-else-if="tab.id === 'cron'" :account-id="account.id" />
          <Backups v-else-if="tab.id === 'backups'" :account-id="account.id" />
          <Waf v-else-if="tab.id === 'security'" :site-id="site.id" />
          <Uptime v-else-if="tab.id === 'uptime'" :site-id="site.id" />
          <Traffic v-else-if="tab.id === 'traffic'" :site-id="String(site.id)" />
        </div>
      </template>
      <EmptyState v-else title="Site unavailable" text="This site could not be found in your hosting accounts.">
        <RouterLink class="button-link primary" :to="{ name: 'sites' }">View your sites</RouterLink>
      </EmptyState>
    </ResourceState>
  </section>
</template>
