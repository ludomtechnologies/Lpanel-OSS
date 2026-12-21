<script setup lang="ts">
import { Activity, RefreshCw } from '@lucide/vue'
import PageCache from '../../shared/components/PageCacheSettings.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import Badge from '../../shared/components/StatusPill.vue'
import DataTable from '../../shared/components/DataTable.vue'
import RowActions from '../../shared/components/RowActions.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, ref, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'

import { useContextCommands } from '../../shared/command-search'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { formatDate, splitLines, useAction, useResource } from '../resource'
import ResourceState from '../../shared/components/PanelResourceState.vue'

const api = useAdminApi()
const route = useRoute()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.sites, 'Could not load sites.')
const system = useResource(api.system, 'Could not load installed PHP versions.')
const { busy, run } = useAction()
const certificateFilter = ref('all')
watch(() => route?.query.certificate, (value) => {
  if (typeof value === 'string') certificateFilter.value = 'expiring'
}, { immediate: true })
const selectedSite = computed(() => typeof route?.query.site === 'string' ? route.query.site : '')
const filteredSites = computed(() => (data.value ?? []).filter(
  (site) => (!selectedSite.value || selectedSite.value === String(site.id))
    && (certificateFilter.value === 'all' || (certificateFilter.value === 'expiring'
    ? site.certificate?.expires_at && Date.parse(site.certificate.expires_at) <= Date.now() + 14 * 86_400_000
      && (typeof route?.query.certificate !== 'string' || route.query.certificate === 'all' || route.query.certificate === site.domain)
    : site.ssl_enabled === (certificateFilter.value === 'enabled'))),
))
useContextCommands(() => (error.value ? [] : filteredSites.value).map(({ id, domain }) => ({
  label: 'Error logs', context: domain, to: { name: 'admin-site-error-logs', params: { id } },
  icon: Activity, keywords: 'nginx php-fpm fastcgi',
})))
const siteSearch = (site: { domain: string; aliases: string[]; pointers: string[] }) => [site.domain, ...site.aliases, ...site.pointers].join(' ')
const editing = ref<{ site: AdminSchema['AdminSiteView']; php: string; aliases: string; pointers: string } | null>(null)
const job = ref<string | null>(null)
const versions = computed(() => {
  const installed = system.data.value?.php_versions
  if (!installed?.length || !editing.value) return []
  return [...new Set([editing.value.site.php_version, ...installed])]
})

function refreshSites() {
  void refresh()
  void system.refresh()
}

function edit(site: AdminSchema['AdminSiteView']) {
  editing.value = { site, php: site.php_version, aliases: site.aliases.join('\n'), pointers: site.pointers.join('\n') }
}

function save() {
  if (!editing.value) return
  const draft = editing.value
  const { site, php, aliases, pointers } = draft
  void run(async (signal) => {
    if (php !== site.php_version) {
      draft.site = await api.setSitePhp(site.id, { php_version: php }, signal)
    }
    if (signal.aborted) return
    const names = splitLines(aliases)
    const retained = splitLines(pointers)
    const pointersChanged = retained.length !== site.pointers.length || retained.some((name, index) => name !== site.pointers[index])
    if (pointersChanged || names.length !== site.aliases.length || names.some((name, index) => name !== site.aliases[index])) {
      draft.site = await api.setSiteAliases(site.id, { aliases: names, ...(pointersChanged ? { pointers: retained } : {}) }, signal)
    }
    if (signal.aborted) return
    editing.value = null
    toast.show('Site saved.')
    await refresh()
  }, 'Could not save the site.')
}

function issue(site: AdminSchema['AdminSiteView']) {
  void run(async (signal) => {
    const result = await api.issueSsl(site.id)
    if (signal.aborted) return
    job.value = String(result.id)
    toast.show('We’re requesting a free security certificate.')
  }, 'Could not request a certificate. Check that the website address points here and try again.', false)
}
</script>

<template>
  <section>
    <PageHeader title="Websites" description="Manage website addresses and security certificates.">
      <RouterLink v-if="route" class="button-link primary" :to="{ name: 'admin-new-website' }">Create website</RouterLink>
      <template #secondary><button type="button" :disabled="busy || pending || !!editing" @click="refreshSites"><RefreshCw :size="15" aria-hidden="true" /> Refresh</button></template>
    </PageHeader>
    <p v-if="job" class="admin-banner" role="status">
      We’re requesting a free certificate. <RouterLink :to="{ name: 'job', params: { id: job } }">Check request details</RouterLink>
    </p>
    <form v-if="editing" class="admin-surface admin-form" @submit.prevent="save">
      <h3>Edit {{ editing.site.domain }}</h3>
      <fieldset :disabled="busy">
        <label class="field">PHP version
          <select v-model="editing.php" :disabled="!versions.length">
            <option v-if="!versions.length" :value="editing.php">{{ editing.php }}</option>
            <option v-for="version in versions" :key="version" :value="version">
              {{ version }}{{ version === system.data.value?.php_default ? ' (default)' : '' }}
            </option>
          </select>
        </label>
        <small>All sites on this account use the same PHP version.</small>
        <small v-if="system.error.value">{{ system.error.value }}
          <button type="button" @click="system.refresh">Retry</button>
        </small>
        <label class="field">Aliases (one domain per line)<textarea v-model="editing.aliases" rows="4" /></label>
        <label v-if="editing.site.pointers.length" class="field">Parked domains (delete lines to detach)<textarea v-model="editing.pointers" rows="4" /></label>
        <div class="actions">
          <button class="primary" type="submit">Save site</button>
          <button type="button" @click="editing = null">Cancel</button>
        </div>
      </fieldset>
    </form>
    <PageCache v-if="editing && (editing.site.pending_action === null || editing.site.pending_action === 'configure_page_cache')"
      :key="editing.site.id" :site-id="editing.site.id" @changed="refresh" />
    <p v-if="selectedSite" class="actions">Website #{{ selectedSite }} <RouterLink :to="{ name: 'sites' }">Show all websites</RouterLink></p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.length" label="Sites" :rows="filteredSites" :search-text="siteSearch" :sort-text="site => site.domain">
        <template #filters>
          <label>
            <span class="sr-only">Filter websites by certificate status</span>
            <select v-model="certificateFilter">
              <option value="all">Any certificate status</option>
              <option value="expiring">Expiring certificates</option>
              <option value="enabled">Secure browsing on</option>
              <option value="disabled">Secure browsing off</option>
            </select>
          </label>
        </template>
        <template #default="{ rows }">
        <thead role="rowgroup">
          <tr role="row">
            <th role="columnheader" scope="col">Domain</th><th role="columnheader" scope="col">Account ID</th><th role="columnheader" scope="col">PHP</th>
            <th role="columnheader" scope="col">Aliases</th><th role="columnheader" scope="col">Parked domains</th><th role="columnheader" scope="col">Secure browsing</th><th role="columnheader" scope="col">Actions</th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="site in rows" :key="site.id">
            <th class="mono" role="rowheader" scope="row">{{ site.domain }}</th><td class="mono" role="cell" data-label="Account ID">{{ site.account_id }}</td><td role="cell" data-label="PHP">{{ site.php_version }}</td>
            <td class="mono" role="cell" data-label="Aliases">{{ site.aliases.join(', ') || '—' }}</td>
            <td class="mono" role="cell" data-label="Parked domains">{{ site.pointers.join(', ') || '—' }}</td>
            <td role="cell" data-label="Secure browsing">
              <Badge :tone="site.ssl_enabled ? 'success' : undefined">{{ site.ssl_enabled ? 'On' : 'Needs setup' }}</Badge>
              <small v-if="site.certificate?.expires_at">Expires {{ formatDate(site.certificate?.expires_at) }}</small>
            </td>
            <td role="cell" data-label="Actions">
              <RowActions :label="`Actions for ${site.domain}`">
                <button type="button" :disabled="busy || !!editing" @click="edit(site)">Edit</button>
                <RouterLink :to="{ name: 'admin-site-error-logs', params: { id: site.id } }">Error logs</RouterLink>
                <button type="button" :disabled="busy || !!editing" @click="issue(site)">{{ site.ssl_enabled ? 'Renew certificate' : 'Get free certificate' }}</button>
              </RowActions>
            </td>
          </tr>
        </tbody>
        </template>
      </DataTable>
      <EmptyState v-else title="No hosted sites yet" text="A site appears here once a hosting account is provisioned.">
        <RouterLink class="button-link primary" :to="{ name: 'orders' }">Review hosting orders</RouterLink>
      </EmptyState>
    </ResourceState>
  </section>
</template>
