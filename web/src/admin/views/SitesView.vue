<script setup lang="ts">
import { t } from '../../shared/i18n'

import { RefreshCw } from '@lucide/vue'
import PageCache from '../../shared/components/PageCacheSettings.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import Badge from '../../shared/components/StatusPill.vue'
import DataTable from '../../shared/components/DataTable.vue'
import RowActions from '../../shared/components/RowActions.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, ref, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'

import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { formatDate, splitLines, useAction, useResource } from '../resource'
import ResourceState from '../../shared/components/PanelResourceState.vue'

const api = useAdminApi()
const route = useRoute()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.sites, () => t('couldNotLoadSites'))
const system = useResource(api.system, () => t('couldNotLoadInstalledPhpVersions'))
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
    toast.show(t('siteSaved'))
    await refresh()
  }, t('couldNotSaveTheSite'))
}

function issue(site: AdminSchema['AdminSiteView']) {
  void run(async (signal) => {
    const result = await api.issueSsl(site.id)
    if (signal.aborted) return
    job.value = String(result.id)
    toast.show(t('wereRequestingAFreeSecurityCertificate'))
  }, t('couldNotRequestACertificateCheckThatTheWebsite'), false)
}
</script>

<template>
  <section>
    <PageHeader :title="t('websites')" :description="t('manageWebsiteAddressesAndSecurityCertificates')">
      <RouterLink v-if="route" class="button-link primary" :to="{ name: 'admin-new-website' }">{{ t('createWebsite') }}</RouterLink>
      <template #secondary><button type="button" :disabled="busy || pending || !!editing" @click="refreshSites"><RefreshCw :size="15" aria-hidden="true" /> {{ t('refresh') }}</button></template>
    </PageHeader>
    <p v-if="job" class="admin-banner" role="status">
      {{ t('wereRequestingAFreeCertificate2') }} <RouterLink :to="{ name: 'job', params: { id: job } }">{{ t('checkRequestDetails') }}</RouterLink>
    </p>
    <form v-if="editing" class="admin-surface admin-form" @submit.prevent="save">
      <h3>{{ t('editDomain', { domain: editing.site.domain }) }}</h3>
      <fieldset :disabled="busy">
        <label class="field">{{ t('phpVersion') }}
          <select v-model="editing.php" :disabled="!versions.length">
            <option v-if="!versions.length" :value="editing.php">{{ editing.php }}</option>
            <option v-for="version in versions" :key="version" :value="version">
              {{ version }}{{ version === system.data.value?.php_default ? t('default') : '' }}
            </option>
          </select>
        </label>
        <small>{{ t('allSitesOnThisAccountUseTheSamePhp') }}</small>
        <small v-if="system.error.value">{{ system.error.value }}
          <button type="button" @click="system.refresh">{{ t('retry') }}</button>
        </small>
        <label class="field">{{ t('aliasesOneDomainPerLine') }}<textarea v-model="editing.aliases" rows="4" /></label>
        <label v-if="editing.site.pointers.length" class="field">{{ t('parkedDomainsDeleteLinesToDetach') }}<textarea v-model="editing.pointers" rows="4" /></label>
        <div class="actions">
          <button class="primary" type="submit">{{ t('saveSite') }}</button>
          <button type="button" @click="editing = null">{{ t('cancel') }}</button>
        </div>
      </fieldset>
    </form>
    <PageCache v-if="editing && (editing.site.pending_action === null || editing.site.pending_action === 'configure_page_cache')"
      :key="editing.site.id" :site-id="editing.site.id" @changed="refresh" />
    <p v-if="selectedSite" class="actions">{{ t('websiteSelectedsite', { selectedSite }) }} <RouterLink :to="{ name: 'sites' }">{{ t('showAllWebsites') }}</RouterLink></p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.length" :label="t('sites')" :rows="filteredSites" :search-text="siteSearch" :sort-text="site => site.domain">
        <template #filters>
          <label>
            <span class="sr-only">{{ t('filterWebsitesByCertificateStatus') }}</span>
            <select v-model="certificateFilter">
              <option value="all">{{ t('anyCertificateStatus') }}</option>
              <option value="expiring">{{ t('expiringCertificates') }}</option>
              <option value="enabled">{{ t('secureBrowsingOn') }}</option>
              <option value="disabled">{{ t('secureBrowsingOff') }}</option>
            </select>
          </label>
        </template>
        <template #default="{ rows }">
        <thead role="rowgroup">
          <tr role="row">
            <th role="columnheader" scope="col">{{ t('domain') }}</th><th role="columnheader" scope="col">{{ t('accountId') }}</th><th role="columnheader" scope="col">PHP</th>
            <th role="columnheader" scope="col">{{ t('aliases') }}</th><th role="columnheader" scope="col">{{ t('parkedDomains') }}</th><th role="columnheader" scope="col">{{ t('secureBrowsing') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="site in rows" :key="site.id">
            <th class="mono" role="rowheader" scope="row">{{ site.domain }}</th><td class="mono" role="cell" :data-label="t('accountId')">{{ site.account_id }}</td><td role="cell" data-label="PHP">{{ site.php_version }}</td>
            <td class="mono" role="cell" :data-label="t('aliases')">{{ site.aliases.join(', ') || '—' }}</td>
            <td class="mono" role="cell" :data-label="t('parkedDomains')">{{ site.pointers.join(', ') || '—' }}</td>
            <td role="cell" :data-label="t('secureBrowsing')">
              <Badge :tone="site.ssl_enabled ? 'success' : undefined">{{ site.ssl_enabled ? t('on') : t('needsSetup') }}</Badge>
              <small v-if="site.certificate?.expires_at">{{ t('expiresValue', { value: formatDate(site.certificate?.expires_at) }) }}</small>
            </td>
            <td role="cell" :data-label="t('actions')">
              <RowActions :label="t('actionsForDomain', { domain: site.domain })">
                <button type="button" :disabled="busy || !!editing" @click="edit(site)">{{ t('edit') }}</button>
                <RouterLink :to="{ name: 'admin-site-error-logs', params: { id: site.id } }">{{ t('errorLogs') }}</RouterLink>
                <button type="button" :disabled="busy || !!editing" @click="issue(site)">{{ site.ssl_enabled ? t('renewCertificate') : t('getFreeCertificate') }}</button>
              </RowActions>
            </td>
          </tr>
        </tbody>
        </template>
      </DataTable>
      <EmptyState v-else :title="t('noHostedSitesYet')" :text="t('aSiteAppearsHereOnceAHostingAccountIs')">
        <RouterLink class="button-link primary" :to="{ name: 'orders' }">{{ t('reviewHostingOrders') }}</RouterLink>
      </EmptyState>
    </ResourceState>
  </section>
</template>
