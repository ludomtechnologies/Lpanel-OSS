<script setup lang="ts">
import { t } from '../../shared/i18n'
import PageHeader from '../../shared/components/PageHeader.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import { useConfirmation } from '../../shared/confirmation'
import Badge from '../../shared/components/StatusPill.vue'
import DataTable from '../../shared/components/DataTable.vue'
import RowActions from '../../shared/components/RowActions.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, ref, watch, watchPostEffect } from 'vue'
import { RouterLink, useRoute } from 'vue-router'

import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'
import InstallAppWizard from '../components/InstallAppWizard.vue'
import { siteRoute, siteTabs } from '../site-tabs'

const props = defineProps<{ scope?: { id: number; editor: 'domains' | 'php' } }>()
const emit = defineEmits<{ changed: [] }>()
const scopedSite = computed(() => data.value?.sites.find(({ id }) => id === props.scope?.id))
const scopedEditable = computed(() => data.value?.accounts.some(
  ({ id, status }) => id === scopedSite.value?.account_id && status === 'active',
))
const siteReports = computed(() => [
  ...siteTabs.flatMap((item) => 'legacy' in item ? [{ name: item.legacy, label: item.label }] : []),
  { name: 'site-tools', get label() { return t('siteTools') } },
])

const pendingLabels: Record<NonNullable<ClientSchema['SiteView']['pending_action']>, string> = {
  get create() { return t('creationPending') },
  get delete() { return t('deletionPending') },
  get set_php() { return t('phpChangePending') },
  get set_aliases() { return t('domainChangePending') },
  get configure_page_cache() { return t('pageCacheChangePending') },
}
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const api = useClientApi()
const route = useRoute()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(async (signal) => {
  const [accounts, sites] = await Promise.all([api.accounts(signal), api.sites(signal)])
  return { accounts, sites }
}, t('couldNotLoadYourSites'))
const available = computed(() => data.value?.accounts.filter(
  (account) => account.status === 'active' && account.site_count < account.plan.max_sites,
) ?? [])
watchPostEffect(() => {
  if (props.scope || route.hash !== '#add-site' || !available.value.length) return
  const form = globalThis.document?.getElementById('add-site')
  form?.focus()
  form?.scrollIntoView?.({ block: 'start' })
})
const { busy, run } = useAction()
const certificateFilter = ref('all')
const filteredSites = computed(() => (data.value?.sites ?? []).filter(
  (site) => certificateFilter.value === 'all' || site.ssl_enabled === (certificateFilter.value === 'enabled'),
))
const siteSearch = (site: { domain: string; aliases: string[]; pointers: string[] }) => [site.domain, ...site.aliases, ...site.pointers].join(' ')
const accountId = ref<number | ''>('')
const domain = ref('')
const parentId = ref<number | ''>('')
const parents = computed(() => data.value?.sites.filter(
  (site) => site.account_id === accountId.value && !site.pending_action,
) ?? [])
const parent = computed(() => parents.value.find(({ id }) => id === parentId.value))
const editing = ref<ClientSchema['SiteView'] | null>(null)
const domainEditor = ref<{ site: ClientSchema['SiteView']; aliases: string; pointers: string } | null>(null)
const domainUsage = computed(() => {
  const account = data.value?.accounts.find(({ id }) => id === domainEditor.value?.site.account_id)
  if (!account || !data.value) return null
  const used = data.value.sites.filter(({ account_id }) => account_id === account.id)
    .reduce((total, site) => total + site.aliases.length + site.pointers.length, 0)
  return { used, limit: account.plan.max_domain_attachments }
})
const installing = ref<ClientSchema['SiteView'] | null>(null)
const phpVersion = ref('')
const phpAccountId = computed(() => editing.value?.account_id ?? scopedSite.value?.account_id)
const php = useResource(signal => phpAccountId.value === undefined
  ? Promise.resolve(null)
  : api.sitePhpVersions(signal, phpAccountId.value), t('couldNotLoadPhpVersionsOnThis'))
watch(phpAccountId, () => { void php.refresh() })
const phpOptions = computed(() => php.data.value?.versions ?? [])
const phpUnavailable = computed(() => {
  const version = (editing.value ?? scopedSite.value)?.php_version
  return !php.pending.value && php.data.value && version && !phpOptions.value.includes(version) ? version : null
})

function refreshSites() {
  void refresh()
  void php.refresh()
}

function closeInstaller() {
  installing.value = null
  void refresh()
}

function editPhp(site: ClientSchema['SiteView']) {
  domainEditor.value = null
  editing.value = site
  phpVersion.value = site.php_version
}

function editDomains(site: ClientSchema['SiteView']) {
  editing.value = null
  domainEditor.value = { site, aliases: site.aliases.join('\n'), pointers: site.pointers.join('\n') }
}

function saveDomains() {
  const draft = domainEditor.value
  if (pending.value || !draft) return
  const names = (value: string) => value.split('\n').map((line) => line.trim()).filter(Boolean)
  void run(async (signal) => {
    await api.setSiteDomains(draft.site.id, { aliases: names(draft.aliases), pointers: names(draft.pointers) }, signal)
    if (signal.aborted) return
    domainEditor.value = null
    toast.show(t('domainNamesUpdated'))
    await refresh()
    emit('changed')
  }, t('couldNotChangeTheDomainNames'))
}

function savePhp() {
  const site = editing.value
  const version = phpVersion.value
  if (pending.value || !site || !version || version === site.php_version) return
  void run(async (signal) => {
    await api.setSitePhp(site.id, { php_version: version }, signal)
    if (signal.aborted) return
    editing.value = null
    toast.show(t('sitePhpVersionUpdated'))
    await refresh()
    emit('changed')
  }, t('couldNotChangeThePhpVersion'))
}

function create() {
  const account = available.value.find(({ id }) => id === accountId.value)
  if (pending.value || !account || !domain.value) return
  const body = parent.value
    ? { account_id: account.id, parent_site_id: parent.value.id, domain: `${domain.value}.${parent.value.domain}` }
    : { account_id: account.id, domain: domain.value }
  void run(async (signal) => {
    await api.createSite(body, signal)
    if (signal.aborted) return
    domain.value = ''
    toast.show(t('siteCreated'))
    await refresh()
  }, t('couldNotCreateTheSite'))
}

function requestRemove(site: ClientSchema['SiteView']) {
  if (pending.value || busy.value) return
  confirmation.value = {
    title: t('deleteSite'),
    message: t('deleteTheSiteForDomain', { domain: site.domain }),
    action: t('deleteSite'),
    danger: true,
    verification: site.domain,
    run: () => remove(site),
  }
}

function remove(site: ClientSchema['SiteView']) {
  if (pending.value || busy.value) return
  void run(async (signal) => {
    await api.deleteSite(site.id, signal)
    if (signal.aborted) return
    toast.show(t('siteDeleted'))
    await refresh()
  }, t('couldNotDeleteTheSite'))
}
</script>

<template>
  <section :aria-labelledby="scope ? undefined : 'sites-title'">
    <PageHeader v-if="!scope" :title="t('websites')" :description="t('manageYourWebsiteAddressesFilesAndApps')" heading-id="sites-title">
      <RouterLink v-if="available.length" class="button-link primary" :to="{ name: 'new-website' }">{{ t('createAWebsite') }}</RouterLink>
      <template #secondary>
        <button type="button" :disabled="pending || busy" @click="refreshSites">{{ t('refresh') }}</button>
        <RouterLink v-for="report in siteReports" :key="report.name" :to="{ name: report.name }">{{ report.label }}</RouterLink>
      </template>
    </PageHeader>
    <InstallAppWizard v-if="installing" :site="installing" @close="closeInstaller" />
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <section v-if="scope && scopedSite" class="client-surface">
        <h3 :id="scope.editor === 'domains' ? 'site-domain-names' : 'site-php-version'">{{ scope.editor === 'domains' ? t('domainNames') : t('phpVersion') }}</h3>
        <p v-if="scope.editor === 'domains'">{{ t('aliasesValueParkedDomainsValue2', { value: scopedSite.aliases.join(', ') || t('none'), value2: scopedSite.pointers.join(', ') || t('none') }) }}</p>
        <template v-else>
          <p>{{ t('currentVersionPhpversion', { phpVersion: scopedSite.php_version }) }}</p>
          <p>{{ t('thisSitesToolsUsePhpPhpversion', { phpVersion: scopedSite.php_version }) }}</p>
          <p v-if="phpUnavailable" role="status"><Badge tone="warning">{{ t('phpPhpunavailableIsNoLongerAvailableOn', { phpUnavailable }) }}</Badge></p>
        </template>
        <template v-if="scopedEditable">
          <button v-if="scope.editor === 'domains' && !domainEditor" type="button"
            :disabled="busy || (!!scopedSite.pending_action && scopedSite.pending_action !== 'set_aliases')"
            @click="editDomains(scopedSite)">{{ t('manageDomainNames') }}</button>
          <button v-if="scope.editor === 'php' && !editing" type="button" :disabled="busy" @click="editPhp(scopedSite)">{{ t('changePhp') }}</button>
        </template>
        <p v-else>{{ t('changesRequireAnActiveHostingAccount') }}</p>
      </section>
      <form v-if="editing" class="client-surface client-form" @submit.prevent="savePhp">
        <h3>{{ t('changePhpForDomain', { domain: editing.domain }) }}</h3>
        <p>{{ t('thisChangesPhpFpmAndThePhp') }}</p>
        <p v-if="phpUnavailable && !scope" role="status"><Badge tone="warning">{{ t('phpPhpunavailableIsNoLongerAvailableOn', { phpUnavailable }) }}</Badge></p>
        <fieldset :disabled="busy">
          <label class="field">{{ t('phpVersionAllowedByYourPlan') }}
            <select v-model="phpVersion" :disabled="php.pending.value || !!php.error.value" required>
              <option v-if="!phpOptions.includes(editing.php_version)" :value="editing.php_version" disabled>
                {{ t('phpversionCurrent', { phpVersion: editing.php_version }) }}
              </option>
              <option v-for="version in phpOptions" :key="version" :value="version">
                {{ version }}{{ version === php.data.value?.default_version ? t('default') : '' }}
              </option>
            </select>
          </label>
          <small v-if="php.error.value">{{ php.error.value }}
            <button type="button" @click="php.refresh">{{ t('retry') }}</button>
          </small>
          <div class="actions">
            <button class="primary" type="submit" :disabled="php.pending.value || !!php.error.value || !phpOptions.includes(phpVersion) || phpVersion === editing.php_version">{{ t('savePhpVersion') }}</button>
            <button type="button" @click="editing = null">{{ t('cancel') }}</button>
          </div>
        </fieldset>
      </form>
      <form v-if="domainEditor" class="client-surface client-form" @submit.prevent="saveDomains">
        <h3>{{ t('domainNamesForDomain', { domain: domainEditor.site.domain }) }}</h3>
        <p v-if="domainUsage">{{ t('usedOfLimitAliasesAndParkedDomains', { used: domainUsage.used, limit: domainUsage.limit }) }}</p>
        <p>{{ t('anAdministratorMustApproveEachNewDomain') }}</p>
        <fieldset :disabled="busy">
          <label class="field">{{ t('aliasesOnePerLine') }}
            <textarea v-model="domainEditor.aliases" rows="3" />
            <small>{{ t('aliasesServeTheSameSite') }}</small>
          </label>
          <label class="field">{{ t('parkedDomainsOnePerLine') }}
            <textarea v-model="domainEditor.pointers" rows="3" />
            <small>{{ t('parkedDomainsRedirectToDomain', { domain: domainEditor.site.domain }) }}</small>
          </label>
          <div class="actions">
            <button class="primary" type="submit">{{ t('saveDomainNames') }}</button>
            <button type="button" @click="domainEditor = null">{{ t('cancel') }}</button>
          </div>
        </fieldset>
      </form>
      <DataTable v-if="!scope && data?.sites.length" :label="t('sites')" :rows="filteredSites" :search-text="siteSearch" :sort-text="site => site.domain">
        <template #filters>
          <label>
            <span class="sr-only">{{ t('filterWebsitesByCertificateStatus') }}</span>
            <select v-model="certificateFilter">
              <option value="all">{{ t('anyCertificateStatus') }}</option>
              <option value="enabled">{{ t('secureBrowsingOn') }}</option>
              <option value="disabled">{{ t('secureBrowsingOff') }}</option>
            </select>
          </label>
        </template>
        <template #default="{ rows }">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('domain') }}</th><th role="columnheader" scope="col">{{ t('account') }}</th><th role="columnheader" scope="col">PHP</th><th role="columnheader" scope="col">{{ t('aliases') }}</th><th role="columnheader" scope="col">{{ t('parkedDomains') }}</th><th role="columnheader" scope="col">{{ t('secureBrowsing') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th></tr></thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="site in rows" :key="site.id">
            <th role="rowheader" scope="row">
              <RouterLink class="mono" :to="siteRoute(site.id)">{{ site.domain }}</RouterLink>
              <Badge v-if="site.pending_action" tone="warning">{{ pendingLabels[site.pending_action] }}</Badge>
            </th>
            <td role="cell" :data-label="t('account')">{{ data.accounts.find(({ id }) => id === site.account_id)?.username || '—' }}</td>
            <td role="cell" data-label="PHP">{{ site.php_version }}</td><td class="mono" role="cell" :data-label="t('aliases')">{{ site.aliases.join(', ') || '—' }}</td>
            <td class="mono" role="cell" :data-label="t('parkedDomains')">{{ site.pointers.join(', ') || '—' }}</td>
            <td role="cell" :data-label="t('secureBrowsing')"><Badge :tone="site.ssl_enabled ? 'success' : undefined">{{ site.ssl_enabled ? t('on') : t('needsSetup') }}</Badge></td>
            <td role="cell" :data-label="t('actions')"><RowActions :label="t('actionsForDomain', { domain: site.domain })">
              <button v-if="data.accounts.some(({ id, status }) => id === site.account_id && status === 'active')"
                type="button" :disabled="busy || (!!site.pending_action && site.pending_action !== 'set_aliases')"
                :aria-label="t('manageDomainNamesForDomain', { domain: site.domain })" @click="editDomains(site)">{{ t('manageDomainNames') }}</button>
              <button v-if="data.accounts.some(({ id, status }) => id === site.account_id && status === 'active')"
                type="button" :disabled="busy" :aria-label="t('changePhpForDomain', { domain: site.domain })" @click="editPhp(site)">{{ t('changePhp') }}</button>
              <button v-if="data.accounts.some(({ id, status }) => id === site.account_id && status === 'active')"
                type="button" :disabled="busy || !!installing" :aria-label="t('installAppOnDomain', { domain: site.domain })" @click="installing = site">{{ t('installApp') }}</button>
              <RouterLink v-if="site.app_install_job_id"
                :to="{ name: 'job', params: { id: site.app_install_job_id } }"
                :aria-label="t('installationJobForDomain', { domain: site.domain })">{{ t('installationJob') }}</RouterLink>
              <button class="danger" type="button" :disabled="busy || !!editing || !!domainEditor" :aria-label="t('deleteDomain', { domain: site.domain })" @click="requestRemove(site)">{{ t('delete') }}</button>
            </RowActions></td>
          </tr>
        </tbody>
        </template>
      </DataTable>
      <EmptyState v-else-if="!scope" :title="t('youHaveNoSitesYet')" :text="t('addADomainToAHostingAccount')">
        <a v-if="available.length" class="button-link primary" href="#add-site">{{ t('addASite') }}</a>
        <RouterLink v-else class="button-link primary" :to="{ name: 'upgrade' }">{{ t('viewHostingPlans') }}</RouterLink>
      </EmptyState>
      <form v-if="!scope && available.length" id="add-site" class="client-surface client-form" tabindex="-1" @submit.prevent="create">
        <h3>{{ t('addASite') }}</h3>
        <fieldset :disabled="busy">
          <label class="field">{{ t('account') }}
            <select v-model="accountId" required @change="parentId = ''">
              <option value="" disabled>{{ t('selectAnAccount') }}</option>
              <option v-for="account in available" :key="account.id" :value="account.id">{{ account.username }}</option>
            </select>
          </label>
          <label v-if="parents.length" class="field">{{ t('parentSiteForASubdomain') }}
            <select v-model="parentId">
              <option value="">{{ t('noParentSite') }}</option>
              <option v-for="site in parents" :key="site.id" :value="site.id">{{ site.domain }}</option>
            </select>
          </label>
          <label v-if="parent" class="field">{{ t('subdomainPrefix') }}
            <input v-model.trim="domain" required maxlength="253" placeholder="blog">
            <small>{{ t('valueDomainWillHaveItsOwnDocument', { value: domain || 'blog', domain: parent.domain }) }}</small>
          </label>
          <label v-else class="field">{{ t('domain') }}<input v-model.trim="domain" required maxlength="253" placeholder="example.com"></label>
          <p>{{ t('anAdministratorMustApproveTheDomainFor') }}</p>
          <button class="primary" type="submit">{{ t('createSite') }}</button>
        </fieldset>
      </form>
      <EmptyState v-else-if="!scope" :title="t('noActiveAccountHasRoomForAnother2')" />

    </ResourceState>
    <ConfirmDialog
      v-if="confirmation"
      :title="confirmation.title"
      :message="confirmation.message"
      :action="confirmation.action"
      :danger="confirmation.danger"
      :verification="confirmation.verification"
      @close="closeConfirmation"
      @confirm="confirmAction"
    />
  </section>
</template>
