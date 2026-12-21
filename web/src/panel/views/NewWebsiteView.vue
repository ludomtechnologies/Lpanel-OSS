<script setup lang="ts">
import { computed, onScopeDispose, ref, watch } from 'vue'
import { onBeforeRouteUpdate, useRoute, useRouter } from 'vue-router'

import { ApiError } from '../../shared/api/panel'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import WizardCard from '../../shared/components/WizardCard.vue'
import { useTerminalJobs } from '../../shared/terminal-jobs'
import { useAppInstallPassword } from '../app-install-password'
import { appLabels } from '../../shared/quick-apps'
import { useAction, useResource } from '../../shared/resource'
import { useSessionStore } from '../../shared/session'
import { websiteAddress, wizardError } from '../../shared/wizard'
import { useClientApi, type ClientSchema } from '../api'
import { siteRoute } from '../site-tabs'
import { appRequest, websiteDefaults, websiteSummary } from '../website-flow'

const route = useRoute()
const router = useRouter()
const session = useSessionStore()
const api = useClientApi()
const terminal = useTerminalJobs()
const { receive, passwordProtected, protectRequest } = useAppInstallPassword()
const { busy, run } = useAction()
let mounted = true
onScopeDispose(() => { mounted = false })
const accounts = useResource(api.accounts, 'Could not load hosting accounts. Try again in a moment.')
const catalog = useResource(api.appCatalog, 'Could not load the app choices.')
const installExisting = computed(() => route.query.app === 'wordpress' && route.query.mode !== 'new')
const sites = useResource(api.sites, 'Could not load your websites.')
const eligibleSites = computed(() => sites.data.value?.filter((site) =>
  Number.isSafeInteger(site.id) && !site.pending_action && accounts.data.value?.some(({ id, status }) => id === site.account_id && status === 'active'),
) ?? [])
const existingId = ref<number>()
const existing = computed(() => eligibleSites.value.find(({ id }) => id === existingId.value))
const showExisting = computed(() => installExisting.value && eligibleSites.value.length > 0)
const useExisting = ref(true)
const selectingExisting = computed(() => showExisting.value && useExisting.value)
const step = ref(0)
const labels = ['Website address', 'Choose what to put on it', 'Review and start']
const domain = ref('')
const accountId = ref<number>()
const phpVersion = ref('')
const php = useResource(signal => accountId.value === undefined
  ? Promise.resolve(null)
  : api.sitePhpVersions(signal, accountId.value), 'Could not load PHP versions on this plan.')
watch(accountId, () => {
  phpVersion.value = ''
  void php.refresh()
})
const available = computed(() => accounts.data.value?.filter(({ id, status, site_count, plan }) =>
  Number.isSafeInteger(id) && status === 'active' && site_count < plan.max_sites) ?? [])
const parentId = ref<number>()
const parentOptions = computed(() => sites.data.value?.filter(({ id, account_id, pending_action }) =>
  Number.isSafeInteger(id) && account_id === accountId.value && !pending_action) ?? [])
const parent = computed(() => parentOptions.value.find(({ id }) => id === parentId.value))
const address = computed(() => selectingExisting.value ? existing.value?.domain ?? ''
  : websiteAddress(parent.value ? `${domain.value.trim()}.${parent.value.domain}` : domain.value))
const app = ref<ClientSchema['AppInstallRequest']['app'] | ''>(route.query.app === 'wordpress' ? 'wordpress' : '')
const choice = computed(() => catalog.data.value?.find((entry) => entry.app === app.value))
const secure = ref(true)
const adminUser = ref('admin')
const email = ref(session.user?.email ?? '')
const message = ref('')
const certJob = ref('')
const appIssue = ref('')
const certIssue = ref('')
const created = ref<ClientSchema['SiteView']>()
const complete = ref(false)
const summary = computed(() => websiteSummary(address.value, app.value ? appLabels[app.value] : 'Empty website', !selectingExisting.value && secure.value,
  selectingExisting.value ? existing.value?.php_version : undefined))
watch(available, (rows) => { if (!accountId.value) accountId.value = websiteDefaults(rows).accountId }, { immediate: true })
watch(eligibleSites, (rows) => { if (!existingId.value) existingId.value = rows[0]?.id }, { immediate: true })
onBeforeRouteUpdate((to, from) => to.query.app === from.query.app || !passwordProtected.value)
watch(() => route.query.app, (recipe) => {
  step.value = 0
  app.value = recipe === 'wordpress' ? 'wordpress' : ''
  domain.value = ''
  useExisting.value = true
  complete.value = false
  created.value = undefined
  certJob.value = ''
  message.value = ''
  appIssue.value = ''
  certIssue.value = ''
})


function back() {
  message.value = ''
  step.value--
}

function next() {
  message.value = ''
  if (step.value === 0 && (!address.value || (!selectingExisting.value && !available.value.some(({ id }) => id === accountId.value))
    || (parent.value && !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(domain.value.trim())))) {
    message.value = 'Choose a hosting account and enter a website address, for example mybusiness.com.'
    return
  }
  if (step.value === 1 && ((app.value && !choice.value?.default_version) || (selectingExisting.value && !app.value))) {
    message.value = 'Choose an available app, or start with an empty website on a new address.'
    return
  }
  if (step.value < 2) step.value++
  else submit()
}

function submit() {
  if (!address.value || busy.value || complete.value || session.signingOut) return
  const selected = app.value
  const version = choice.value?.default_version
  if (selected && !version) return
  const target = address.value
  void run(async (signal) => {
    const finish = selected ? undefined : terminal.local(`Creating an empty website on ${target}`, () => {
      if (mounted && address.value === target) submit()
      else void router.push({ name: 'new-website' })
    })
    signal.addEventListener('abort', () => finish?.('failed', 'Open your websites to check whether the address was created.'), { once: true })
    let site = existing.value
    if (!selectingExisting.value && accountId.value !== undefined) {
      try {
        site = await api.createSite({
          account_id: accountId.value,
          domain: target,
          ...(parent.value ? { parent_site_id: parent.value.id } : {}),
          ...(phpVersion.value && !parentOptions.value.length ? { php_version: phpVersion.value } : {}),
        }, signal)
      } catch (error) {
        if (!signal.aborted) message.value = error instanceof ApiError && error.status === 403
          ? 'Ask your hosting provider to approve this website address, then try again.'
          : wizardError(error, 'Check the address and account before trying again. If you lost the connection, look for the website in your list first.',
            'This address may already be in use, or the account may have reached its website limit. Check your websites and plan.')
        if (!signal.aborted) finish?.('failed', message.value)
        return
      }
    }
    if (!site || signal.aborted) return
    created.value = site
    finish?.('ok', `${site.ssl_enabled ? 'https' : 'http'}://${site.domain}/`)
    if (!Number.isSafeInteger(site.id)) {
      appIssue.value = 'Open Websites to review the new address and finish setting it up.'
      complete.value = true
      return
    }
    if (selected && version) {
      const { id, domain } = site
      await protectRequest(async () => {
        try {
          const result = await api.installApp(id, appRequest(selected, version, adminUser.value, email.value), signal)
          if (signal.aborted) return
          receive(result.job_id, result.password, { websiteWizard: true })
          terminal.track(result.job_id, `Installing ${appLabels[selected]} on ${domain}`)
        } catch (error) {
          if (signal.aborted) return
          appIssue.value = wizardError(error, 'Open your website’s Apps tab to check the installation and try again.',
            'Check that the website is empty and your plan has room for one more database. Then open Apps to try again.')
        }
      })
    }
    if (signal.aborted) return
    if (!selectingExisting.value && secure.value && !site.ssl_enabled && !site.ssl_pending) {
      try {
        certJob.value = (await api.issueSsl(site.id, signal)).job_id
      } catch (error) {
        certIssue.value = wizardError(error, 'Connect your domain, then request your free certificate from the website’s HTTPS tab.')
      }
    }
    if (!signal.aborted) complete.value = true
  }, 'Could not finish setting up your website. Check your website list before retrying.', false)
}
</script>

<template>
  <section class="easy-touch">
    <PageHeader :title="route.query.app === 'wordpress' ? 'Install WordPress' : 'Create a website'"
      description="Get your website ready in three steps." />
    <ResourceState :pending="accounts.pending.value || (installExisting && sites.pending.value)" :error="accounts.error.value || (installExisting ? sites.error.value : '')"
      @retry="accounts.refresh(); sites.refresh()">
      <p v-if="!available.length && !showExisting"><strong>No hosting account has room for another website.</strong>
        <RouterLink :to="{ name: 'upgrade' }">See hosting plans</RouterLink>.</p>
      <WizardCard v-else :steps="labels" :step="step" :error="message">
        <form v-if="!complete" method="post" @submit.prevent="next">
          <fieldset :disabled="busy">
            <div class="form-scroll-area">
              <template v-if="step === 0">
                <label v-if="showExisting" class="field">Where should WordPress go?
                  <select v-model="useExisting">
                    <option :value="true">On an existing website</option>
                    <option :value="false" :disabled="!available.length">On a new website</option>
                  </select>
                </label>
                <label v-if="selectingExisting" class="field">Website
                  <select v-model="existingId" required>
                    <option v-for="site in eligibleSites" :key="site.id" :value="site.id">{{ site.domain }}</option>
                  </select>
                  <small>Choose a website with an empty web folder.</small>
                </label>
                <template v-else>
                  <label class="field">{{ parent ? 'Subdomain name' : 'Website address' }}
                    <input v-model.trim="domain" required maxlength="253" autocomplete="off" spellcheck="false" :placeholder="parent ? 'blog' : 'mybusiness.com'">
                    <small>{{ parent ? `Enter the part before .${parent.domain}.` : 'Enter the domain you own, such as mybusiness.com. Your provider may need to approve it first.' }}</small>
                  </label>
                  <details class="easy-advanced">
                    <summary>Advanced options</summary>
                    <label class="field">Hosting account
                      <select v-model="accountId" @change="parentId = undefined">
                        <option v-for="account in available" :key="account.id" :value="account.id">{{ account.username }}</option>
                      </select>
                    </label>
                    <label v-if="parentOptions.length" class="field">Create a subdomain of
                      <select v-model="parentId">
                        <option :value="undefined">Use the full address</option>
                        <option v-for="item in parentOptions" :key="item.id" :value="item.id">{{ item.domain }}</option>
                      </select>
                    </label>
                    <label class="check-row"><input v-model="secure" type="checkbox"> Request a free security certificate</label>
                    <small v-if="parentOptions.length">This site will use PHP {{ parentOptions[0].php_version }}, shared by websites on this account.</small>
                    <label v-else-if="php.data.value?.versions.length" class="field">PHP version
                      <select v-model="phpVersion" :disabled="php.pending.value">
                        <option value="">Plan default{{ php.data.value.default_version ? ` (PHP ${php.data.value.default_version})` : '' }}</option>
                        <option v-for="version in php.data.value.versions" :key="version" :value="version">PHP {{ version }}</option>
                      </select>
                    </label>
                  </details>
                </template>
              </template>
              <template v-else-if="step === 1">
                <label class="field">Website starter
                  <select v-model="app">
                    <option v-if="!selectingExisting" value="">Empty website</option>
                    <option v-for="(label, key) in appLabels" :key="key" :value="key"
                      :disabled="!catalog.data.value?.some(({ app, default_version }) => app === key && default_version)">
                      {{ label }}
                    </option>
                  </select>
                  <small>WordPress is a popular choice for a blog or business site. Choose an empty website if you already have files to upload.</small>
                </label>
                <p v-if="catalog.error.value" role="status">{{ catalog.error.value }} <button type="button" @click="catalog.refresh">Try again</button></p>
                <template v-if="app && app !== 'laravel'">
                  <label class="field">Website administrator email
                    <input v-model.trim="email" type="email" maxlength="254" required>
                    <small>Use this address to recover access to the website.</small>
                  </label>
                  <details class="easy-advanced">
                    <summary>Advanced options</summary>
                    <label class="field">Administrator username
                      <input v-model.trim="adminUser" maxlength="60" pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{0,59}" required>
                    </label>
                  </details>
                </template>
              </template>
              <template v-else>
                <dl class="guided-summary"><div v-for="row in summary" :key="row.label"><dt>{{ row.label }}</dt><dd>{{ row.value }}</dd></div></dl>
                <p v-if="app">The app uses one database from your hosting plan.</p>
                <p v-if="!selectingExisting && secure">Your website address must point here before the certificate can be issued.</p>
              </template>
            </div>
            <div class="actions form-action-bar">
              <button class="primary" type="submit">{{ busy ? 'Setting up…' : step < 2 ? 'Continue' : selectingExisting ? 'Start installation' : 'Create website' }}</button>
              <button v-if="step > 0" type="button" @click="back">Back</button>
              <RouterLink v-else :to="{ name: 'home' }">Cancel</RouterLink>
            </div>
          </fieldset>
        </form>
        <template v-else-if="created">
          <h3>{{ selectingExisting ? 'Installation requested for' : 'Website created at' }} {{ created.domain }}</h3>
          <p v-if="appIssue" class="notice" role="status">{{ appIssue }}</p>
          <p v-if="certIssue" class="notice" role="status">{{ certIssue }}</p>
          <p v-if="certJob">We requested a free certificate. <RouterLink :to="siteRoute(created.id, 'ssl')">Check secure browsing</RouterLink>.</p>
          <div class="actions">
            <template v-if="Number.isSafeInteger(created.id)">
              <RouterLink class="button-link primary" :to="siteRoute(created.id, app ? 'apps' : 'overview')">Open website</RouterLink>
              <RouterLink class="button-link" :to="{ name: 'connect-domain', query: { site: created.id } }">Connect domain</RouterLink>
            </template>
            <RouterLink v-else class="button-link primary" :to="{ name: 'sites' }">View websites</RouterLink>
          </div>
        </template>
      </WizardCard>
    </ResourceState>
  </section>
</template>
