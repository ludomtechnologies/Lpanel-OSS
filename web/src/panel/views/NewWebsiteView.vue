<script setup lang="ts">
import { t } from '../../shared/i18n'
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
const accounts = useResource(api.accounts, t('couldNotLoadHostingAccountsTryAgain'))
const catalog = useResource(api.appCatalog, t('couldNotLoadTheAppChoices'))
const installExisting = computed(() => route.query.app === 'wordpress' && route.query.mode !== 'new')
const sites = useResource(api.sites, t('couldNotLoadYourWebsites'))
const eligibleSites = computed(() => sites.data.value?.filter((site) =>
  Number.isSafeInteger(site.id) && !site.pending_action && accounts.data.value?.some(({ id, status }) => id === site.account_id && status === 'active'),
) ?? [])
const existingId = ref<number>()
const existing = computed(() => eligibleSites.value.find(({ id }) => id === existingId.value))
const showExisting = computed(() => installExisting.value && eligibleSites.value.length > 0)
const useExisting = ref(true)
const selectingExisting = computed(() => showExisting.value && useExisting.value)
const step = ref(0)
const labels = computed(() => [t('websiteAddress'), t('chooseWhatToPutOnIt'), t('reviewAndStart')])
const domain = ref('')
const accountId = ref<number>()
const phpVersion = ref('')
const php = useResource(signal => accountId.value === undefined
  ? Promise.resolve(null)
  : api.sitePhpVersions(signal, accountId.value), t('couldNotLoadPhpVersionsOnThis'))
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
const summary = computed(() => websiteSummary(address.value, app.value ? appLabels[app.value] : t('emptyWebsite'), !selectingExisting.value && secure.value,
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
    message.value = t('chooseAHostingAccountAndEnterA')
    return
  }
  if (step.value === 1 && ((app.value && !choice.value?.default_version) || (selectingExisting.value && !app.value))) {
    message.value = t('chooseAnAvailableAppOrStartWith')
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
    const finish = selected ? undefined : terminal.local(t('creatingAnEmptyWebsiteOnTarget', { target }), () => {
      if (mounted && address.value === target) submit()
      else void router.push({ name: 'new-website' })
    })
    signal.addEventListener('abort', () => finish?.('failed', t('openYourWebsitesToCheckWhetherThe')), { once: true })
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
          ? t('askYourHostingProviderToApproveThis')
          : wizardError(error, t('checkTheAddressAndAccountBeforeTrying'),
            t('thisAddressMayAlreadyBeInUse'))
        if (!signal.aborted) finish?.('failed', message.value)
        return
      }
    }
    if (!site || signal.aborted) return
    created.value = site
    finish?.('ok', `${site.ssl_enabled ? 'https' : 'http'}://${site.domain}/`)
    if (!Number.isSafeInteger(site.id)) {
      appIssue.value = t('openWebsitesToReviewTheNewAddress')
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
          terminal.track(result.job_id, t('installingValueOnDomain', { value: appLabels[selected], domain }))
        } catch (error) {
          if (signal.aborted) return
          appIssue.value = wizardError(error, t('openYourWebsitesAppsTabToCheck'),
            t('checkThatTheWebsiteIsEmptyAnd'))
        }
      })
    }
    if (signal.aborted) return
    if (!selectingExisting.value && secure.value && !site.ssl_enabled && !site.ssl_pending) {
      try {
        certJob.value = (await api.issueSsl(site.id, signal)).job_id
      } catch (error) {
        certIssue.value = wizardError(error, t('connectYourDomainThenRequestYourFree'))
      }
    }
    if (!signal.aborted) complete.value = true
  }, t('couldNotFinishSettingUpYourWebsite'), false)
}
</script>

<template>
  <section class="easy-touch">
    <PageHeader :title="route.query.app === 'wordpress' ? t('installWordpress') : t('createAWebsite')"
      :description="t('getYourWebsiteReadyInThreeSteps')" />
    <ResourceState :pending="accounts.pending.value || (installExisting && sites.pending.value)" :error="accounts.error.value || (installExisting ? sites.error.value : '')"
      @retry="accounts.refresh(); sites.refresh()">
      <p v-if="!available.length && !showExisting"><strong>{{ t('noHostingAccountHasRoomForAnother') }}</strong>
        <RouterLink :to="{ name: 'upgrade' }">{{ t('seeHostingPlans') }}</RouterLink>.</p>
      <WizardCard v-else :steps="labels" :step="step" :error="message">
        <form v-if="!complete" method="post" @submit.prevent="next">
          <fieldset :disabled="busy">
            <div class="form-scroll-area">
              <template v-if="step === 0">
                <label v-if="showExisting" class="field">{{ t('whereShouldWordpressGo') }}
                  <select v-model="useExisting">
                    <option :value="true">{{ t('onAnExistingWebsite') }}</option>
                    <option :value="false" :disabled="!available.length">{{ t('onANewWebsite') }}</option>
                  </select>
                </label>
                <label v-if="selectingExisting" class="field">{{ t('website') }}
                  <select v-model="existingId" required>
                    <option v-for="site in eligibleSites" :key="site.id" :value="site.id">{{ site.domain }}</option>
                  </select>
                  <small>{{ t('chooseAWebsiteWithAnEmptyWeb') }}</small>
                </label>
                <template v-else>
                  <label class="field">{{ parent ? t('subdomainName') : t('websiteAddress') }}
                    <input v-model.trim="domain" required maxlength="253" autocomplete="off" spellcheck="false" :placeholder="parent ? 'blog' : 'mybusiness.com'">
                    <small>{{ parent ? t('enterThePartBeforeDomain', { domain: parent.domain }) : t('enterTheDomainYouOwnSuchAs') }}</small>
                  </label>
                  <details class="easy-advanced">
                    <summary>{{ t('advancedOptions') }}</summary>
                    <label class="field">{{ t('hostingAccount') }}
                      <select v-model="accountId" @change="parentId = undefined">
                        <option v-for="account in available" :key="account.id" :value="account.id">{{ account.username }}</option>
                      </select>
                    </label>
                    <label v-if="parentOptions.length" class="field">{{ t('createASubdomainOf') }}
                      <select v-model="parentId">
                        <option :value="undefined">{{ t('useTheFullAddress') }}</option>
                        <option v-for="item in parentOptions" :key="item.id" :value="item.id">{{ item.domain }}</option>
                      </select>
                    </label>
                    <label class="check-row"><input v-model="secure" type="checkbox"> {{ t('requestAFreeSecurityCertificate') }}</label>
                    <small v-if="parentOptions.length">{{ t('thisSiteWillUsePhpPhpversionShared', { phpVersion: parentOptions[0].php_version }) }}</small>
                    <label v-else-if="php.data.value?.versions.length" class="field">{{ t('phpVersion') }}
                      <select v-model="phpVersion" :disabled="php.pending.value">
                        <option value="">{{ t('planDefaultValue', { value: php.data.value.default_version ? t('phpDefaultversion', { defaultVersion: php.data.value.default_version }) : '' }) }}</option>
                        <option v-for="version in php.data.value.versions" :key="version" :value="version">PHP {{ version }}</option>
                      </select>
                    </label>
                  </details>
                </template>
              </template>
              <template v-else-if="step === 1">
                <label class="field">{{ t('websiteStarter') }}
                  <select v-model="app">
                    <option v-if="!selectingExisting" value="">{{ t('emptyWebsite') }}</option>
                    <option v-for="(label, key) in appLabels" :key="key" :value="key"
                      :disabled="!catalog.data.value?.some(({ app, default_version }) => app === key && default_version)">
                      {{ label }}
                    </option>
                  </select>
                  <small>{{ t('wordpressIsAPopularChoiceForA') }}</small>
                </label>
                <p v-if="catalog.error.value" role="status">{{ catalog.error.value }} <button type="button" @click="catalog.refresh">{{ t('tryAgain') }}</button></p>
                <template v-if="app && app !== 'laravel'">
                  <label class="field">{{ t('websiteAdministratorEmail') }}
                    <input v-model.trim="email" type="email" maxlength="254" required>
                    <small>{{ t('useThisAddressToRecoverAccessTo') }}</small>
                  </label>
                  <details class="easy-advanced">
                    <summary>{{ t('advancedOptions') }}</summary>
                    <label class="field">{{ t('administratorUsername') }}
                      <input v-model.trim="adminUser" maxlength="60" pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{0,59}" required>
                    </label>
                  </details>
                </template>
              </template>
              <template v-else>
                <dl class="guided-summary"><div v-for="row in summary" :key="row.label"><dt>{{ row.label }}</dt><dd>{{ row.value }}</dd></div></dl>
                <p v-if="app">{{ t('theAppUsesOneDatabaseFromYour') }}</p>
                <p v-if="!selectingExisting && secure">{{ t('yourWebsiteAddressMustPointHereBefore') }}</p>
              </template>
            </div>
            <div class="actions form-action-bar">
              <button class="primary" type="submit">{{ busy ? t('settingUp') : step < 2 ? t('continue') : selectingExisting ? t('startInstallation') : t('createWebsite') }}</button>
              <button v-if="step > 0" type="button" @click="back">{{ t('back') }}</button>
              <RouterLink v-else :to="{ name: 'home' }">{{ t('cancel') }}</RouterLink>
            </div>
          </fieldset>
        </form>
        <template v-else-if="created">
          <h3>{{ selectingExisting ? t('installationRequestedFor') : t('websiteCreatedAt') }} {{ created.domain }}</h3>
          <p v-if="appIssue" class="notice" role="status">{{ appIssue }}</p>
          <p v-if="certIssue" class="notice" role="status">{{ certIssue }}</p>
          <p v-if="certJob">{{ t('weRequestedAFreeCertificate') }} <RouterLink :to="siteRoute(created.id, 'ssl')">{{ t('checkSecureBrowsing') }}</RouterLink>.</p>
          <div class="actions">
            <template v-if="Number.isSafeInteger(created.id)">
              <RouterLink class="button-link primary" :to="siteRoute(created.id, app ? 'apps' : 'overview')">{{ t('openWebsite') }}</RouterLink>
              <RouterLink class="button-link" :to="{ name: 'connect-domain', query: { site: created.id } }">{{ t('connectDomain') }}</RouterLink>
            </template>
            <RouterLink v-else class="button-link primary" :to="{ name: 'sites' }">{{ t('viewWebsites') }}</RouterLink>
          </div>
        </template>
      </WizardCard>
    </ResourceState>
  </section>
</template>
