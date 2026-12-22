<script setup lang="ts">
import { t } from '../../shared/i18n'

import { computed, ref, watch } from 'vue'
import { onBeforeRouteUpdate } from 'vue-router'

import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import WizardCard from '../../shared/components/WizardCard.vue'
import { useAction, useResource } from '../../shared/resource'
import { websiteAddress, wizardError } from '../../shared/wizard'
import { useAdminApi, type AdminSchema } from '../api'
import { customerDefaults, customerSummary, suggestedUsername } from '../customer-flow'

const props = defineProps<{ websiteOnly?: boolean }>()
const api = useAdminApi()
const records = useResource(async (signal) => {
  const [accounts, plans, sites] = await Promise.all([api.accounts(signal), api.plans(signal), api.sites(signal)])
  return { accounts, plans, sites }
}, () => t('couldNotLoadTheHostingOptionsTryAgainIn'))
const clients = useResource(async (signal) => {
  const rows: AdminSchema['ClientView'][] = []
  if (props.websiteOnly) return rows
  let cursor: string | undefined
  do {
    const page = await api.clients(cursor, signal)
    rows.push(...page.items)
    cursor = page.next_before_id ?? undefined
  } while (cursor)
  return rows
}, () => t('couldNotLoadTheCustomerListTryAgainIn'))
const { busy, run } = useAction()
const steps = computed(() => props.websiteOnly ? [t('websiteAddress'), t('reviewAndCreate')] : [t('customerAndPlan'), t('websiteAddress'), t('reviewAndCreate')])
const step = ref(0)
const clientId = ref<AdminSchema['ClientView']['id']>()
const planId = ref<AdminSchema['AdminPlanView']['id']>()
const accountId = ref<number>()
const username = ref('')
const domain = ref('')
const message = ref('')
const secure = ref(true)
const createdAccount = ref<AdminSchema['AccountView']>()
const createdSite = ref<AdminSchema['AdminSiteView']>()
const certificateNote = ref('')
const customerList = computed(() => clients.data.value?.filter(({ status, role, reseller_id, email_verified_at }) => status === 'active'
  && role === 'client' && (reseller_id == null || email_verified_at)) ?? [])
const plans = computed(() => records.data.value?.plans.plans.filter(({ id, max_sites }) => max_sites > 0 && Number.isSafeInteger(Number(id))) ?? [])
const taken = computed(() => records.data.value?.accounts.map(({ username }) => username) ?? [])
const accounts = computed(() => records.data.value?.accounts.filter(({ status, id, plan_id }) => status === 'active' && Number.isSafeInteger(id)
  && (records.data.value?.sites.filter(({ account_id }) => account_id === id).length ?? 0) < (plans.value.find((plan) => Number(plan.id) === plan_id)?.max_sites ?? 0)) ?? [])
const client = computed(() => customerList.value.find(({ id }) => id === clientId.value))
const plan = computed(() => plans.value.find(({ id }) => id === planId.value))
const account = computed(() => accounts.value.find(({ id }) => id === accountId.value))
const address = computed(() => websiteAddress(domain.value))
const summary = computed(() => props.websiteOnly
  ? [{ label: t('websiteAddress'), value: address.value }, { label: t('hostingAccount'), value: account.value?.username ?? '' }]
  : customerSummary(client.value?.email ?? client.value?.name ?? '', plan.value?.name ?? '', address.value, username.value))
watch([customerList, plans, taken], ([customers, options, names]) => {
  const defaults = customerDefaults(customers, options, names)
  if (!clientId.value) clientId.value = defaults.clientId
  if (!planId.value) planId.value = defaults.planId
  if (!username.value) username.value = defaults.username
}, { immediate: true })
watch(accounts, (rows) => { if (!accountId.value) accountId.value = rows[0]?.id }, { immediate: true })
onBeforeRouteUpdate((to, from) => to.name === from.name || !busy.value)
watch(() => props.websiteOnly, () => {
  step.value = 0
  domain.value = ''
  createdAccount.value = undefined
  createdSite.value = undefined
  message.value = ''
  certificateNote.value = ''
  void clients.refresh()
})


function next() {
  if (busy.value || createdSite.value) return
  message.value = ''
  const review = steps.value.length - 1
  if (!props.websiteOnly && (!client.value || !plan.value)) {
    message.value = t('chooseARegisteredCustomerAndAHostingPlan')
    return
  }
  if (step.value >= review - 1 && (!address.value || (props.websiteOnly && !account.value))) {
    message.value = t('chooseAHostingAccountAndEnterAWebsiteAddress')
    return
  }
  if (!props.websiteOnly && step.value >= review - 1 && !createdAccount.value
    && (!/^[a-z][a-z0-9]{2,14}$/.test(username.value) || taken.value.includes(username.value))) {
    message.value = t('chooseAnUnusedAccountNameWith3To15')
    return
  }
  if (step.value < review) step.value++
  else submit()
}

function submit() {
  const owner = client.value
  const chosenPlan = plan.value
  const siteAddress = address.value
  void run(async (signal) => {
    let target = props.websiteOnly ? account.value : createdAccount.value
    try {
      if (!props.websiteOnly && !target && owner && chosenPlan) {
        target = await api.createAccount({ owner_user_id: owner.id, plan_id: Number(chosenPlan.id), username: username.value }, signal)
        if (signal.aborted) return
        createdAccount.value = target
      }
      if (!target || signal.aborted) return
      if (!Number.isSafeInteger(target.id)) {
        message.value = t('theHostingAccountIsReadyOpenHostingAccountsTo')
        return
      }
      createdSite.value = await api.createSite({ account_id: target.id, domain: siteAddress }, signal)
    } catch (error) {
      if (signal.aborted) return
      message.value = wizardError(error, target
        ? t('checkWhetherThisAddressAlreadyAppearsUnderWebsitesCheck')
        : t('checkTheHostingAccountNameAndPlanIfYou'),
      target ? t('thisWebsiteAddressMayAlreadyBeUsedChooseAnother')
        : t('thisHostingAccountNameMayAlreadyBeUsedCheck'))
      return
    }
    if (!signal.aborted && secure.value && Number.isSafeInteger(createdSite.value.id)) {
      try {
        await api.issueSsl(createdSite.value.id, signal)
        certificateNote.value = t('weRequestedAFreeCertificateTheWebsiteAddressMust')
      } catch (error) {
        certificateNote.value = wizardError(error, t('requestAFreeCertificateFromWebsitesOnceTheWebsite'))
      }
    }
  }, t('checkHostingAccountsAndWebsitesBeforeRetryingThisSetup'), false)
}
</script>

<template>
  <section class="easy-touch">
    <PageHeader :title="websiteOnly ? t('createWebsite') : t('newCustomer')"
      :description="websiteOnly ? t('addAWebsiteToAnExistingHostingAccount') : t('chooseARegisteredCustomerAHostingPlanAndTheir')" />
    <ResourceState :pending="records.pending.value || clients.pending.value" :error="records.error.value || clients.error.value"
      @retry="records.refresh(); clients.refresh()">
      <p v-if="!websiteOnly">{{ t('ifYourCustomerHasntSignedUpYetAskThem') }} <RouterLink :to="{ name: 'orders' }">{{ t('reviewSignupOrders') }}</RouterLink>.</p>
      <p v-if="!websiteOnly && !plans.length">{{ t('aHostingPlanNeedsAtLeastOneWebsiteSlot') }} <RouterLink :to="{ name: 'plans', query: { create: '1' } }">{{ t('createAHostingPlan') }}</RouterLink>.</p>
      <p v-if="websiteOnly && !accounts.length">{{ t('noHostingAccountHasRoomForAWebsite') }} <RouterLink :to="{ name: 'new-customer' }">{{ t('setUpHostingForACustomer') }}</RouterLink>.</p>
      <WizardCard v-if="websiteOnly ? accounts.length : plans.length && customerList.length" :steps="steps" :step="step" :error="message">
        <form v-if="!createdSite" method="post" @submit.prevent="next">
          <fieldset :disabled="busy">
            <template v-if="!websiteOnly && step === 0">
              <label class="field">{{ t('registeredCustomer') }}
                <select v-model="clientId" @change="username = suggestedUsername(client?.email ?? client?.name ?? '', taken)">
                  <option v-for="item in customerList" :key="item.id" :value="item.id">{{ item.name }} · {{ item.email }}</option>
                </select>
              </label>
              <label class="field">{{ t('hostingPlan') }}
                <select v-model="planId"><option v-for="item in plans" :key="item.id" :value="item.id">{{ item.name }}</option></select>
                <small>{{ t('thePlanSetsTheWebsiteAndStorageLimitsFor') }}</small>
              </label>
            </template>
            <template v-else-if="step === steps.length - 2">
              <label v-if="websiteOnly" class="field">{{ t('hostingAccount') }}
                <select v-model="accountId"><option v-for="item in accounts" :key="item.id" :value="item.id">{{ item.username }}</option></select>
              </label>
              <label class="field">{{ t('websiteAddress') }}
                <input v-model.trim="domain" required maxlength="253" autocomplete="off" placeholder="mybusiness.com">
                <small>{{ t('enterTheDomainTheCustomerOwnsTheyCanConnect') }}</small>
              </label>
              <details class="easy-advanced">
                <summary>{{ t('advancedOptions') }}</summary>
                <label v-if="!websiteOnly" class="field">{{ t('hostingAccountName') }}
                  <input v-model.trim="username" maxlength="15" :readonly="!!createdAccount">
                  <small>{{ t('use3To15LowercaseLettersAndNumbersStarting') }}</small>
                </label>
                <label class="check-row"><input v-model="secure" type="checkbox"> {{ t('requestAFreeSecurityCertificate') }}</label>
              </details>
            </template>
            <template v-else>
              <dl class="guided-summary">
                <div v-for="row in summary" :key="row.label"><dt>{{ row.label }}</dt><dd>{{ row.value }}</dd></div>
                <div><dt>{{ t('secureBrowsingHttps') }}</dt><dd>{{ secure ? t('requestAFreeCertificate') : t('setUpLater') }}</dd></div>
              </dl>
              <p v-if="createdAccount" class="notice">{{ t('hostingAccountUsernameIsReadyTryCreatingTheWebsite', { username: createdAccount.username }) }}</p>
            </template>
            <div class="actions">
              <button class="primary" type="submit">{{ busy ? t('creating') : step < steps.length - 1 ? t('continue') : websiteOnly || createdAccount ? t('createWebsite') : t('createHostingAndWebsite') }}</button>
              <button v-if="step > 0 && !(createdAccount && step === 1)" type="button" @click="step--; message = ''">{{ t('back') }}</button>
              <RouterLink v-if="!busy" :to="{ name: 'home' }">{{ t('backToDashboard') }}</RouterLink>
            </div>
          </fieldset>
        </form>
        <template v-else>
          <h3>{{ t('domainWasCreated', { domain: createdSite.domain }) }}</h3>
          <p v-if="busy" role="status">{{ t('finishingSetup') }}</p>
          <p v-if="certificateNote" role="status">{{ certificateNote }}</p>
          <RouterLink v-if="!busy" class="button-link primary" :to="{ name: 'sites' }">{{ t('viewWebsites') }}</RouterLink>
        </template>
      </WizardCard>
    </ResourceState>
  </section>
</template>
