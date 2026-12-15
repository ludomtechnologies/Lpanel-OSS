<script setup lang="ts">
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
}, 'Could not load the hosting options. Try again in a moment.')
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
}, 'Could not load the customer list. Try again in a moment.')
const { busy, run } = useAction()
const steps = computed(() => props.websiteOnly ? ['Website address', 'Review and create'] : ['Customer and plan', 'Website address', 'Review and create'])
const step = ref(0)
const clientId = ref<number>()
const planId = ref<AdminSchema['AdminPlanView']['id']>()
const accountId = ref<number>()
const username = ref('')
const domain = ref('')
const message = ref('')
const secure = ref(true)
const createdAccount = ref<AdminSchema['AccountView']>()
const createdSite = ref<AdminSchema['AdminSiteView']>()
const certificateNote = ref('')
const customerList = computed(() => clients.data.value?.filter(({ id, status, role, reseller_id, email_verified_at }) => Number.isSafeInteger(id) && status === 'active'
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
  ? [{ label: 'Website address', value: address.value }, { label: 'Hosting account', value: account.value?.username ?? '' }]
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
    message.value = 'Choose a registered customer and a hosting plan.'
    return
  }
  if (step.value >= review - 1 && (!address.value || (props.websiteOnly && !account.value))) {
    message.value = 'Choose a hosting account and enter a website address such as mybusiness.com.'
    return
  }
  if (!props.websiteOnly && step.value >= review - 1 && !createdAccount.value
    && (!/^[a-z][a-z0-9]{2,14}$/.test(username.value) || taken.value.includes(username.value))) {
    message.value = 'Choose an unused account name with 3 to 15 lowercase letters and numbers. Start with a letter.'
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
        message.value = 'The hosting account is ready. Open Hosting accounts to review it before adding a website.'
        return
      }
      createdSite.value = await api.createSite({ account_id: target.id, domain: siteAddress }, signal)
    } catch (error) {
      if (signal.aborted) return
      message.value = wizardError(error, target
        ? 'Check whether this address already appears under Websites. Check the address and try again if it is missing.'
        : 'Check the hosting account name and plan. If you lost the connection, look for the account before retrying.',
      target ? 'This website address may already be used. Choose another address or review your websites.'
        : 'This hosting account name may already be used. Check Hosting accounts and choose a different name.')
      return
    }
    if (!signal.aborted && secure.value && Number.isSafeInteger(createdSite.value.id)) {
      try {
        await api.issueSsl(createdSite.value.id, signal)
        certificateNote.value = 'We requested a free certificate. The website address must point here before it can be issued.'
      } catch (error) {
        certificateNote.value = wizardError(error, 'Request a free certificate from Websites once the website address points here.')
      }
    }
  }, 'Check Hosting accounts and Websites before retrying this setup.', false)
}
</script>

<template>
  <section class="easy-touch">
    <PageHeader :title="websiteOnly ? 'Create website' : 'New customer'"
      :description="websiteOnly ? 'Add a website to an existing hosting account.' : 'Choose a registered customer, a hosting plan, and their first website address.'" />
    <ResourceState :pending="records.pending.value || clients.pending.value" :error="records.error.value || clients.error.value"
      @retry="records.refresh(); clients.refresh()">
      <p v-if="!websiteOnly">If your customer hasn’t signed up yet, ask them to sign up and verify their email. <RouterLink :to="{ name: 'orders' }">Review signup orders</RouterLink>.</p>
      <p v-if="!websiteOnly && !plans.length">A hosting plan needs at least one website slot. <RouterLink :to="{ name: 'plans', query: { create: '1' } }">Create a hosting plan</RouterLink>.</p>
      <p v-if="websiteOnly && !accounts.length">No hosting account has room for a website. <RouterLink :to="{ name: 'new-customer' }">Set up hosting for a customer</RouterLink>.</p>
      <WizardCard v-if="websiteOnly ? accounts.length : plans.length && customerList.length" :steps="steps" :step="step" :error="message">
        <form v-if="!createdSite" method="post" @submit.prevent="next">
          <fieldset :disabled="busy">
            <template v-if="!websiteOnly && step === 0">
              <label class="field">Registered customer
                <select v-model="clientId" @change="username = suggestedUsername(client?.email ?? client?.name ?? '', taken)">
                  <option v-for="item in customerList" :key="item.id" :value="item.id">{{ item.name }} · {{ item.email }}</option>
                </select>
              </label>
              <label class="field">Hosting plan
                <select v-model="planId"><option v-for="item in plans" :key="item.id" :value="item.id">{{ item.name }}</option></select>
                <small>The plan sets the website and storage limits for this account.</small>
              </label>
            </template>
            <template v-else-if="step === steps.length - 2">
              <label v-if="websiteOnly" class="field">Hosting account
                <select v-model="accountId"><option v-for="item in accounts" :key="item.id" :value="item.id">{{ item.username }}</option></select>
              </label>
              <label class="field">Website address
                <input v-model.trim="domain" required maxlength="253" autocomplete="off" placeholder="mybusiness.com">
                <small>Enter the domain the customer owns. They can connect it after setup.</small>
              </label>
              <details class="easy-advanced">
                <summary>Advanced options</summary>
                <label v-if="!websiteOnly" class="field">Hosting account name
                  <input v-model.trim="username" maxlength="15" :readonly="!!createdAccount">
                  <small>Use 3 to 15 lowercase letters and numbers, starting with a letter.</small>
                </label>
                <label class="check-row"><input v-model="secure" type="checkbox"> Request a free security certificate</label>
              </details>
            </template>
            <template v-else>
              <dl class="guided-summary">
                <div v-for="row in summary" :key="row.label"><dt>{{ row.label }}</dt><dd>{{ row.value }}</dd></div>
                <div><dt>Secure browsing (HTTPS)</dt><dd>{{ secure ? 'Request a free certificate' : 'Set up later' }}</dd></div>
              </dl>
              <p v-if="createdAccount" class="notice">Hosting account {{ createdAccount.username }} is ready. Try creating the website again.</p>
            </template>
            <div class="actions">
              <button class="primary" type="submit">{{ busy ? 'Creating…' : step < steps.length - 1 ? 'Continue' : websiteOnly || createdAccount ? 'Create website' : 'Create hosting and website' }}</button>
              <button v-if="step > 0 && !(createdAccount && step === 1)" type="button" @click="step--; message = ''">Back</button>
              <RouterLink v-if="!busy" :to="{ name: 'home' }">Back to dashboard</RouterLink>
            </div>
          </fieldset>
        </form>
        <template v-else>
          <h3>{{ createdSite.domain }} was created</h3>
          <p v-if="busy" role="status">Finishing setup…</p>
          <p v-if="certificateNote" role="status">{{ certificateNote }}</p>
          <RouterLink v-if="!busy" class="button-link primary" :to="{ name: 'sites' }">View websites</RouterLink>
        </template>
      </WizardCard>
    </ResourceState>
  </section>
</template>
