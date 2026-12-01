<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'

import ResourceState from '../../shared/components/ResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi } from '../api'

const api = useClientApi()
const route = useRoute()
const { data, pending, error, refresh } = useResource(async (signal) => {
  const [accounts, options] = await Promise.all([api.accounts(signal), api.upgradeOptions(signal)])
  return accounts.filter(({ status }) => status === 'active').map((account) => ({
    ...account,
    plans: options.find(({ account_id }) => account_id === account.id)?.plans.filter(
      ({ slug }) => slug !== account.plan.slug,
    ) ?? [],
  }))
}, 'Could not load available plan upgrades.')
const { busy, run } = useAction()
const selectedAccountId = ref<number | ''>('')
const accountId = computed({
  get: () => selectedAccountId.value || data.value?.find(({ id }) => String(id) === route.query.account)?.id || '',
  set: (id) => { selectedAccountId.value = id },
})
const account = computed(() => data.value?.find(({ id }) => id === accountId.value))
const planSlug = ref('')
const plan = computed(() => account.value?.plans.find(({ slug }) => slug === planSlug.value))
const orders = ref(new Map<number, number>())
const currentOrder = computed(() => account.value && orders.value.get(account.value.id))

watch(accountId, () => { planSlug.value = '' })

function orderUpgrade() {
  if (pending.value || !account.value || !plan.value || currentOrder.value !== undefined) return
  const body = { account_id: account.value.id, plan_slug: plan.value.slug }
  void run(async (signal) => {
    const { id } = await api.orderUpgrade(body, signal)
    if (!signal.aborted) orders.value.set(body.account_id, id)
  }, 'Could not submit your upgrade order.')
}
</script>

<template>
  <section aria-labelledby="upgrade-title">
    <div class="client-heading"><h2 id="upgrade-title">Upgrade plan</h2></div>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <form v-if="data?.length" class="client-surface client-form" @submit.prevent="orderUpgrade">
        <fieldset :disabled="busy">
          <label class="field">Account
            <select v-model="accountId" required>
              <option value="" disabled>Select an account</option>
              <option v-for="item in data" :key="item.id" :value="item.id">{{ item.username }}</option>
            </select>
          </label>
          <p v-if="account">Current plan <strong>{{ account.plan.name }}</strong></p>
          <p v-if="currentOrder !== undefined" role="status">Upgrade order #{{ currentOrder }} submitted for review.</p>
          <template v-else-if="account?.plans.length">
            <label class="field">New plan
              <select v-model="planSlug" required>
                <option value="" disabled>Select a plan</option>
                <option v-for="item in account.plans" :key="item.slug" :value="item.slug">{{ item.name }}</option>
              </select>
            </label>
            <dl v-if="plan" class="client-details">
              <dt>Price</dt><dd>{{ plan.currency }} {{ (plan.price_cents / 100).toFixed(2) }} / {{ plan.period === 'monthly' ? 'month' : 'year' }}</dd>
              <dt>Sites</dt><dd>{{ plan.max_sites }}</dd>
              <dt>Databases</dt><dd>{{ plan.max_databases }}</dd>
              <dt>Disk allowance</dt><dd>{{ plan.disk_mb }} MB</dd>
              <dt>Bandwidth allowance</dt><dd>{{ plan.bandwidth_gb }} GB</dd>
            </dl>
            <button class="primary" type="submit" :disabled="!plan">Submit upgrade order</button>
          </template>
          <p v-else-if="account">No upgrades are available for this account.</p>
        </fieldset>
      </form>
      <p v-else class="client-surface">You need an active hosting account to request an upgrade.</p>
    </ResourceState>
  </section>
</template>
