<script setup lang="ts">
import { formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'
import PageHeader from '../../shared/components/PageHeader.vue'
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'

import { ApiError } from '../../shared/api/panel'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi } from '../api'

const api = useClientApi()
const route = useRoute()
const { data, pending, error, refresh } = useResource(api.upgradeOptions, t('couldNotLoadYourOrderOptions'))
const { busy, run } = useAction()
const selectedAccountId = ref<number | ''>('')
const accountId = computed({
  get: () => selectedAccountId.value || data.value?.accounts.find(
    ({ account_id }) => String(account_id) === route.query.account,
  )?.account_id || '',
  set: (id) => { selectedAccountId.value = id },
})
const account = computed(() => data.value?.accounts.find(({ account_id }) => account_id === accountId.value))
const replacement = computed(() => data.value?.replacement)
const pendingOrder = computed(() => replacement.value?.pending_order_id ?? account.value?.pending_order_id)
const plans = computed(() => replacement.value?.plans ?? account.value?.plans ?? [])
const planSlug = ref('')
const plan = computed(() => plans.value.find(({ slug }) => slug === planSlug.value))
const domain = ref('')

watch(accountId, () => { planSlug.value = '' })
watch(() => replacement.value?.primary_domain, (value) => { domain.value = value ?? '' })

function submit() {
  const options = data.value
  const selected = account.value
  const replacing = replacement.value
  if (pending.value || pendingOrder.value != null || !options || !plan.value || (!selected && !replacing)) return
  const terms = { plan_slug: plan.value.slug, plan_revision: plan.value.plan_revision }
  void run(async (signal) => {
    try {
      if (replacing?.rejected_order_id != null) {
        const { id } = await api.replaceOrder({
          ...terms, rejected_order_id: replacing.rejected_order_id, primary_domain: domain.value,
        }, signal)
        if (!signal.aborted) data.value = { ...options, replacement: { ...replacing, pending_order_id: id } }
      } else if (selected) {
        const { id } = await api.orderUpgrade({ ...terms, account_id: selected.account_id }, signal)
        if (!signal.aborted) {
          data.value = {
            ...options,
            accounts: options.accounts.map((item) => item === selected ? { ...item, pending_order_id: id } : item),
          }
        }
      }
    } catch (failure) {
      if (!signal.aborted && failure instanceof ApiError && failure.status === 409) await refresh()
      throw failure
    }
  }, t('couldNotSubmitYourOrder'))
}
</script>

<template>
  <section aria-labelledby="upgrade-title">
    <PageHeader :title="replacement ? t('hostingOrder') : t('upgradePlan')" :description="replacement ? t('chooseAPlanAndDomainForYour') : t('compareAvailablePlansAndRequestAnUpgrade')" heading-id="upgrade-title">
      <button class="primary" type="button" :disabled="pending || busy" @click="refresh">{{ t('refresh') }}</button>
    </PageHeader>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <form v-if="data?.accounts.length || replacement" class="client-surface client-form" @submit.prevent="submit">
        <fieldset :disabled="busy">
          <label v-if="!replacement" class="field">{{ t('account') }}
            <select v-model="accountId" required>
              <option value="" disabled>{{ t('selectAnAccount') }}</option>
              <option v-for="item in data?.accounts" :key="item.account_id" :value="item.account_id">{{ item.username }}</option>
            </select>
          </label>
          <p v-if="account">{{ t('currentPlan') }} <strong>{{ account.current_plan_name }}</strong></p>
          <p v-if="account?.provisioned_disk_mb != null">
            {{ t('provisionedDiskAllowance') }} <strong>{{ account.provisioned_disk_mb }} MB</strong>{{ t('upgradesKeepTheExistingFilesystemQuotaYou') }}
          </p>
          <p v-else-if="account">{{ t('theProvisionedDiskAllowanceIsUnknownUpgrade') }}</p>
          <p v-if="pendingOrder != null" role="status">{{ t('valueOrderPendingorderSubmittedForReview', { value: replacement ? t('hosting') : t('upgrade'), pendingOrder }) }}</p>
          <template v-else-if="plans.length">
            <div class="form-scroll-area">
              <label v-if="replacement" class="field">{{ t('primaryDomain') }}
                <input v-model.trim="domain" required maxlength="253">
              </label>
              <label class="field">{{ t('newPlan') }}
                <select v-model="planSlug" required>
                  <option value="" disabled>{{ t('selectAPlan') }}</option>
                  <option v-for="item in plans" :key="item.slug" :value="item.slug">{{ item.name }}</option>
                </select>
              </label>
              <dl v-if="plan" class="client-details">
                <dt>{{ t('price') }}</dt><dd>{{ plan.currency }} {{ formatNumber(plan.price_cents / 100, { minimumFractionDigits: 2, maximumFractionDigits: 2 }) }} / {{ plan.period === 'monthly' ? t('month') : t('year') }}</dd>
                <dt>{{ t('sites') }}</dt><dd>{{ plan.max_sites }}</dd>
                <dt>{{ t('databases') }}</dt><dd>{{ plan.max_databases }}</dd>
                <template v-if="replacement"><dt>{{ t('diskAllowance') }}</dt><dd>{{ plan.disk_mb }} MB</dd></template>
                <dt>{{ t('bandwidthAllowance') }}</dt><dd>{{ plan.bandwidth_gb }} GB</dd>
                <dt>{{ t('inodeLimit') }}</dt><dd>{{ plan.inode_limit ?? t('unlimited') }}</dd>
                <dt>{{ t('dedicatedIps') }}</dt><dd>{{ plan.dedicated_ips ?? 0 }}</dd>
              </dl>
            </div>
            <div class="actions form-action-bar">
              <button class="primary" type="submit" :disabled="!plan || (!!replacement && !domain)">
                {{ replacement ? t('submitReplacementOrder') : t('submitUpgradeOrder') }}
              </button>
            </div>
          </template>
          <p v-else-if="account">{{ t('noUpgradesAreAvailableForThisAccount') }}</p>
          <p v-else-if="replacement">{{ t('noPlansAreAvailableForAReplacement') }}</p>
        </fieldset>
      </form>
      <p v-else class="client-surface">{{ t('youHaveNoEligibleHostingOrdersOr') }}</p>
    </ResourceState>
  </section>
</template>
