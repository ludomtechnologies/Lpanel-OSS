<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref } from 'vue'
import { useRoute } from 'vue-router'

import { checkResponse, responseData, usePanelApi } from '../../shared/api/panel'
import InvoiceTable from '../../shared/components/InvoiceTable.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import PanelCard from '../../shared/components/PanelCard.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'

const api = usePanelApi().client
const route = useRoute()
const pages = ref<(string | undefined)[]>([undefined])
const returnInvoice = route.query.invoice
if (route.query.payment === 'maya-return' && typeof returnInvoice === 'string' && /^[1-9][0-9]{0,18}$/.test(returnInvoice)) {
  const upper = BigInt(returnInvoice) + 1n
  if (upper <= 9223372036854775807n) pages.value.push(upper.toString())
}
const { data, pending, error, refresh } = useResource(async signal => responseData(
  await api.GET('/api/client/billing', { params: { query: { before_id: pages.value.at(-1) } }, signal }),
), t('couldNotLoadBilling'))
const { busy, run } = useAction()
const paymentPending = computed(() => route.query.payment === 'submitted'
  && data.value?.invoices.items.some(invoice => invoice.id === route.query.invoice && invoice.status === 'unpaid'))

function goTo(next: string | null) {
  if (next === null) pages.value.pop()
  else pages.value.push(next)
  void refresh()
}

function openStripe(invoiceId?: string) {
  void run(async signal => {
    const response = invoiceId
      ? await api.POST('/api/client/billing/invoices/{invoice_id}/checkout', { params: { path: { invoice_id: invoiceId } }, signal })
      : await api.POST('/api/client/billing/payment-methods', { signal })
    const { url } = responseData(response)
    if (!signal.aborted) globalThis.location.assign(url)
  }, t('couldNotOpenStripe'))
}

const paypalReturn = computed(() => {
  if (route.query.payment !== 'paypal-approved') return undefined
  return data.value?.invoices.items.find(invoice => invoice.id === route.query.invoice && invoice.status === 'unpaid')
})
const paypalSubscriptionReturn = computed(() => {
  if (route.query.payment !== 'paypal-subscription') return undefined
  return data.value?.invoices.items.find(invoice => invoice.id === route.query.invoice
    && invoice.status === 'unpaid'
    && (invoice.subscription_status === 'awaiting_approval' || invoice.subscription_status === 'activating'))
})

const mayaReturn = computed(() => route.query.payment === 'maya-return'
  && data.value?.invoices.items.some(invoice => invoice.id === route.query.invoice && invoice.status === 'unpaid' && invoice.maya_checkout_pending))

function openMaya(invoiceId: string) {
  void run(async signal => {
    const { url } = responseData(await api.POST('/api/client/billing/invoices/{invoice_id}/maya', {
      params: { path: { invoice_id: invoiceId } }, signal,
    }))
    if (!signal.aborted) globalThis.location.assign(url)
  }, t('couldNotOpenMayaCheckout'))
}

function openPayPal(invoiceId: string, recurring = false) {
  void run(async signal => {
    const { url } = responseData(await api.POST('/api/client/billing/invoices/{invoice_id}/paypal', {
      params: { path: { invoice_id: invoiceId }, query: { recurring } }, signal,
    }))
    if (!signal.aborted) globalThis.location.assign(url)
  }, t('couldNotOpenPaypal'))
}

function capturePayPal(invoiceId: string) {
  void run(async signal => {
    checkResponse(await api.POST('/api/client/billing/invoices/{invoice_id}/paypal/capture', {
      params: { path: { invoice_id: invoiceId } }, signal,
    }))
    if (!signal.aborted) await refresh()
  }, t('couldNotConfirmWithPaypal'))
}

function cancelSubscription(invoiceId: string) {
  if (!globalThis.confirm(t('cancelAutomaticRenewalsThroughPaypal'))) return
  void run(async signal => {
    checkResponse(await api.POST('/api/client/billing/invoices/{invoice_id}/paypal/cancel-subscription', {
      params: { path: { invoice_id: invoiceId } }, signal,
    }))
    if (!signal.aborted) await refresh()
  }, t('couldNotCancelThePaypalSubscription'))
}

function verifyDomain(invoiceId: string) {
  void run(async signal => {
    responseData(await api.POST('/api/client/billing/invoices/{invoice_id}/verify-domain', {
      params: { path: { invoice_id: invoiceId } }, signal,
    }))
    if (!signal.aborted) await refresh()
  }, t('couldNotVerifyTheDnsRecord'))
}
</script>

<template>
  <section>
    <PageHeader :title="t('billing')">
      <button v-if="data?.can_manage_payment_methods" type="button" :disabled="busy || pending" @click="openStripe()">{{ t('managePaymentMethods') }}</button>
      <button type="button" :disabled="busy || pending" @click="refresh">{{ t('refresh') }}</button>
    </PageHeader>
    <p v-if="data?.test_mode && (data.can_manage_payment_methods || data.invoices.items.length)" role="status">
      {{ data.can_manage_payment_methods ? t('stripeTestModeIsActive') : t('billingTestModeIsActive') }}
    </p>
    <p v-if="paymentPending" role="status">
      {{ t('stripeIsConfirmingYourPaymentRefreshTo') }}
    </p>
    <p v-if="mayaReturn" role="status">{{ t('mayaPaymentProcessing') }}</p>
    <p v-if="paypalReturn" role="status">
      {{ t('paypalIsConfirmingYourPayment') }}
      <button type="button" :disabled="busy || pending" @click="capturePayPal(paypalReturn.id)">{{ t('confirmPaypalPayment') }}</button>
    </p>
    <p v-if="paypalSubscriptionReturn" role="status">
      <button type="button" :disabled="busy || pending" @click="capturePayPal(paypalSubscriptionReturn.id)">{{ t('confirmAutomaticPaypalRenewals') }}</button>
    </p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <PanelCard v-if="data?.bank_instructions && data.invoices.items.some(invoice => invoice.can_pay_bank)">
        <h3>{{ t('payByBankTransfer') }}</h3>
        <p class="bank-instructions">{{ data.bank_instructions }}</p>
        <p>{{ t('includeTheInvoiceNumberWithYourTransfer') }}</p>
      </PanelCard>
      <InvoiceTable :invoices="data?.invoices.items ?? []" role="client">
        <template #actions="{ invoice }">
          <p v-if="'manual_domain_review' in invoice && invoice.manual_domain_review && (invoice.payable || invoice.can_pay_paypal || invoice.can_pay_maya)">
            {{ t('yourDomainIsTooLongForAutomatic') }}
          </p>
          <button v-if="invoice.payable" class="primary" type="button" :disabled="busy" @click="openStripe(invoice.id)">{{ t('payNow') }}</button>
          <button v-if="'can_pay_maya' in invoice && invoice.can_pay_maya && invoice.currency === 'PHP'" type="button" :disabled="busy" @click="openMaya(invoice.id)">{{ t('payWithMaya') }}</button>
          <template v-if="'can_pay_paypal' in invoice">
            <span v-if="invoice.can_pay_bank">{{ t('bankTransferAvailable') }}</span>
            <button v-if="invoice.can_pay_paypal" type="button" :disabled="busy" @click="openPayPal(invoice.id)">{{ t('payWithPaypal') }}</button>
            <button v-if="invoice.can_subscribe_paypal" type="button" :disabled="busy" @click="openPayPal(invoice.id, true)">{{ t('setUpAutomaticPaypalRenewals') }}</button>
            <button v-if="invoice.can_resume_paypal" type="button" :disabled="busy" @click="openPayPal(invoice.id, true)">{{ t('resumePaypalSetup') }}</button>
          </template>
          <button v-if="invoice.subscription_status" type="button" :disabled="busy" @click="cancelSubscription(invoice.id)">{{ t('cancelPaypalSubscription') }}</button>
        </template>
      </InvoiceTable>
      <nav v-if="pages.length > 1 || data?.invoices.next_before_id != null" class="actions pagination" :aria-label="t('invoicePages')">
        <button type="button" :disabled="pages.length === 1 || pending || busy" @click="goTo(null)">{{ t('previous') }}</button>
        <button type="button" :disabled="!data?.invoices.next_before_id || pending || busy"
          @click="data?.invoices.next_before_id && goTo(data.invoices.next_before_id)">{{ t('next') }}</button>
      </nav>
      <template v-for="invoice in data?.invoices.items" :key="invoice.id">
        <PanelCard v-if="invoice.domain_proof">
          <h3>{{ t('domainVerificationForNumber', { number: invoice.number }) }}</h3>
          <p v-if="invoice.domain_proof.verified" role="status">{{ t('domainVerified') }}</p>
          <template v-else>
            <p>{{ t('addThisDnsTxtRecordToVerify') }}</p>
            <dl>
              <dt>{{ t('name') }}</dt><dd><code>{{ invoice.domain_proof.record_name }}</code></dd>
              <dt>{{ t('value') }}</dt><dd><code>{{ invoice.domain_proof.record_value }}</code></dd>
            </dl>
            <button type="button" :disabled="busy" @click="verifyDomain(invoice.id)">{{ t('verifyDomain') }}</button>
          </template>
        </PanelCard>
      </template>
    </ResourceState>
  </section>
</template>

<style scoped>
.bank-instructions {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
</style>
