<script setup lang="ts">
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
const { data, pending, error, refresh } = useResource(async signal => responseData(
  await api.GET('/api/client/billing', { params: { query: { before_id: pages.value.at(-1) } }, signal }),
), 'Could not load billing.')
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
  }, 'Could not open Stripe.')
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

function openPayPal(invoiceId: string, recurring = false) {
  void run(async signal => {
    const { url } = responseData(await api.POST('/api/client/billing/invoices/{invoice_id}/paypal', {
      params: { path: { invoice_id: invoiceId }, query: { recurring } }, signal,
    }))
    if (!signal.aborted) globalThis.location.assign(url)
  }, 'Could not open PayPal.')
}

function capturePayPal(invoiceId: string) {
  void run(async signal => {
    checkResponse(await api.POST('/api/client/billing/invoices/{invoice_id}/paypal/capture', {
      params: { path: { invoice_id: invoiceId } }, signal,
    }))
    if (!signal.aborted) await refresh()
  }, 'Could not confirm with PayPal.')
}

function cancelSubscription(invoiceId: string) {
  if (!globalThis.confirm('Cancel automatic renewals through PayPal?')) return
  void run(async signal => {
    checkResponse(await api.POST('/api/client/billing/invoices/{invoice_id}/paypal/cancel-subscription', {
      params: { path: { invoice_id: invoiceId } }, signal,
    }))
    if (!signal.aborted) await refresh()
  }, 'Could not cancel the PayPal subscription.')
}

function verifyDomain(invoiceId: string) {
  void run(async signal => {
    responseData(await api.POST('/api/client/billing/invoices/{invoice_id}/verify-domain', {
      params: { path: { invoice_id: invoiceId } }, signal,
    }))
    if (!signal.aborted) await refresh()
  }, 'Could not verify the DNS record.')
}
</script>

<template>
  <section>
    <PageHeader title="Billing">
      <button v-if="data?.can_manage_payment_methods" type="button" :disabled="busy || pending" @click="openStripe()">Manage payment methods</button>
      <button type="button" :disabled="busy || pending" @click="refresh">Refresh</button>
    </PageHeader>
    <p v-if="data?.test_mode && (data.can_manage_payment_methods || data.invoices.items.length)" role="status">
      {{ data.can_manage_payment_methods ? 'Stripe test mode is active.' : 'Billing test mode is active.' }}
    </p>
    <p v-if="paymentPending" role="status">
      Stripe is confirming your payment. Refresh to see its current status.
    </p>
    <p v-if="paypalReturn" role="status">
      PayPal is confirming your payment.
      <button type="button" :disabled="busy || pending" @click="capturePayPal(paypalReturn.id)">Confirm PayPal payment</button>
    </p>
    <p v-if="paypalSubscriptionReturn" role="status">
      <button type="button" :disabled="busy || pending" @click="capturePayPal(paypalSubscriptionReturn.id)">Confirm automatic PayPal renewals</button>
    </p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <PanelCard v-if="data?.bank_instructions && data.invoices.items.some(invoice => invoice.can_pay_bank)">
        <h3>Pay by bank transfer</h3>
        <p class="bank-instructions">{{ data.bank_instructions }}</p>
        <p>Include the invoice number with your transfer. The administrator records payment after receiving it.</p>
      </PanelCard>
      <InvoiceTable :invoices="data?.invoices.items ?? []" role="client">
        <template #actions="{ invoice }">
          <p v-if="'manual_domain_review' in invoice && invoice.manual_domain_review && (invoice.payable || invoice.can_pay_paypal)">
            Your domain is too long for automatic DNS verification. An admin will review the order after payment.
          </p>
          <button v-if="invoice.payable" class="primary" type="button" :disabled="busy" @click="openStripe(invoice.id)">Pay now</button>
          <template v-if="'can_pay_paypal' in invoice">
            <span v-if="invoice.can_pay_bank">Bank transfer available</span>
            <button v-if="invoice.can_pay_paypal" type="button" :disabled="busy" @click="openPayPal(invoice.id)">Pay with PayPal</button>
            <button v-if="invoice.can_subscribe_paypal" type="button" :disabled="busy" @click="openPayPal(invoice.id, true)">Set up automatic PayPal renewals</button>
            <button v-if="invoice.can_resume_paypal" type="button" :disabled="busy" @click="openPayPal(invoice.id, true)">Resume PayPal setup</button>
          </template>
          <button v-if="invoice.subscription_status" type="button" :disabled="busy" @click="cancelSubscription(invoice.id)">Cancel PayPal subscription</button>
        </template>
      </InvoiceTable>
      <nav v-if="pages.length > 1 || data?.invoices.next_before_id != null" class="actions pagination" aria-label="Invoice pages">
        <button type="button" :disabled="pages.length === 1 || pending || busy" @click="goTo(null)">Previous</button>
        <button type="button" :disabled="!data?.invoices.next_before_id || pending || busy"
          @click="data?.invoices.next_before_id && goTo(data.invoices.next_before_id)">Next</button>
      </nav>
      <template v-for="invoice in data?.invoices.items" :key="invoice.id">
        <PanelCard v-if="invoice.domain_proof">
          <h3>Domain verification for {{ invoice.number }}</h3>
          <p v-if="invoice.domain_proof.verified" role="status">Domain verified.</p>
          <template v-else>
            <p>Add this DNS TXT record to verify your domain for automatic provisioning.</p>
            <dl>
              <dt>Name</dt><dd><code>{{ invoice.domain_proof.record_name }}</code></dd>
              <dt>Value</dt><dd><code>{{ invoice.domain_proof.record_value }}</code></dd>
            </dl>
            <button type="button" :disabled="busy" @click="verifyDomain(invoice.id)">Verify domain</button>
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
