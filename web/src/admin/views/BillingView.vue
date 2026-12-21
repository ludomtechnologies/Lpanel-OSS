<script setup lang="ts">
import { reactive, ref, watch } from 'vue'

import { checkResponse, responseData, usePanelApi } from '../../shared/api/panel'
import type { components } from '../../shared/api/schema'
import { formatBillingAmount } from '../../shared/billing'
import DataTable from '../../shared/components/DataTable.vue'
import InvoiceTable from '../../shared/components/InvoiceTable.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import PanelCard from '../../shared/components/PanelCard.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'

const api = usePanelApi().client
const toast = useToasts()
const pages = ref<(string | undefined)[]>([undefined])
const { data: summary, pending: loadingSummary, error: summaryError, refresh: refreshSummary } = useResource(
  async signal => responseData(await api.GET('/api/admin/billing', { signal })),
  'Could not load billing totals and settings.',
)
const { data: invoices, pending, error, refresh } = useResource(async signal => responseData(
  await api.GET('/api/admin/billing/invoices', { params: { query: { before_id: pages.value.at(-1) } }, signal }),
), 'Could not load invoices.')
const { busy, run } = useAction()
const form = reactive({ enabled: false, tax: 0, requireApproval: true, reminders: false, suspend: false, grace: 14 })
type Invoice = components['schemas']['AdminInvoiceView']
type EntryKind = 'payment' | 'credit_note' | 'refund'
const entry = ref<{ invoice: Invoice; kind: EntryKind } | null>(null)
const entryForm = reactive({ reference: '', amount: '', note: '' })
const entryLabels = { payment: 'Record bank transfer', credit_note: 'Record credit note', refund: 'Record refund' }
const correction = ref<components['schemas']['AdminInvoiceView'] | null>(null)
const corrected = reactive({ currency: '', subtotal: 0 })

watch(summary, (data) => {
  if (!data) return
  form.enabled = data.settings.enabled
  form.tax = data.settings.tax_basis_points / 100
  form.requireApproval = data.settings.require_approval
  form.reminders = data.settings.reminders_enabled ?? false
  form.suspend = data.settings.suspend_overdue ?? false
  form.grace = data.settings.grace_days ?? 14
})

function goTo(next: string | null) {
  if (next === null) pages.value.pop()
  else pages.value.push(next)
  void refresh()
}

function save() {
  void run(async signal => {
    responseData(await api.PUT('/api/admin/billing/settings', {
      body: {
        enabled: form.enabled,
        tax_basis_points: Math.round(Number(form.tax) * 100),
        require_approval: form.requireApproval,
        reminders_enabled: form.reminders,
        suspend_overdue: form.suspend,
        grace_days: Number(form.grace),
      },
      signal,
    }))
    if (!signal.aborted) {
      toast.show('Billing settings saved.')
      await refreshSummary()
    }
  }, 'Could not save billing settings.')
}

function editInvoice(invoice: components['schemas']['AdminInvoiceView']) {
  entry.value = null
  corrected.currency = invoice.currency
  corrected.subtotal = invoice.subtotal_cents
  correction.value = invoice
}

function correctInvoice() {
  const invoice = correction.value
  if (!invoice) return
  void run(async signal => {
    checkResponse(await api.POST('/api/admin/billing/invoices/{invoice_id}/correct', {
      params: { path: { invoice_id: invoice.id } },
      body: {
        currency: corrected.currency.toUpperCase(),
        subtotal_cents: Number(corrected.subtotal),
        previous_currency: invoice.currency,
        previous_subtotal_cents: invoice.subtotal_cents,
      },
      signal,
    }))
    if (signal.aborted) return
    correction.value = null
    toast.show('Replacement invoice issued.')
    await Promise.all([refresh(), refreshSummary()])
  }, 'Could not correct the invoice.')
}
function abandonCheckout(invoice: components['schemas']['AdminInvoiceView']) {
  if (!globalThis.confirm(`Abandon Checkout for ${invoice.number}? Stripe may still complete a payment from this session.`)) return
  void run(async signal => {
    checkResponse(await api.POST('/api/admin/billing/invoices/{invoice_id}/abandon-checkout', {
      params: { path: { invoice_id: invoice.id } }, signal,
    }))
    if (!signal.aborted) {
      toast.show('Checkout abandoned.')
      await refresh()
    }
  }, 'Could not abandon Checkout.')
}
function recoverPayPalCapture(invoice: Invoice) {
  void run(async signal => {
    checkResponse(await api.POST('/api/admin/billing/invoices/{invoice_id}/recover-paypal-capture', {
      params: { path: { invoice_id: invoice.id } }, signal,
    }))
    if (!signal.aborted) {
      toast.show('PayPal capture checked.')
      await Promise.all([refresh(), refreshSummary()])
    }
  }, 'Could not reconcile the PayPal capture.')
}
function editEntry(invoice: Invoice, kind: EntryKind) {
  correction.value = null
  entry.value = { invoice, kind }
  entryForm.reference = ''
  entryForm.amount = kind === 'payment' ? invoice.total_cents : ''
  entryForm.note = ''
}

function recordEntry() {
  const action = entry.value
  if (!action) return
  const { invoice, kind } = action
  void run(async signal => {
    const params = { path: { invoice_id: invoice.id } }
    const body = { currency: invoice.currency, amount_cents: entryForm.amount, reference: entryForm.reference }
    const result = kind === 'payment'
      ? await api.POST('/api/admin/billing/invoices/{invoice_id}/bank-payment', { params, body, signal })
      : await api.POST('/api/admin/billing/invoices/{invoice_id}/adjustments', {
        params, body: { ...body, kind, note: entryForm.note }, signal,
      })
    checkResponse(result)
    if (!signal.aborted) {
      entry.value = null
      toast.show('Billing entry recorded.')
      await Promise.all([refresh(), refreshSummary()])
    }
  }, 'Could not record the billing entry.')
}

function cancelSubscription(invoice: Invoice) {
  if (!globalThis.confirm(`Cancel automatic PayPal renewals for ${invoice.number}?`)) return
  void run(async signal => {
    checkResponse(await api.POST('/api/admin/billing/invoices/{invoice_id}/paypal/cancel-subscription', {
      params: { path: { invoice_id: invoice.id } }, signal,
    }))
    if (!signal.aborted) await refresh()
  }, 'Could not cancel the PayPal subscription.')
}
</script>

<template>
  <section>
    <PageHeader title="Billing">
      <button type="button" :disabled="pending || loadingSummary || busy" @click="refresh(); refreshSummary()">Refresh</button>
    </PageHeader>
    <ResourceState :pending="loadingSummary" :error="summaryError" @retry="refreshSummary">
      <template v-if="summary">
        <p v-if="summary.refund_alerts" class="admin-banner" role="alert">
          Invoices requiring a Stripe refund: {{ summary.refund_alerts }}
        </p>
        <p v-if="summary.paypal_review_count" class="admin-banner" role="alert">
          PayPal payments recorded for review: {{ summary.paypal_review_count }}
        </p>
        <div v-if="summary.plan_warnings.length" class="admin-banner" role="alert">
          <strong>Invoice issuance is blocked for these plans</strong>
          <ul>
            <li v-for="(warning, index) in summary.plan_warnings" :key="index">
              {{ warning.plan_name }} · {{ warning.message }}
            </li>
          </ul>
        </div>
        <DataTable v-if="summary.totals.length" label="Billing totals" compact>
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">Currency</th>
              <th scope="col" role="columnheader">Revenue</th>
              <th scope="col" role="columnheader">Unpaid</th>
              <th scope="col" role="columnheader">Due in the next 30 days</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <tr v-for="total in summary.totals" :key="`${total.currency}-${total.test_mode}`" role="row">
              <th scope="row" role="rowheader">{{ total.currency }} {{ total.test_mode ? '(test)' : '' }}</th>
              <td role="cell" data-label="Revenue">{{ formatBillingAmount(total.revenue_cents, total.currency) }}</td>
              <td role="cell" data-label="Unpaid">{{ formatBillingAmount(total.unpaid_cents, total.currency) }}</td>
              <td role="cell" data-label="Due in the next 30 days">{{ formatBillingAmount(total.upcoming_cents, total.currency) }}</td>
            </tr>
          </tbody>
        </DataTable>
        <PanelCard>
          <form class="admin-form" @submit.prevent="save">
            <h3>Billing settings</h3>
            <p v-if="!summary.stripe_ready && !summary.paypal_ready && !summary.bank_transfer_ready">Configure Stripe, PayPal or bank transfer instructions on the server to enable billing.</p>
            <p v-if="summary.test_mode">Billing test mode is active.</p>
            <p v-if="summary.webhook_url">Stripe webhook endpoint <code>{{ summary.webhook_url }}</code></p>
            <p v-if="summary.paypal_webhook_url">PayPal webhook endpoint <code>{{ summary.paypal_webhook_url }}</code></p>
            <label><input id="issue-invoices" v-model="form.enabled" type="checkbox" :disabled="busy || (!summary.stripe_ready && !summary.paypal_ready && !summary.bank_transfer_ready && !form.enabled)"> Issue invoices</label>
            <label class="field">Tax rate (%)
              <input id="billing-tax-rate" v-model.number="form.tax" type="number" min="0" max="100" step="0.01" required :disabled="busy">
            </label>
            <label><input id="paid-order-approval" v-model="form.requireApproval" type="checkbox" :disabled="busy"> Require admin approval for paid orders</label>
            <label><input id="renewal-reminders" v-model="form.reminders" type="checkbox" :disabled="busy"> Email renewal reminders before, on and after the due date</label>
            <label><input id="suspend-overdue-hosting" v-model="form.suspend" type="checkbox" :disabled="busy"> Suspend hosting after the payment grace period</label>
            <label class="field">Payment grace period (days)
              <input id="payment-grace-period" v-model.number="form.grace" type="number" min="1" max="90" step="1" required :disabled="busy">
            </label>
            <div class="actions"><button class="primary" type="submit" :disabled="busy">Save billing settings</button></div>
          </form>
        </PanelCard>
      </template>
    </ResourceState>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <PanelCard v-if="correction">
        <form class="admin-form" @submit.prevent="correctInvoice">
          <h3>Correct {{ correction.number }}</h3>
          <label class="field">Currency code
            <input v-model.trim="corrected.currency" maxlength="3" pattern="[A-Za-z]{3}" required :disabled="busy">
          </label>
          <label class="field">Subtotal in hundredths of a currency unit
            <input v-model.number="corrected.subtotal" type="number" min="1" max="9007199254740991" step="1" required :disabled="busy">
          </label>
          <div class="actions">
            <button class="primary" type="submit" :disabled="busy">Void and reissue</button>
            <button type="button" :disabled="busy" @click="correction = null">Cancel</button>
          </div>
        </form>
      </PanelCard>
      <PanelCard v-if="entry">
        <form class="admin-form" @submit.prevent="recordEntry">
          <h3>{{ entryLabels[entry.kind] }} · {{ entry.invoice.number }}</h3>
          <p v-if="entry.kind === 'payment'">Confirm that the bank received {{ formatBillingAmount(entry.invoice.total_cents, entry.invoice.currency) }}.</p>
          <p v-else-if="entry.kind === 'refund'">Record a refund already completed through the original payment method.</p>
          <label class="field">Reference
            <input v-model.trim="entryForm.reference" maxlength="128" required :disabled="busy">
          </label>
          <template v-if="entry.kind !== 'payment'">
            <label class="field">Amount in hundredths of {{ entry.invoice.currency }}
              <input v-model.trim="entryForm.amount" inputmode="numeric" pattern="[1-9][0-9]{0,15}" required :disabled="busy">
            </label>
            <label class="field">Reason
              <textarea v-model.trim="entryForm.note" maxlength="500" required :disabled="busy" />
            </label>
          </template>
          <div class="actions">
            <button class="primary" type="submit" :disabled="busy">Save entry</button>
            <button type="button" :disabled="busy" @click="entry = null">Cancel</button>
          </div>
        </form>
      </PanelCard>
      <InvoiceTable :invoices="invoices?.items ?? []" role="admin">
        <template #actions="{ invoice }">
          <button v-if="'abandonable' in invoice && invoice.abandonable" type="button" :disabled="busy" @click="abandonCheckout(invoice)">Abandon Checkout</button>
          <button v-if="'abandonable' in invoice && invoice.paypal_capture_pending && summary?.paypal_ready && invoice.test_mode === summary.test_mode" type="button" :disabled="busy" @click="recoverPayPalCapture(invoice)">Check PayPal capture</button>
          <template v-if="'can_mark_paid' in invoice">
            <button v-if="invoice.can_mark_paid" type="button" :disabled="busy" @click="editEntry(invoice, 'payment')">Record bank transfer</button>
            <button v-if="invoice.status === 'paid'" type="button" :disabled="busy" @click="editEntry(invoice, 'credit_note')">Record credit note</button>
            <button v-if="invoice.status === 'paid' && !invoice.entries?.some(item => item.method === 'paypal' && item.kind === 'payment' && item.applied)" type="button" :disabled="busy" @click="editEntry(invoice, 'refund')">Record refund</button>
            <button v-if="invoice.subscription_status" type="button" :disabled="busy" @click="cancelSubscription(invoice)">Cancel PayPal subscription</button>
          </template>
          <button v-if="'correctable' in invoice && invoice.correctable" type="button" :disabled="busy" @click="editInvoice(invoice)">Correct invoice</button>
        </template>
      </InvoiceTable>
      <nav v-if="pages.length > 1 || invoices?.next_before_id != null" class="actions pagination" aria-label="Invoice pages">
        <button type="button" :disabled="pending || pages.length === 1" @click="goTo(null)">Previous</button>
        <button type="button" :disabled="pending || !invoices?.next_before_id"
          @click="invoices?.next_before_id && goTo(invoices.next_before_id)">Next</button>
      </nav>
    </ResourceState>
  </section>
</template>
