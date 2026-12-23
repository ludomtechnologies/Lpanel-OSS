<script setup lang="ts">
import { t } from '../../shared/i18n'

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
  () => t('couldNotLoadBillingTotalsAndSettings'),
)
const { data: invoices, pending, error, refresh } = useResource(async signal => responseData(
  await api.GET('/api/admin/billing/invoices', { params: { query: { before_id: pages.value.at(-1) } }, signal }),
), () => t('couldNotLoadInvoices'))
const { busy, run } = useAction()
const form = reactive({ enabled: false, tax: 0, requireApproval: true, reminders: false, suspend: false, grace: 14 })
const mayaForm = reactive({ enabled: false, mode: 'sandbox' as 'sandbox' | 'live', publicKey: '', secretKey: '' })
type Invoice = components['schemas']['AdminInvoiceView']
type EntryKind = 'payment' | 'credit_note' | 'refund'
const entry = ref<{ invoice: Invoice; kind: EntryKind } | null>(null)
const entryForm = reactive({ reference: '', amount: '', note: '', paymentReference: '' })
const entryLabels = { get payment() { return t('recordBankTransfer') }, get credit_note() { return t('recordCreditNote') }, get refund() { return t('recordRefund') } }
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
  if (data.maya) {
    mayaForm.enabled = data.maya.enabled
    mayaForm.mode = data.maya.mode
  }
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
      toast.show(t('billingSettingsSaved'))
      await refreshSummary()
    }
  }, t('couldNotSaveBillingSettings'))
}

function saveMaya() {
  void run(async signal => {
    responseData(await api.PUT('/api/admin/billing/maya/settings', {
      body: {
        enabled: mayaForm.enabled,
        mode: mayaForm.mode,
        public_key: mayaForm.publicKey.trim() || undefined,
        secret_key: mayaForm.secretKey.trim() || undefined,
      },
      signal,
    }))
    mayaForm.publicKey = ''
    mayaForm.secretKey = ''
    if (!signal.aborted) {
      toast.show(t('billingSettingsSaved'))
      await refreshSummary()
    }
  }, t('couldNotSaveBillingSettings'))
}

function registerMayaWebhooks() {
  void run(async signal => {
    checkResponse(await api.POST('/api/admin/billing/maya/register-webhooks', { signal }))
    if (!signal.aborted) toast.show(t('mayaWebhooksRegistered'))
  }, t('couldNotRegisterMayaWebhooks'))
}

function mayaPayments(invoice: Invoice) {
  return invoice.entries?.filter(item => item.method === 'maya' && item.kind === 'payment' && (item.applied || item.needs_review)) ?? []
}

function hasOtherRefundablePayment(invoice: Invoice) {
  return invoice.status === 'paid' && (!invoice.paid_needs_refund || !invoice.entries?.some(item => item.method === 'maya')
    || invoice.entries?.some(item => item.kind === 'payment' && item.applied && item.method === 'bank_transfer'))
    && !invoice.entries?.some(item => item.kind === 'payment' && item.applied && (item.method === 'paypal' || item.method === 'maya'))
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
    toast.show(t('replacementInvoiceIssued'))
    await Promise.all([refresh(), refreshSummary()])
  }, t('couldNotCorrectTheInvoice'))
}
function abandonCheckout(invoice: components['schemas']['AdminInvoiceView']) {
  if (!globalThis.confirm(t('abandonCheckoutForNumberStripeMayStillCompleteA', { number: invoice.number }))) return
  void run(async signal => {
    checkResponse(await api.POST('/api/admin/billing/invoices/{invoice_id}/abandon-checkout', {
      params: { path: { invoice_id: invoice.id } }, signal,
    }))
    if (!signal.aborted) {
      toast.show(t('checkoutAbandoned'))
      await refresh()
    }
  }, t('couldNotAbandonCheckout'))
}
function recoverPayPalCapture(invoice: Invoice) {
  void run(async signal => {
    checkResponse(await api.POST('/api/admin/billing/invoices/{invoice_id}/recover-paypal-capture', {
      params: { path: { invoice_id: invoice.id } }, signal,
    }))
    if (!signal.aborted) {
      toast.show(t('paypalCaptureChecked'))
      await Promise.all([refresh(), refreshSummary()])
    }
  }, t('couldNotReconcileThePaypalCapture'))
}
function editEntry(invoice: Invoice, kind: EntryKind) {
  correction.value = null
  entry.value = { invoice, kind }
  entryForm.reference = ''
  entryForm.amount = kind === 'payment' ? invoice.total_cents : ''
  entryForm.paymentReference = kind === 'refund' ? mayaPayments(invoice)[0]?.reference ?? '' : ''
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
        params, body: { ...body, kind, note: entryForm.note, payment_reference: entryForm.paymentReference || undefined }, signal,
      })
    checkResponse(result)
    if (!signal.aborted) {
      entry.value = null
      toast.show(t('billingEntryRecorded'))
      await Promise.all([refresh(), refreshSummary()])
    }
  }, t('couldNotRecordTheBillingEntry'))
}

function cancelSubscription(invoice: Invoice) {
  if (!globalThis.confirm(t('cancelAutomaticPaypalRenewalsForNumber', { number: invoice.number }))) return
  void run(async signal => {
    checkResponse(await api.POST('/api/admin/billing/invoices/{invoice_id}/paypal/cancel-subscription', {
      params: { path: { invoice_id: invoice.id } }, signal,
    }))
    if (!signal.aborted) await refresh()
  }, t('couldNotCancelThePaypalSubscription'))
}
</script>

<template>
  <section>
    <PageHeader :title="t('billing')">
      <button type="button" :disabled="pending || loadingSummary || busy" @click="refresh(); refreshSummary()">{{ t('refresh') }}</button>
    </PageHeader>
    <ResourceState :pending="loadingSummary" :error="summaryError" @retry="refreshSummary">
      <template v-if="summary">
        <p v-if="summary.refund_alerts" class="admin-banner" role="alert">
          {{ t('invoicesRequiringARefund', { refund_alerts: summary.refund_alerts }) }}
        </p>
        <p v-if="summary.paypal_review_count" class="admin-banner" role="alert">
          {{ t('paypalPaymentsRecordedForReviewPaypalReviewCount', { paypal_review_count: summary.paypal_review_count }) }}
        </p>
        <div v-if="summary.plan_warnings.length" class="admin-banner" role="alert">
          <strong>{{ t('invoiceIssuanceIsBlockedForThesePlans') }}</strong>
          <ul>
            <li v-for="(warning, index) in summary.plan_warnings" :key="index">
              {{ warning.plan_name }} · {{ warning.message }}
            </li>
          </ul>
        </div>
        <DataTable v-if="summary.totals.length" :label="t('billingTotals')" compact>
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">{{ t('currency') }}</th>
              <th scope="col" role="columnheader">{{ t('revenue') }}</th>
              <th scope="col" role="columnheader">{{ t('unpaid') }}</th>
              <th scope="col" role="columnheader">{{ t('dueInTheNext30Days') }}</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <tr v-for="total in summary.totals" :key="`${total.currency}-${total.test_mode}`" role="row">
              <th scope="row" role="rowheader">{{ total.currency }} {{ total.test_mode ? t('test') : '' }}</th>
              <td role="cell" :data-label="t('revenue')">{{ formatBillingAmount(total.revenue_cents, total.currency) }}</td>
              <td role="cell" :data-label="t('unpaid')">{{ formatBillingAmount(total.unpaid_cents, total.currency) }}</td>
              <td role="cell" :data-label="t('dueInTheNext30Days')">{{ formatBillingAmount(total.upcoming_cents, total.currency) }}</td>
            </tr>
          </tbody>
        </DataTable>
        <PanelCard>
          <form class="admin-form" @submit.prevent="save">
            <h3>{{ t('billingSettings') }}</h3>
            <p v-if="!summary.stripe_ready && !summary.paypal_ready && !summary.bank_transfer_ready && !summary.maya_ready">{{ t('configurePaymentProviderToEnableBilling') }}</p>
            <p v-if="summary.test_mode">{{ t('billingTestModeIsActive') }}</p>
            <p v-if="summary.webhook_url">{{ t('stripeWebhookEndpoint') }} <code>{{ summary.webhook_url }}</code></p>
            <p v-if="summary.paypal_webhook_url">{{ t('paypalWebhookEndpoint') }} <code>{{ summary.paypal_webhook_url }}</code></p>
            <label><input id="issue-invoices" v-model="form.enabled" type="checkbox" :disabled="busy || (!summary.stripe_ready && !summary.paypal_ready && !summary.bank_transfer_ready && !summary.maya_ready && !form.enabled)"> {{ t('issueInvoices') }}</label>
            <label class="field">{{ t('taxRate') }}
              <input id="billing-tax-rate" v-model.number="form.tax" type="number" min="0" max="100" step="0.01" required :disabled="busy">
            </label>
            <label><input id="paid-order-approval" v-model="form.requireApproval" type="checkbox" :disabled="busy"> {{ t('requireAdminApprovalForPaidOrders') }}</label>
            <label><input id="renewal-reminders" v-model="form.reminders" type="checkbox" :disabled="busy"> {{ t('emailRenewalRemindersBeforeOnAndAfterTheDue') }}</label>
            <label><input id="suspend-overdue-hosting" v-model="form.suspend" type="checkbox" :disabled="busy"> {{ t('suspendHostingAfterThePaymentGracePeriod') }}</label>
            <label class="field">{{ t('paymentGracePeriodDays') }}
              <input id="payment-grace-period" v-model.number="form.grace" type="number" min="1" max="90" step="1" required :disabled="busy">
            </label>
            <div class="actions"><button class="primary" type="submit" :disabled="busy">{{ t('saveBillingSettings') }}</button></div>
          </form>
        </PanelCard>
        <PanelCard v-if="summary.maya">
          <form class="admin-form" @submit.prevent="saveMaya">
            <h3>{{ t('mayaPaymentProvider') }}</h3>
            <label><input id="maya-enabled" v-model="mayaForm.enabled" type="checkbox" :disabled="busy"> {{ t('enableMaya') }}</label>
            <label class="field">{{ t('mayaMode') }}
              <select id="maya-mode" v-model="mayaForm.mode" :disabled="busy" @change="mayaForm.publicKey = ''; mayaForm.secretKey = ''">
                <option value="sandbox">{{ t('mayaSandbox') }}</option>
                <option value="live">{{ t('mayaLive') }}</option>
              </select>
            </label>
            <p v-if="summary.maya.enabled && !summary.maya.billing_mode_matches" role="status">{{ t('mayaModeMismatch') }}</p>
            <label class="field">{{ t('mayaPublicKey') }}
              <input id="maya-public-key" v-model="mayaForm.publicKey" type="password" autocomplete="new-password" maxlength="128" :disabled="busy"
                :placeholder="mayaForm.mode === summary.maya.mode && summary.maya.public_key_last4 ? `••••${summary.maya.public_key_last4}` : undefined">
            </label>
            <label class="field">{{ t('mayaSecretKey') }}
              <input id="maya-secret-key" v-model="mayaForm.secretKey" type="password" autocomplete="new-password" maxlength="128" :disabled="busy"
                :placeholder="mayaForm.mode === summary.maya.mode && summary.maya.secret_key_last4 ? `••••${summary.maya.secret_key_last4}` : undefined">
            </label>
            <p v-if="summary.maya.webhook_url"><code>{{ summary.maya.webhook_url }}</code></p>
            <div class="actions">
              <button class="primary" type="submit" :disabled="busy">{{ t('saveMayaSettings') }}</button>
              <button type="button" :disabled="busy || !summary.maya.webhook_url || !summary.maya.secret_key_last4 || mayaForm.mode !== summary.maya.mode"
                @click="registerMayaWebhooks">{{ t('registerMayaWebhooks') }}</button>
            </div>
          </form>
        </PanelCard>
      </template>
    </ResourceState>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <PanelCard v-if="correction">
        <form class="admin-form" @submit.prevent="correctInvoice">
          <h3>{{ t('correctNumber', { number: correction.number }) }}</h3>
          <label class="field">{{ t('currencyCode') }}
            <input v-model.trim="corrected.currency" maxlength="3" pattern="[A-Za-z]{3}" required :disabled="busy">
          </label>
          <label class="field">{{ t('subtotalInHundredthsOfACurrencyUnit') }}
            <input v-model.number="corrected.subtotal" type="number" min="1" max="9007199254740991" step="1" required :disabled="busy">
          </label>
          <div class="actions">
            <button class="primary" type="submit" :disabled="busy">{{ t('voidAndReissue') }}</button>
            <button type="button" :disabled="busy" @click="correction = null">{{ t('cancel') }}</button>
          </div>
        </form>
      </PanelCard>
      <PanelCard v-if="entry">
        <form class="admin-form" @submit.prevent="recordEntry">
          <h3>{{ entryLabels[entry.kind] }} · {{ entry.invoice.number }}</h3>
          <p v-if="entry.kind === 'payment'">{{ t('confirmThatTheBankReceivedValue', { value: formatBillingAmount(entry.invoice.total_cents, entry.invoice.currency) }) }}</p>
          <template v-else-if="entry.kind === 'refund'">
            <p>{{ t('recordARefundAlreadyCompletedThroughTheOriginalPayment') }}</p>
            <label v-if="mayaPayments(entry.invoice).length" class="field">{{ t('refundPaymentReference') }}
              <select v-model="entryForm.paymentReference" :disabled="busy">
                <option v-if="hasOtherRefundablePayment(entry.invoice)" value="">{{ t('originalPayment') }}</option>
                <option v-for="payment in mayaPayments(entry.invoice)" :key="payment.reference" :value="payment.reference">{{ t('mayaRefundReference', { reference: payment.reference }) }}</option>
              </select>
            </label>
            <a v-if="entryForm.paymentReference && entry.invoice.maya_manager_url" :href="entry.invoice.maya_manager_url"
              target="_blank" rel="noopener">{{ t('openMayaManager') }}</a>
          </template>
          <label class="field">{{ t('reference') }}
            <input v-model.trim="entryForm.reference" maxlength="128" required :disabled="busy">
          </label>
          <template v-if="entry.kind !== 'payment'">
            <label class="field">{{ t('amountInHundredthsOfCurrency', { currency: entry.invoice.currency }) }}
              <input v-model.trim="entryForm.amount" inputmode="numeric" pattern="[1-9][0-9]{0,15}" required :disabled="busy">
            </label>
            <label class="field">{{ t('reason') }}
              <textarea v-model.trim="entryForm.note" maxlength="500" required :disabled="busy" />
            </label>
          </template>
          <div class="actions">
            <button class="primary" type="submit" :disabled="busy">{{ t('saveEntry') }}</button>
            <button type="button" :disabled="busy" @click="entry = null">{{ t('cancel') }}</button>
          </div>
        </form>
      </PanelCard>
      <InvoiceTable :invoices="invoices?.items ?? []" role="admin">
        <template #actions="{ invoice }">
          <button v-if="'abandonable' in invoice && invoice.abandonable" type="button" :disabled="busy" @click="abandonCheckout(invoice)">{{ t('abandonCheckout') }}</button>
          <button v-if="'abandonable' in invoice && invoice.paypal_capture_pending && summary?.paypal_ready && invoice.test_mode === summary.test_mode" type="button" :disabled="busy" @click="recoverPayPalCapture(invoice)">{{ t('checkPaypalCapture') }}</button>
          <template v-if="'can_mark_paid' in invoice">
            <button v-if="invoice.can_mark_paid" type="button" :disabled="busy" @click="editEntry(invoice, 'payment')">{{ t('recordBankTransfer') }}</button>
            <button v-if="invoice.status === 'paid'" type="button" :disabled="busy" @click="editEntry(invoice, 'credit_note')">{{ t('recordCreditNote') }}</button>
            <button v-if="hasOtherRefundablePayment(invoice) || mayaPayments(invoice).length" type="button" :disabled="busy" @click="editEntry(invoice, 'refund')">{{ t('recordRefund') }}</button>
            <button v-if="invoice.subscription_status" type="button" :disabled="busy" @click="cancelSubscription(invoice)">{{ t('cancelPaypalSubscription') }}</button>
          </template>
          <button v-if="'correctable' in invoice && invoice.correctable" type="button" :disabled="busy" @click="editInvoice(invoice)">{{ t('correctInvoice') }}</button>
        </template>
      </InvoiceTable>
      <nav v-if="pages.length > 1 || invoices?.next_before_id != null" class="actions pagination" :aria-label="t('invoicePages')">
        <button type="button" :disabled="pending || pages.length === 1" @click="goTo(null)">{{ t('previous') }}</button>
        <button type="button" :disabled="pending || !invoices?.next_before_id"
          @click="invoices?.next_before_id && goTo(invoices.next_before_id)">{{ t('next') }}</button>
      </nav>
    </ResourceState>
  </section>
</template>
