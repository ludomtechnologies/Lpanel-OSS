<script setup lang="ts">
import { t } from '../i18n'
import type { components } from '../api/schema'
import { formatBillingAmount } from '../billing'
import { formatDate } from '../format'
import DataTable from './DataTable.vue'
import EmptyState from './EmptyState.vue'
import StatusPill from './StatusPill.vue'

type Invoice = components['schemas']['AdminInvoiceView'] | components['schemas']['ClientInvoiceView']

const { invoices, role } = defineProps<{ invoices: Invoice[]; role: 'admin' | 'client' }>()
const entryLabels: Record<string, string> = { get payment() { return t('payment') }, get credit_note() { return t('creditNote') }, get refund() { return t('refund') } }
const methods: Record<string, string> = { paypal: 'PayPal', maya: 'Maya', get bank_transfer() { return t('bankTransfer') }, get manual() { return t('manual') } }
const subscriptions: Record<string, string> = {
  get open() { return t('paypalSetupPending') }, get awaiting_approval() { return t('paypalSetupPending') }, get activating() { return t('paypalActivationPending') },
  get active() { return t('automaticPaypalRenewals') }, get suspended() { return t('paypalSubscriptionSuspended') },
}
const tones = { paid: 'success', unpaid: 'warning', void: 'info' } as const

function document(invoice: Invoice, format: 'html' | 'pdf') {
  return `/api/${role}/billing/invoices/${invoice.id}/${format}`
}
</script>

<template>
  <DataTable v-if="invoices.length" :label="t('invoices')" :rows="invoices" server-page compact v-slot="{ rows }">
    <thead role="rowgroup">
      <tr role="row">
        <th scope="col" role="columnheader">{{ t('invoice') }}</th>
        <th v-if="role === 'admin'" scope="col" role="columnheader">{{ t('customer') }}</th>
        <th scope="col" role="columnheader">{{ t('plan') }}</th>
        <th scope="col" role="columnheader">{{ t('due') }}</th>
        <th scope="col" role="columnheader">{{ t('total') }}</th>
        <th scope="col" role="columnheader">{{ t('status') }}</th>
        <th scope="col" role="columnheader">{{ t('actions') }}</th>
      </tr>
    </thead>
    <tbody role="rowgroup">
      <tr v-for="invoice in rows" :key="invoice.id" role="row">
        <th scope="row" role="rowheader">
          {{ invoice.number }} <span v-if="invoice.test_mode" class="muted">{{ t('test') }}</span>
        </th>
        <td v-if="role === 'admin'" role="cell" :data-label="t('customer')">{{ invoice.customer_email }}</td>
        <td role="cell" :data-label="t('plan')">{{ invoice.description }}</td>
        <td role="cell" :data-label="t('due')">
          <time :datetime="invoice.due_on">{{ formatDate(invoice.due_on, { dateStyle: 'short', timeZone: 'UTC' }) }}</time>
        </td>
        <td role="cell" :data-label="t('total')">{{ formatBillingAmount(invoice.total_cents, invoice.currency) }}</td>
        <td role="cell" :data-label="t('status')">
          <StatusPill :tone="tones[invoice.status]">{{ { paid: t('paid'), unpaid: t('unpaid'), void: t('void') }[invoice.status] }}</StatusPill>
          <p v-if="invoice.paid_needs_refund">{{ t('refundRequired') }}</p>
          <p v-else-if="invoice.closing">{{ t('paymentClosed') }}</p>
          <p v-if="invoice.paypal_capture_pending">{{ t('paypalPaymentPending') }}</p>
          <p v-if="invoice.subscription_status">{{ subscriptions[invoice.subscription_status] }}</p>
          <details v-if="invoice.entries?.length">
            <summary>{{ t('paymentHistory') }}</summary>
            <ul>
              <li v-for="entry in invoice.entries" :key="`${entry.kind}-${entry.method}-${entry.reference}`">
                {{ entryLabels[entry.kind] }} · {{ methods[entry.method] }} · {{ formatBillingAmount(entry.amount_cents, entry.currency) }}
                <span v-if="entry.needs_review"> {{ t('requiresReview') }}</span>
                <div>{{ entry.reference }}</div>
                <div v-if="entry.note">{{ entry.note }}</div>
              </li>
            </ul>
          </details>
        </td>
        <td role="cell" :data-label="t('actions')">
          <div class="actions">
            <a :href="document(invoice, 'html')" target="_blank" rel="noopener">{{ t('view') }}</a>
            <a v-if="invoice.pdf_available" :href="document(invoice, 'pdf')">{{ t('pdf') }}</a>
            <span v-else>{{ t('htmlOnlyToPreserveAllCharacters') }}</span>
            <slot name="actions" :invoice="invoice" />
          </div>
        </td>
      </tr>
    </tbody>
  </DataTable>
  <EmptyState v-else :title="t('noInvoices')" />
</template>
