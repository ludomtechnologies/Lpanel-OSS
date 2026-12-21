<script setup lang="ts">
import type { components } from '../api/schema'
import { formatBillingAmount } from '../billing'
import DataTable from './DataTable.vue'
import EmptyState from './EmptyState.vue'
import StatusPill from './StatusPill.vue'

type Invoice = components['schemas']['AdminInvoiceView'] | components['schemas']['ClientInvoiceView']

const { invoices, role } = defineProps<{ invoices: Invoice[]; role: 'admin' | 'client' }>()
const tones = { paid: 'success', unpaid: 'warning', void: 'info' } as const

function document(invoice: Invoice, format: 'html' | 'pdf') {
  return `/api/${role}/billing/invoices/${invoice.id}/${format}`
}
</script>

<template>
  <DataTable v-if="invoices.length" label="Invoices" :rows="invoices" server-page compact v-slot="{ rows }">
    <thead role="rowgroup">
      <tr role="row">
        <th scope="col" role="columnheader">Invoice</th>
        <th v-if="role === 'admin'" scope="col" role="columnheader">Customer</th>
        <th scope="col" role="columnheader">Plan</th>
        <th scope="col" role="columnheader">Due</th>
        <th scope="col" role="columnheader">Total</th>
        <th scope="col" role="columnheader">Status</th>
        <th scope="col" role="columnheader">Actions</th>
      </tr>
    </thead>
    <tbody role="rowgroup">
      <tr v-for="invoice in rows" :key="invoice.id" role="row">
        <th scope="row" role="rowheader">
          {{ invoice.number }} <span v-if="invoice.test_mode" class="muted">(test)</span>
        </th>
        <td v-if="role === 'admin'" role="cell" data-label="Customer">{{ invoice.customer_email }}</td>
        <td role="cell" data-label="Plan">{{ invoice.description }}</td>
        <td role="cell" data-label="Due"><time :datetime="invoice.due_on">{{ invoice.due_on }}</time></td>
        <td role="cell" data-label="Total">{{ formatBillingAmount(invoice.total_cents, invoice.currency) }}</td>
        <td role="cell" data-label="Status">
          <StatusPill :tone="tones[invoice.status]">{{ { paid: 'Paid', unpaid: 'Unpaid', void: 'Void' }[invoice.status] }}</StatusPill>
          <p v-if="invoice.paid_needs_refund">Refund required</p>
          <p v-else-if="invoice.closing">Payment closed</p>
        </td>
        <td role="cell" data-label="Actions">
          <div class="actions">
            <a :href="document(invoice, 'html')" target="_blank" rel="noopener">View</a>
            <a v-if="invoice.pdf_available" :href="document(invoice, 'pdf')">PDF</a>
            <span v-else>HTML only to preserve all characters</span>
            <slot name="actions" :invoice="invoice" />
          </div>
        </td>
      </tr>
    </tbody>
  </DataTable>
  <EmptyState v-else title="No invoices." />
</template>
