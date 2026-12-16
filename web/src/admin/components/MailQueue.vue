<script setup lang="ts">
import { ref, shallowRef } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { type AdminSchema, useAdminApi } from '../api'

type Message = AdminSchema['QueuedMessage']
type Operation = AdminSchema['QueueChange']['operation']
const api = useAdminApi()
const toast = useToasts()
const cursor = ref<string>()
const { data, pending, error, refresh } = useResource(
  (signal) => api.mailQueue(cursor.value, signal), 'Could not load the Postfix queue.',
)
const action = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const selectedHeaders = shallowRef<{ id: string; result: AdminSchema['QueueHeaders'] }>()

async function refreshQueue() {
  selectedHeaders.value = undefined
  await refresh()
}

function showPage(next?: string) {
  cursor.value = next
  void refreshQueue()
}

function readHeaders(message: Message) {
  selectedHeaders.value = undefined
  void action.run(async (signal) => {
    const result = await api.mailQueueHeaders(message.id, message.token, signal)
    if (!signal.aborted) selectedHeaders.value = { id: message.id, result }
  }, 'Could not read message headers.')
}

function change(message: Message, operation: Operation) {
  void action.run(async (signal) => {
    try {
      await api.changeMailQueue(message.id, { token: message.token, operation }, signal)
      if (!signal.aborted) {
        const descriptions = {
          retry: 'Postfix accepted the retry request.',
          hold: 'Message placed on hold.',
          release: 'Message released from hold.',
          delete: 'Message deleted from the queue.',
        }
        toast.show(descriptions[operation])
      }
    } finally {
      if (!signal.aborted) {
        cursor.value = undefined
        await refreshQueue()
      }
    }
  }, 'Could not change the queued message.')
}

function confirmDelete(message: Message) {
  confirmation.value = {
    title: `Delete message ${message.id}?`,
    message: 'This permanently removes the queued message and cancels any remaining deliveries.',
    action: 'Delete queued message',
    verification: message.id,
    danger: true,
    run: () => change(message, 'delete'),
  }
}
</script>

<template>
  <section aria-labelledby="mail-queue-title">
    <h2 id="mail-queue-title">Postfix queue</h2>
    <button type="button" :disabled="pending || action.busy.value" @click="refreshQueue">Refresh queue</button>
    <ResourceState :pending="pending" :error="error" @retry="refreshQueue">
      <p v-if="data?.truncated">Some Postfix queue entries could not be read.</p>
      <DataTable v-if="data?.messages.length" label="Queued messages">
        <thead role="rowgroup"><tr role="row">
          <th scope="col" role="columnheader">Queue ID</th>
          <th scope="col" role="columnheader">Queue</th>
          <th scope="col" role="columnheader">Arrival</th>
          <th scope="col" role="columnheader">Sender</th>
          <th scope="col" role="columnheader">Recipients</th>
          <th scope="col" role="columnheader">Size</th>
          <th scope="col" role="columnheader">Actions</th>
        </tr></thead>
        <tbody role="rowgroup">
          <tr v-for="message in data.messages" :key="message.token" role="row">
            <th scope="row" role="rowheader">{{ message.id }}</th>
            <td role="cell" data-label="Queue">{{ message.queue }}</td>
            <td role="cell" data-label="Arrival">{{ new Date(message.arrival_time * 1000).toLocaleString() }}</td>
            <td role="cell" data-label="Sender">{{ message.sender || 'Empty envelope sender' }}</td>
            <td role="cell" data-label="Recipients">
              <div>
                <div v-for="(recipient, index) in message.recipients" :key="index">
                  {{ recipient.address }}
                  <small v-if="recipient.delay_reason">{{ recipient.delay_reason }}</small>
                </div>
                <small v-if="message.recipient_count > message.recipients.length">
                  {{ message.recipient_count - message.recipients.length }} more
                </small>
              </div>
            </td>
            <td role="cell" data-label="Size">{{ (message.size_bytes / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 }) }} KiB</td>
            <td role="cell" data-label="Actions">
              <div class="actions">
                <button type="button" :disabled="action.busy.value" @click="readHeaders(message)">View headers</button>
                <button v-if="message.queue === 'deferred'" type="button" :disabled="action.busy.value"
                  @click="change(message, 'retry')">Retry delivery</button>
                <button v-if="message.queue === 'hold'" type="button" :disabled="action.busy.value"
                  @click="change(message, 'release')">Release</button>
                <button v-else type="button" :disabled="action.busy.value" @click="change(message, 'hold')">Hold</button>
                <button class="danger" type="button" :disabled="action.busy.value" @click="confirmDelete(message)">Delete</button>
              </div>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <p v-else>{{ cursor ? 'No messages on this page.' : 'The mail queue is empty.' }}</p>
      <div v-if="cursor || data?.next_cursor != null">
        <button v-if="cursor" type="button" :disabled="action.busy.value" @click="showPage()">First page</button>
        <button v-if="data?.next_cursor != null" type="button" :disabled="action.busy.value"
          @click="showPage(data.next_cursor)">Next page</button>
      </div>
      <section v-if="selectedHeaders" aria-labelledby="queue-headers-title">
        <h3 id="queue-headers-title">Headers for {{ selectedHeaders.id }}</h3>
        <button type="button" @click="selectedHeaders = undefined">Close headers</button>
        <p v-if="selectedHeaders.result.truncated">The header display reached its size limit.</p>
        <pre class="queue-headers">{{ selectedHeaders.result.headers }}</pre>
      </section>
    </ResourceState>
    <ConfirmDialog v-if="confirmation" v-bind="confirmation" @close="closeConfirmation" @confirm="confirmAction" />
  </section>
</template>

<style scoped>
.queue-headers {
  max-height: 24rem;
  overflow: auto;
  overflow-wrap: anywhere;
  white-space: pre-wrap;
}
</style>
