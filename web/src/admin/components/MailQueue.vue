<script setup lang="ts">
import { formatDate, formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'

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
  (signal) => api.mailQueue(cursor.value, signal), () => t('couldNotLoadThePostfixQueue'),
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
  }, t('couldNotReadMessageHeaders'))
}

function change(message: Message, operation: Operation) {
  void action.run(async (signal) => {
    try {
      await api.changeMailQueue(message.id, { token: message.token, operation }, signal)
      if (!signal.aborted) {
        const descriptions = {
          retry: t('postfixAcceptedTheRetryRequest'),
          hold: t('messagePlacedOnHold'),
          release: t('messageReleasedFromHold'),
          delete: t('messageDeletedFromTheQueue'),
        }
        toast.show(descriptions[operation])
      }
    } finally {
      if (!signal.aborted) {
        cursor.value = undefined
        await refreshQueue()
      }
    }
  }, t('couldNotChangeTheQueuedMessage'))
}

function confirmDelete(message: Message) {
  confirmation.value = {
    title: t('deleteMessageId', { id: message.id }),
    message: t('thisPermanentlyRemovesTheQueuedMessageAndCancelsAny'),
    action: t('deleteQueuedMessage'),
    verification: message.id,
    danger: true,
    run: () => change(message, 'delete'),
  }
}
</script>

<template>
  <section aria-labelledby="mail-queue-title">
    <h2 id="mail-queue-title">{{ t('postfixQueue') }}</h2>
    <button type="button" :disabled="pending || action.busy.value" @click="refreshQueue">{{ t('refreshQueue') }}</button>
    <ResourceState :pending="pending" :error="error" @retry="refreshQueue">
      <p v-if="data?.truncated">{{ t('somePostfixQueueEntriesCouldNotBeRead') }}</p>
      <DataTable v-if="data?.messages.length" :label="t('queuedMessages')">
        <thead role="rowgroup"><tr role="row">
          <th scope="col" role="columnheader">{{ t('queueId') }}</th>
          <th scope="col" role="columnheader">{{ t('queue') }}</th>
          <th scope="col" role="columnheader">{{ t('arrival') }}</th>
          <th scope="col" role="columnheader">{{ t('sender') }}</th>
          <th scope="col" role="columnheader">{{ t('recipients') }}</th>
          <th scope="col" role="columnheader">{{ t('size') }}</th>
          <th scope="col" role="columnheader">{{ t('actions') }}</th>
        </tr></thead>
        <tbody role="rowgroup">
          <tr v-for="message in data.messages" :key="message.token" role="row">
            <th scope="row" role="rowheader">{{ message.id }}</th>
            <td role="cell" :data-label="t('queue')">{{ message.queue }}</td>
            <td role="cell" :data-label="t('arrival')">{{ formatDate(message.arrival_time * 1000) }}</td>
            <td role="cell" :data-label="t('sender')">{{ message.sender || t('emptyEnvelopeSender') }}</td>
            <td role="cell" :data-label="t('recipients')">
              <div>
                <div v-for="(recipient, index) in message.recipients" :key="index">
                  {{ recipient.address }}
                  <small v-if="recipient.delay_reason">{{ recipient.delay_reason }}</small>
                </div>
                <small v-if="message.recipient_count > message.recipients.length">
                  {{ t('valueMore', { value: message.recipient_count - message.recipients.length }) }}
                </small>
              </div>
            </td>
            <td role="cell" :data-label="t('size')">{{ formatNumber(message.size_bytes / 1024, { maximumFractionDigits: 1 }) }} KiB</td>
            <td role="cell" :data-label="t('actions')">
              <div class="actions">
                <button type="button" :disabled="action.busy.value" @click="readHeaders(message)">{{ t('viewHeaders') }}</button>
                <button v-if="message.queue === 'deferred'" type="button" :disabled="action.busy.value"
                  @click="change(message, 'retry')">{{ t('retryDelivery') }}</button>
                <button v-if="message.queue === 'hold'" type="button" :disabled="action.busy.value"
                  @click="change(message, 'release')">{{ t('release') }}</button>
                <button v-else type="button" :disabled="action.busy.value" @click="change(message, 'hold')">{{ t('hold') }}</button>
                <button class="danger" type="button" :disabled="action.busy.value" @click="confirmDelete(message)">{{ t('delete') }}</button>
              </div>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <p v-else>{{ cursor ? t('noMessagesOnThisPage') : t('theMailQueueIsEmpty') }}</p>
      <div v-if="cursor || data?.next_cursor != null">
        <button v-if="cursor" type="button" :disabled="action.busy.value" @click="showPage()">{{ t('firstPage') }}</button>
        <button v-if="data?.next_cursor != null" type="button" :disabled="action.busy.value"
          @click="showPage(data.next_cursor)">{{ t('nextPage') }}</button>
      </div>
      <section v-if="selectedHeaders" aria-labelledby="queue-headers-title">
        <h3 id="queue-headers-title">{{ t('headersForId', { id: selectedHeaders.id }) }}</h3>
        <button type="button" @click="selectedHeaders = undefined">{{ t('closeHeaders') }}</button>
        <p v-if="selectedHeaders.result.truncated">{{ t('theHeaderDisplayReachedItsSizeLimit') }}</p>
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
