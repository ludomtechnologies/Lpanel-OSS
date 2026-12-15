<script setup lang="ts">
import { ref } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import { useAction } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { type ClientSchema, useClientApi } from '../api'
import MailFilters from './MailFilters.vue'

const props = defineProps<{ domain: ClientSchema['MailView'] }>()
const emit = defineEmits<{ saved: [] }>()
function spamFields(spam?: ClientSchema['MailboxSpam'] | null) {
  return {
    move_to_junk: spam?.move_to_junk ?? false,
    threshold: spam?.threshold ?? 6,
    block: spam?.block.join('\n') ?? '',
  }
}

function senderLines(value: string) {
  return value.split('\n').map((line) => line.trim()).filter(Boolean)
}

const mailboxes = ref(props.domain.mailboxes.map((item, index) => ({
  key: index, local: item.local, quota_mb: item.quota_mb, vacation: item.vacation ?? '', password: '', existing: true, spam: spamFields(item.spam),
  filters: item.filters?.map((filter) => ({ ...filter, action: { ...filter.action } })) ?? [],
})))
const forwarders = ref(props.domain.forwarders.map((item, index) => ({ ...item, key: index })))
const lists = ref((props.domain.lists ?? []).map((local, key) => ({ local, key })))
const catchAll = ref(props.domain.catch_all ?? '')
const usage = ref(new Map<string, number>())
const confirming = ref(false)
const api = useClientApi()
const toast = useToasts()
const saveAction = useAction()
const usageAction = useAction()
let nextKey = Math.max(mailboxes.value.length, forwarders.value.length, lists.value.length)

function addMailbox() {
  mailboxes.value.push({ key: nextKey++, local: '', quota_mb: 100, vacation: '', password: '', existing: false, spam: spamFields(), filters: [] })
}

function requestSave() {
  if (props.domain.mailboxes.some((item) => !mailboxes.value.some((row) => row.local === item.local))
    || (props.domain.lists ?? []).some((local) => !lists.value.some((row) => row.local === local))) {
    confirming.value = true
  } else {
    save()
  }
}

function save() {
  confirming.value = false
  void saveAction.run(async (signal) => {
    await api.saveMail(props.domain.site_id, {
      revision: props.domain.revision,
      mailboxes: mailboxes.value.map(({ local, quota_mb, vacation, password, spam, filters }) => {
        const mailbox: ClientSchema['MailboxEdit'] = {
          local, quota_mb, vacation: vacation.trim() ? vacation : null, password: password || null,
        }
        if (spam.move_to_junk || props.domain.mailboxes.some((item) => item.local === local && item.spam)) {
          mailbox.spam = { ...spam, allow: [], block: senderLines(spam.block) }
        }
        if (filters.length || props.domain.mailboxes.some((item) => item.local === local && item.filters?.length)) {
          mailbox.filters = filters
        }
        return mailbox
      }),
      forwarders: forwarders.value.map(({ local, destination }) => ({ local, destination })),
      catch_all: catchAll.value || null,
      lists: lists.value.map(({ local }) => local),
    }, signal)
    if (signal.aborted) return
    for (const item of mailboxes.value) item.password = ''
    toast.show('Mail settings queued.')
    emit('saved')
  }, 'Could not save mail settings.')
}

function loadUsage(local: string) {
  void usageAction.run(async (signal) => {
    const result = await api.mailUsage(props.domain.site_id, local, signal)
    if (!signal.aborted) usage.value.set(local, result.used_kib)
  }, 'Could not load mailbox usage.')
}
</script>

<template>
  <form class="client-surface client-form" @submit.prevent="requestSave">
    <p v-if="domain.state === 'pending'" role="status">Applying mail settings…</p>
    <p v-else-if="domain.state === 'failed'" class="error" role="alert">The last update failed. Save again to retry.</p>
    <fieldset :disabled="saveAction.busy.value || domain.state === 'pending'">
      <h3>Mailboxes</h3>
      <fieldset v-for="(item, index) in mailboxes" :key="item.key" class="client-grid">
        <legend>{{ item.existing ? `${item.local}@${domain.domain}` : 'New mailbox' }}</legend>
        <label v-if="!item.existing" class="field">Address before @{{ domain.domain }}
          <input v-model.trim="item.local" required maxlength="64" autocomplete="off">
        </label>
        <label class="field">{{ item.existing ? 'New password (optional)' : 'Password' }}
          <input v-model="item.password" type="password" :required="!item.existing" minlength="12" maxlength="128" autocomplete="new-password">
        </label>
        <label class="field">Quota (MiB)
          <input v-model.number="item.quota_mb" type="number" required min="1" max="10240">
        </label>
        <label class="field">Automatic reply
          <textarea v-model="item.vacation" maxlength="4096" rows="3" />
        </label>
        <div class="client-form">
          <label><input v-model="item.spam.move_to_junk" type="checkbox"> Move spam to Junk</label>
          <template v-if="item.spam.move_to_junk">
            <label class="field">Spam score threshold
              <input v-model.number="item.spam.threshold" type="number" required min="1" max="100">
            </label>
            <label class="field">Blocked senders
              <textarea v-model="item.spam.block" maxlength="1274" rows="2" placeholder="One email address per line, up to five" />
            </label>
          </template>
        </div>
        <MailFilters v-model="item.filters" />
        <div>
          <button v-if="item.existing && domain.state === 'applied'" type="button"
            :disabled="usageAction.busy.value" @click="loadUsage(item.local)">Check usage</button>
          <p v-if="usage.has(item.local)" role="status">{{ usage.get(item.local) }} KiB used</p>
          <button type="button" @click="mailboxes.splice(index, 1)">Remove mailbox</button>
        </div>
      </fieldset>
      <button type="button" :disabled="mailboxes.length >= 20" @click="addMailbox">Add mailbox</button>

      <h3>Forwarders</h3>
      <fieldset v-for="(item, index) in forwarders" :key="item.key" class="client-grid">
        <legend>Forwarder</legend>
        <label class="field">Address before @{{ domain.domain }}
          <input v-model.trim="item.local" required maxlength="64" autocomplete="off">
        </label>
        <label class="field">Destination
          <input v-model.trim="item.destination" type="email" required maxlength="254">
        </label>
        <button type="button" @click="forwarders.splice(index, 1)">Remove forwarder</button>
      </fieldset>
      <button type="button" :disabled="forwarders.length >= 20"
        @click="forwarders.push({ local: '', destination: '', key: nextKey++ })">Add forwarder</button>

      <label v-if="!domain.split_delivery" class="field">Catch-all destination
        <input v-model.trim="catchAll" type="email" maxlength="254">
      </label>
      <p v-else>Split delivery sends unknown recipients to {{ domain.split_delivery }}.</p>

      <h3>Mailing list addresses</h3>
      <fieldset v-for="(item, index) in lists" :key="item.key">
        <label class="field">List address before @{{ domain.domain }}
          <input v-model.trim="item.local" required maxlength="64" autocomplete="off">
        </label>
        <button type="button" @click="lists.splice(index, 1)">Remove list</button>
      </fieldset>
      <button type="button" :disabled="lists.length >= 5"
        @click="lists.push({ local: '', key: nextKey++ })">Add mailing list</button>
      <button class="primary" type="submit">Save mail settings</button>
    </fieldset>
  </form>
  <ConfirmDialog v-if="confirming" title="Remove mail addresses" message="Saving removes the selected addresses and permanently deletes their mailbox messages, list members and pending posts."
    action="Save and delete" verification="DELETE" danger @close="confirming = false" @confirm="save" />
</template>
