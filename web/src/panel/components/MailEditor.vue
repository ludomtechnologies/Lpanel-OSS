<script setup lang="ts">
import { t } from '../../shared/i18n'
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
    toast.show(t('mailSettingsQueued'))
    emit('saved')
  }, t('couldNotSaveMailSettings'))
}

function loadUsage(local: string) {
  void usageAction.run(async (signal) => {
    const result = await api.mailUsage(props.domain.site_id, local, signal)
    if (!signal.aborted) usage.value.set(local, result.used_kib)
  }, t('couldNotLoadMailboxUsage'))
}
</script>

<template>
  <form class="client-surface client-form" @submit.prevent="requestSave">
    <p v-if="domain.state === 'pending'" role="status">{{ t('applyingMailSettings') }}</p>
    <p v-else-if="domain.state === 'failed'" class="error" role="alert">{{ t('theLastUpdateFailedSaveAgainTo') }}</p>
    <fieldset :disabled="saveAction.busy.value || domain.state === 'pending'">
      <h3>{{ t('mailboxes') }}</h3>
      <fieldset v-for="(item, index) in mailboxes" :key="item.key" class="client-grid">
        <legend>{{ item.existing ? `${item.local}@${domain.domain}` : t('newMailbox') }}</legend>
        <label v-if="!item.existing" class="field">{{ t('addressBeforeDomain', { domain: domain.domain }) }}
          <input v-model.trim="item.local" required maxlength="64" autocomplete="off">
        </label>
        <label class="field">{{ item.existing ? t('newPasswordOptional') : t('password') }}
          <input v-model="item.password" type="password" :required="!item.existing" minlength="12" maxlength="128" autocomplete="new-password">
        </label>
        <label class="field">{{ t('quotaMib') }}
          <input v-model.number="item.quota_mb" type="number" required min="1" max="10240">
        </label>
        <label class="field">{{ t('automaticReply') }}
          <textarea v-model="item.vacation" maxlength="4096" rows="3" />
        </label>
        <div class="client-form">
          <label><input v-model="item.spam.move_to_junk" type="checkbox"> {{ t('moveSpamToJunk') }}</label>
          <template v-if="item.spam.move_to_junk">
            <label class="field">{{ t('spamScoreThreshold') }}
              <input v-model.number="item.spam.threshold" type="number" required min="1" max="100">
            </label>
            <label class="field">{{ t('blockedSenders') }}
              <textarea v-model="item.spam.block" maxlength="1274" rows="2" :placeholder="t('oneEmailAddressPerLineUpTo')" />
            </label>
          </template>
        </div>
        <MailFilters v-model="item.filters" />
        <div>
          <button v-if="item.existing && domain.state === 'applied'" type="button"
            :disabled="usageAction.busy.value" @click="loadUsage(item.local)">{{ t('checkUsage') }}</button>
          <p v-if="usage.has(item.local)" role="status">{{ t('valueKibUsed', { value: usage.get(item.local) }) }}</p>
          <button type="button" @click="mailboxes.splice(index, 1)">{{ t('removeMailbox') }}</button>
        </div>
      </fieldset>
      <button type="button" :disabled="mailboxes.length >= 20" @click="addMailbox">{{ t('addMailbox') }}</button>

      <h3>{{ t('forwarders') }}</h3>
      <fieldset v-for="(item, index) in forwarders" :key="item.key" class="client-grid">
        <legend>{{ t('forwarder') }}</legend>
        <label class="field">{{ t('addressBeforeDomain', { domain: domain.domain }) }}
          <input v-model.trim="item.local" required maxlength="64" autocomplete="off">
        </label>
        <label class="field">{{ t('destination') }}
          <input v-model.trim="item.destination" type="email" required maxlength="254">
        </label>
        <button type="button" @click="forwarders.splice(index, 1)">{{ t('removeForwarder') }}</button>
      </fieldset>
      <button type="button" :disabled="forwarders.length >= 20"
        @click="forwarders.push({ local: '', destination: '', key: nextKey++ })">{{ t('addForwarder') }}</button>

      <label v-if="!domain.split_delivery" class="field">{{ t('catchAllDestination') }}
        <input v-model.trim="catchAll" type="email" maxlength="254">
      </label>
      <p v-else>{{ t('splitDeliverySendsUnknownRecipientsToSplitdelivery', { splitDelivery: domain.split_delivery }) }}</p>

      <h3>{{ t('mailingListAddresses') }}</h3>
      <fieldset v-for="(item, index) in lists" :key="item.key">
        <label class="field">{{ t('listAddressBeforeDomain', { domain: domain.domain }) }}
          <input v-model.trim="item.local" required maxlength="64" autocomplete="off">
        </label>
        <button type="button" @click="lists.splice(index, 1)">{{ t('removeList') }}</button>
      </fieldset>
      <button type="button" :disabled="lists.length >= 5"
        @click="lists.push({ local: '', key: nextKey++ })">{{ t('addMailingList') }}</button>
      <button class="primary" type="submit">{{ t('saveMailSettings') }}</button>
    </fieldset>
  </form>
  <ConfirmDialog v-if="confirming" :title="t('removeMailAddresses')" :message="t('savingRemovesTheSelectedAddressesAndPermanently')"
    :action="t('saveAndDelete')" verification="DELETE" danger @close="confirming = false" @confirm="save" />
</template>
