<script setup lang="ts">
import { ref } from 'vue'

import { useAction } from '../../shared/resource'
import { useAdminApi, type AdminSchema } from '../api'

const props = defineProps<{ settings: AdminSchema['PolicyView'] }>()
const emit = defineEmits<{ saved: [] }>()
const api = useAdminApi()
const action = useAction()
const policy = ref({ ...props.settings.policy })
const blocklists = ref((policy.value.rbls ?? []).join('\n'))
const accountRate = ref<number | string>(policy.value.account_rate ?? '')

function dnsBlocklists() {
  return blocklists.value.split('\n').map((line) => line.trim()).filter(Boolean)
}

function addBlocklist(host: string) {
  const names = dnsBlocklists()
  if (!names.includes(host)) blocklists.value = [...names, host].join('\n')
}

function save() {
  submit({
    ...policy.value,
    rbls: dnsBlocklists(),
    account_rate: policy.value.enabled && accountRate.value !== '' ? Number(accountRate.value) : null,
  })
}

function submit(policy: AdminSchema['SpamPolicy']) {
  void action.run(async (signal) => {
    await api.saveSpamPolicy({ revision: props.settings.revision, policy }, signal)
    if (!signal.aborted) emit('saved')
  }, 'Could not save SMTP policy.')
}
</script>

<template>
  <form class="admin-surface admin-form" @submit.prevent="save">
    <h2>Spam and SMTP policy</h2>
    <p v-if="settings.state === 'pending'" role="status">Applying SMTP policy…</p>
    <p v-else-if="settings.state === 'failed'" class="error" role="alert">{{ settings.error ?? 'The SMTP policy could not be applied.' }}</p>
    <fieldset :disabled="action.busy.value || settings.state === 'pending'">
      <label><input v-model="policy.enabled" type="checkbox"> Enable rspamd</label>
      <p>Enabling rspamd installs the distribution package if needed. Mailboxes can use its spam score to sort incoming mail.</p>
      <div class="admin-form">
        <label><input v-model="policy.require_helo" type="checkbox"> Require valid SMTP HELO or EHLO</label>
        <label><input v-model="policy.check_sender" type="checkbox"> Check sender domain</label>
        <label><input v-model="policy.check_recipient" type="checkbox"> Check recipient domain</label>
      </div>
      <label class="field">DNS blocklists
        <textarea v-model="blocklists" maxlength="4063" rows="3" placeholder="One DNS blocklist hostname per line" />
      </label>
      <div>
        <button type="button" @click="addBlocklist('zen.spamhaus.org')">Add Spamhaus ZEN</button>
        <button type="button" @click="addBlocklist('bl.spamcop.net')">Add SpamCop</button>
      </div>
      <label v-if="policy.enabled" class="field">Incoming messages per minute per hosting account
        <input v-model.number="accountRate" type="number" min="1" max="60000" placeholder="Unlimited">
        <span>Requires Redis. All mail domains on an account share its limit.</span>
      </label>
      <button class="primary" type="submit">Save SMTP policy</button>
      <button v-if="settings.revision > 0" type="button" @click="submit({})">Reset SMTP policy</button>
    </fieldset>
  </form>
</template>
