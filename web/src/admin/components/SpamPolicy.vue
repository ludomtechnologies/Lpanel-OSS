<script setup lang="ts">
import { t } from '../../shared/i18n'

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
  }, t('couldNotSaveSmtpPolicy'))
}
</script>

<template>
  <form class="admin-surface admin-form" @submit.prevent="save">
    <h2>{{ t('spamAndSmtpPolicy') }}</h2>
    <p v-if="settings.state === 'pending'" role="status">{{ t('applyingSmtpPolicy') }}</p>
    <p v-else-if="settings.state === 'failed'" class="error" role="alert">{{ settings.error ?? t('theSmtpPolicyCouldNotBeApplied') }}</p>
    <fieldset :disabled="action.busy.value || settings.state === 'pending'">
      <label><input v-model="policy.enabled" type="checkbox"> {{ t('enableRspamd') }}</label>
      <p>{{ t('enablingRspamdInstallsTheDistributionPackageIfNeededMailboxes') }}</p>
      <div class="admin-form">
        <label><input v-model="policy.require_helo" type="checkbox"> {{ t('requireValidSmtpHeloOrEhlo') }}</label>
        <label><input v-model="policy.check_sender" type="checkbox"> {{ t('checkSenderDomain') }}</label>
        <label><input v-model="policy.check_recipient" type="checkbox"> {{ t('checkRecipientDomain') }}</label>
      </div>
      <label class="field">{{ t('dnsBlocklists') }}
        <textarea v-model="blocklists" maxlength="4063" rows="3" :placeholder="t('oneDnsBlocklistHostnamePerLine')" />
      </label>
      <div>
        <button type="button" @click="addBlocklist('zen.spamhaus.org')">{{ t('addSpamhausZen') }}</button>
        <button type="button" @click="addBlocklist('bl.spamcop.net')">{{ t('addSpamcop') }}</button>
      </div>
      <label v-if="policy.enabled" class="field">{{ t('incomingMessagesPerMinutePerHostingAccount') }}
        <input v-model.number="accountRate" type="number" min="1" max="60000" :placeholder="t('unlimited')">
        <span>{{ t('requiresRedisAllMailDomainsOnAnAccountShare') }}</span>
      </label>
      <button class="primary" type="submit">{{ t('saveSmtpPolicy') }}</button>
      <button v-if="settings.revision > 0" type="button" @click="submit({})">{{ t('resetSmtpPolicy') }}</button>
    </fieldset>
  </form>
</template>
