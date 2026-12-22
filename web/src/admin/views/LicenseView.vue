<script setup lang="ts">
import { t } from '../../shared/i18n'

import { ref } from 'vue'

import { apiErrorMessage } from '../../shared/api/panel'
import AppDialog from '../../shared/components/AppDialog.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import Badge from '../../shared/components/StatusPill.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useToasts } from '../../shared/toasts'
import { useAdminApi } from '../api'
import { licenseStateLabel, useLicense } from '../license'
import { formatDate, useAction } from '../resource'

const api = useAdminApi()
const toast = useToasts()
const { data: license, pending, error, refresh } = useLicense()
const check = useAction()
const copy = useAction()
const replace = useAction()
const replacing = ref(false)
const newKey = ref('')
const currentPassword = ref('')
const refusal = ref('')

function closeReplacement() {
  replacing.value = false
  newKey.value = ''
  currentPassword.value = ''
  refusal.value = ''
}

function replaceKey() {
  const body = { key: newKey.value, current_password: currentPassword.value }
  currentPassword.value = ''
  newKey.value = ''
  refusal.value = ''
  return replace.run(async (signal) => {
    try {
      const result = await api.replaceLicenseKey(body, signal)
      if (signal.aborted) return
      license.value = result
      closeReplacement()
      toast.show(t('licenseKeyReplacedMessage', { message: result.message }))
    } catch (error) {
      if (!signal.aborted) refusal.value = apiErrorMessage(error, t('couldNotReplaceTheLicenseKey'))
    }
  }, t('couldNotReplaceTheLicenseKey'))
}

function checkNow() {
  return check.run(async (signal) => {
    await api.checkLicense(signal)
    if (!signal.aborted) await refresh()
  }, t('couldNotCheckTheLicense'))
}

function copyKey() {
  return copy.run(async (signal) => {
    const clipboard = globalThis.navigator.clipboard
    if (!clipboard) throw new Error(t('clipboardUnavailable'))
    const key = api.copyLicenseKey(signal).then((result) => result.key)
    if (clipboard.write && typeof globalThis.ClipboardItem === 'function') {
      // Start the clipboard write during the click, before the key request returns.
      const content = key.then((text) => new globalThis.Blob([text], { type: 'text/plain' }))
      const item = new globalThis.ClipboardItem({ 'text/plain': content })
      await Promise.all([content, clipboard.write([item])])
    } else {
      const text = await key
      if (signal.aborted) return
      await clipboard.writeText(text)
    }
    if (!signal.aborted) toast.show(t('licenseKeyCopied'))
  }, t('couldNotCopyTheLicenseKey'), false)
}
</script>

<template>
  <section>
    <PageHeader :title="t('license')" :description="t('reviewThisServersLicenseStatusAndCheckForChanges')">
      <button class="primary" type="button" :disabled="check.busy.value" @click="checkNow">
        {{ check.busy.value ? t('checking') : t('checkNow') }}
      </button>
      <template #secondary>
        <button type="button" :disabled="replace.busy.value" @click="replacing = true">{{ t('replaceKey') }}</button>
      </template>
    </PageHeader>
    <div class="admin-surface">
      <ResourceState :pending="pending && !license" :error="license ? '' : error" @retry="refresh">
        <template v-if="license">
          <dl class="admin-details">
            <dt id="license-key-status">{{ t('licenseKey') }}</dt>
            <dd class="actions">
              <code v-if="license.masked_key">{{ license.masked_key }}</code>
              <span v-else>—</span>
              <button v-if="license.masked_key" type="button" :disabled="copy.busy.value" @click="copyKey">{{ t('copyKey') }}</button>
            </dd>
            <dt>{{ t('plan') }}</dt><dd>{{ license.plan ?? '—' }}</dd>
            <dt>{{ t('status') }}</dt>
            <dd><Badge :tone="license.state === 'active' ? 'success' : license.state === 'grace' ? 'warning' : 'danger'">{{ licenseStateLabel[license.state] }}</Badge></dd>
            <dt>{{ t('subscriptionEnds') }}</dt><dd>{{ license.plan && !license.expires_at ? t('noSubscriptionExpiry') : formatDate(license.expires_at ?? null) }}</dd>
            <dt>{{ t('offlineCutoffTokenExpiry') }}</dt><dd>{{ formatDate(license.token_expires_at ?? null) }}</dd>
            <dt>{{ t('lastCheck') }}</dt><dd>{{ formatDate(license.checked_at ?? null) }}</dd>
          </dl>
          <p>{{ license.message }}</p>
          <a v-if="license.account_url" :href="license.account_url" rel="noreferrer">{{ t('manageAtTheAccountPortal') }}</a>
        </template>
      </ResourceState>
    </div>
    <AppDialog v-if="replacing" :label="t('replaceLicenseKey')" @close="!replace.busy.value && closeReplacement()">
      <h2>{{ t('replaceLicenseKey') }}</h2>
      <form class="admin-form" method="post" @submit.prevent="replaceKey">
        <label class="field">{{ t('newLicenseKey') }}
          <input v-model="newKey" type="password" autocomplete="off" required maxlength="4096" :disabled="replace.busy.value">
        </label>
        <label class="field">{{ t('currentAdministratorPassword') }}
          <input v-model="currentPassword" type="password" autocomplete="current-password" required maxlength="1024" :disabled="replace.busy.value">
        </label>
        <p v-if="refusal" role="alert">{{ refusal }}</p>
        <div class="actions">
          <button type="button" :disabled="replace.busy.value" @click="closeReplacement">{{ t('cancel') }}</button>
          <button class="primary" type="submit" :disabled="replace.busy.value">
            {{ replace.busy.value ? t('activating') : t('activateReplacementKey') }}
          </button>
        </div>
      </form>
    </AppDialog>
  </section>
</template>
