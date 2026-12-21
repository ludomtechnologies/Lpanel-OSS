<script setup lang="ts">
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
      toast.show(`License key replaced. ${result.message}`)
    } catch (error) {
      if (!signal.aborted) refusal.value = apiErrorMessage(error, 'Could not replace the license key.')
    }
  }, 'Could not replace the license key.')
}

function checkNow() {
  return check.run(async (signal) => {
    await api.checkLicense(signal)
    if (!signal.aborted) await refresh()
  }, 'Could not check the license.')
}

function copyKey() {
  return copy.run(async (signal) => {
    const clipboard = globalThis.navigator.clipboard
    if (!clipboard) throw new Error('Clipboard unavailable.')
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
    if (!signal.aborted) toast.show('License key copied.')
  }, 'Could not copy the license key.', false)
}
</script>

<template>
  <section>
    <PageHeader title="License" description="Review this server’s license status and check for changes.">
      <button class="primary" type="button" :disabled="check.busy.value" @click="checkNow">
        {{ check.busy.value ? 'Checking…' : 'Check now' }}
      </button>
      <template #secondary>
        <button type="button" :disabled="replace.busy.value" @click="replacing = true">Replace key</button>
      </template>
    </PageHeader>
    <div class="admin-surface">
      <ResourceState :pending="pending && !license" :error="license ? '' : error" @retry="refresh">
        <template v-if="license">
          <dl class="admin-details">
            <dt id="license-key-status">License key</dt>
            <dd class="actions">
              <code v-if="license.masked_key">{{ license.masked_key }}</code>
              <span v-else>—</span>
              <button v-if="license.masked_key" type="button" :disabled="copy.busy.value" @click="copyKey">Copy key</button>
            </dd>
            <dt>Plan</dt><dd>{{ license.plan ?? '—' }}</dd>
            <dt>Status</dt>
            <dd><Badge :tone="license.state === 'active' ? 'success' : license.state === 'grace' ? 'warning' : 'danger'">{{ licenseStateLabel[license.state] }}</Badge></dd>
            <dt>Subscription ends</dt><dd>{{ license.plan && !license.expires_at ? 'No subscription expiry' : formatDate(license.expires_at ?? null) }}</dd>
            <dt>Offline cutoff (token expiry)</dt><dd>{{ formatDate(license.token_expires_at ?? null) }}</dd>
            <dt>Last check</dt><dd>{{ formatDate(license.checked_at ?? null) }}</dd>
          </dl>
          <p>{{ license.message }}</p>
          <a v-if="license.account_url" :href="license.account_url" rel="noreferrer">Manage at the account portal</a>
        </template>
      </ResourceState>
    </div>
    <AppDialog v-if="replacing" label="Replace license key" @close="!replace.busy.value && closeReplacement()">
      <h2>Replace license key</h2>
      <form class="admin-form" method="post" @submit.prevent="replaceKey">
        <label class="field">New license key
          <input v-model="newKey" type="password" autocomplete="off" required maxlength="4096" :disabled="replace.busy.value">
        </label>
        <label class="field">Current administrator password
          <input v-model="currentPassword" type="password" autocomplete="current-password" required maxlength="1024" :disabled="replace.busy.value">
        </label>
        <p v-if="refusal" role="alert">{{ refusal }}</p>
        <div class="actions">
          <button type="button" :disabled="replace.busy.value" @click="closeReplacement">Cancel</button>
          <button class="primary" type="submit" :disabled="replace.busy.value">
            {{ replace.busy.value ? 'Activating…' : 'Activate replacement key' }}
          </button>
        </div>
      </form>
    </AppDialog>
  </section>
</template>
