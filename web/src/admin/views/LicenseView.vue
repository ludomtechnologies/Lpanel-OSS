<script setup lang="ts">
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
    </PageHeader>
    <div class="admin-surface">
      <ResourceState :pending="pending && !license" :error="license ? '' : error" @retry="refresh">
        <template v-if="license">
          <dl class="admin-details">
            <dt>License key</dt>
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
  </section>
</template>
