<script setup lang="ts">
import { computed, onMounted, onScopeDispose, provide, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'

import AppShell from '../shared/components/AppShell.vue'
import { useSessionStore } from '../shared/session'
import { attentionKey, useAttentionResources } from './attention'
import { guardFindingsKey } from '../shared/api/guard'
import { useAdminApi } from './api'
import { licenseKey, licenseStateLabel } from './license'
import { useResource } from './resource'
import { actions, groups, settingsCommands } from './navigation'
import { updateProgress } from './update'
import './styles.css'

const api = useAdminApi()
const loadUpdate = updateProgress(api.updates)
function reloadPanel() { globalThis.location.reload() }
const session = useSessionStore()
const route = useRoute()
const authenticated = computed(() => Boolean(session.user && route.name && route.name !== 'login' && !route.meta.public))
const license = useResource(
  (signal) => authenticated.value ? api.license(signal) : Promise.resolve(null),
  'Could not load the license.',
  { keepDataOnError: true },
)
provide(licenseKey, license)
const attention = useAttentionResources(() => authenticated.value)
provide(attentionKey, attention)
provide(guardFindingsKey, (hasFindings) => { attention.guardFindings.value = hasFindings })
const navGroups = computed(() => {
  const badges: Record<string, string | undefined> = {
    orders: attention.pending.value ? String(attention.pending.value) : undefined,
    jobs: attention.failed.value ? String(attention.failed.value) : undefined,
    updates: attention.updateAvailable.value ? 'New' : undefined,
    guard: attention.guardFindings.value ? '!' : undefined,
  }
  return groups.map(({ label, items }) => ({ label, items: items.map((item) => ({ ...item, badge: badges[item.name] })) }))
})
watch(authenticated, (signedIn) => {
  if (!signedIn) attention.guardFindings.value = false
  attention.refresh()
})

const { data, error, refresh } = license
const quota = useResource(
  (signal) => authenticated.value ? api.diskQuotaSummary(signal) : Promise.resolve(null),
  'Could not load disk quota alerts.',
  { keepDataOnError: true },
)
const overQuota = computed(() => quota.data.value?.over_quota_accounts ?? 0)
watch([authenticated, () => route.path], () => {
  void refresh()
  void quota.refresh()
})
let poll: ReturnType<typeof globalThis.setInterval> | undefined
onMounted(() => {
  poll = globalThis.setInterval(() => {
    if (authenticated.value && !license.pending.value) void refresh()
    if (authenticated.value && !quota.pending.value) void quota.refresh()
    if (authenticated.value) attention.refresh()
  }, 60_000)
})
onScopeDispose(() => globalThis.clearInterval(poll))
</script>

<template>
  <div class="admin">
    <AppShell title="LUDOM PANEL Admin" :groups="navGroups" :actions="actions" :extra-commands="settingsCommands" :load-update="loadUpdate">
      <template #terminal-actions="{ entry }">
        <button v-if="entry.snapshot?.reload" type="button" @click="reloadPanel">Reload panel</button>
      </template>
      <template #banner>
        <aside
          v-if="authenticated && data && data.state !== 'active'"
          :class="['admin-banner', 'license-banner', data.state]"
          role="status"
        >
          <span><strong>License {{ licenseStateLabel[data.state].toLowerCase() }}.</strong> {{ data.message }}</span>
          <div class="actions">
            <RouterLink :to="{ name: 'license' }">View license</RouterLink>
            <a v-if="data.account_url" :href="data.account_url" rel="noreferrer">Manage at the account portal</a>
          </div>
        </aside>
        <p v-if="authenticated && data && error" class="error" role="status">License status refresh failed.</p>
        <aside v-if="authenticated && overQuota" class="admin-banner quota-warning" role="status">
          <strong>{{ overQuota === 1 ? '1 account is over its disk quota.' : `${overQuota} accounts are over their disk quotas.` }}</strong>
          <RouterLink :to="{ name: 'accounts' }">View accounts</RouterLink>
        </aside>
      </template>
    </AppShell>
  </div>
</template>
