<script setup lang="ts">
import { formatNumber } from '../shared/format'
import { t } from '../shared/i18n'

import { Activity } from '@lucide/vue'
import { computed, onMounted, onScopeDispose, provide, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'

import AppShell from '../shared/components/AppShell.vue'
import type { CommandSources } from '../shared/command-search'
import { useSessionStore } from '../shared/session'
import { attentionKey, useAttentionResources } from './attention'
import { guardFindingsKey } from '../shared/api/guard'
import { useAdminApi } from './api'
import { licenseKey } from './license'
import { useResource } from './resource'
import { actions, groups } from './navigation'
import { adminSiteErrorLogs } from './routes'
import { updateProgress } from './update'
import './styles.css'

const api = useAdminApi()
const loadUpdate = updateProgress(api.updates)
function reloadPanel() { globalThis.location.reload() }
const session = useSessionStore()
const route = useRoute()
const authenticated = computed(() => Boolean(session.user && route.name && route.name !== 'login' && !route.meta.public))

function useCommandSources(): CommandSources {
  const sites = useResource(api.sites, () => t('couldNotLoadSites'), { timeoutMs: 5000 })
  const dns = useResource(api.dnsStatus, () => t('couldNotLoadAuthoritativeDnsSettings'), { timeoutMs: 5000 })
  return {
    commands: computed(() => sites.data.value?.filter(({ id, pending_action }) => Number.isSafeInteger(id) && id > 0
      && pending_action !== 'create' && pending_action !== 'delete').map(({ id, domain }) => ({
      label: adminSiteErrorLogs.meta.label, keywords: adminSiteErrorLogs.meta.keywords,
      to: { name: adminSiteErrorLogs.name, params: { id } }, icon: Activity, context: domain, site: true,
    })) ?? []),
    features: computed(() => dns.data.value?.enabled === true ? ['dns'] : []),
    pending: computed(() => sites.pending.value || dns.pending.value),
    error: sites.error,
  }
}

const license = useResource(
  (signal) => authenticated.value ? api.license(signal) : Promise.resolve(null),
  () => t('couldNotLoadTheLicense'),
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
    updates: attention.updateAvailable.value ? t('new2') : undefined,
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
  () => t('couldNotLoadDiskQuotaAlerts'),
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
    <AppShell :title="t('ludomPanelAdmin')" :groups="navGroups" :actions="actions" :load-update="loadUpdate"
      :use-command-sources="session.user?.role === 'admin' ? useCommandSources : undefined">
      <template #terminal-actions="{ entry }">
        <button v-if="entry.snapshot?.reload" type="button" @click="reloadPanel">{{ t('reloadPanel') }}</button>
      </template>
      <template #banner>
        <aside
          v-if="authenticated && data && data.state !== 'active'"
          :class="['admin-banner', 'license-banner', data.state]"
          role="status"
        >
          <span><strong>{{ data.state === 'grace' ? t('licenseInGrace') : t('licenseRestricted') }}</strong> {{ data.message }}</span>
          <div class="actions">
            <RouterLink :to="{ name: 'license' }">{{ t('viewLicense') }}</RouterLink>
            <a v-if="data.account_url" :href="data.account_url" rel="noreferrer">{{ t('manageAtTheAccountPortal') }}</a>
          </div>
        </aside>
        <p v-if="authenticated && data && error" class="error" role="status">{{ t('licenseStatusRefreshFailed') }}</p>
        <aside v-if="authenticated && overQuota" class="admin-banner quota-warning" role="status">
          <strong>{{ t('accountsOverDiskQuota', { count: formatNumber(overQuota) }, overQuota) }}</strong>
          <RouterLink :to="{ name: 'accounts' }">{{ t('viewAccounts') }}</RouterLink>
        </aside>
      </template>
    </AppShell>
  </div>
</template>
