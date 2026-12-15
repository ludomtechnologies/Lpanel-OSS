<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'

import AppShell from '../shared/components/AppShell.vue'
import { useSessionStore } from '../shared/session'
import { actions, extraCommands, groups, resellerGroups } from './navigation'
import { provideAppInstallPassword } from './app-install-password'
import AppInstallResult from './components/AppInstallResult.vue'
import { siteRoute, siteTabs } from './site-tabs'
import './styles.css'

const { credential } = provideAppInstallPassword()
const route = useRoute()
const session = useSessionStore()
const reseller = computed(() => session.user?.role === 'reseller')
const pageLabel = computed(() => route.name === 'site-tab' ? siteTabs.find(({ id }) => id === route.params.tab)?.label : undefined)
const commands = computed(() => {
  if (reseller.value) return []
  const id = typeof route.params.id === 'string' && route.meta.nav === 'sites' ? route.params.id : null
  return id ? [
    ...siteTabs.map(({ id: tab, label, icon }) => ({ label: `${label} (current site)`, to: siteRoute(id, tab), icon })),
    ...extraCommands,
  ] : extraCommands
})
</script>

<template>
  <div class="client-panel">
    <AppShell :title="reseller ? 'LUDOM PANEL Reseller Panel' : 'LUDOM PANEL Client Panel'" :page-label="pageLabel" :groups="reseller ? resellerGroups : groups" :actions="reseller ? [] : actions" :extra-commands="commands" :keep-terminal-id="credential?.id">
      <template #terminal-details="{ entry }"><AppInstallResult :entry="entry" /></template>
    </AppShell>
  </div>
</template>
