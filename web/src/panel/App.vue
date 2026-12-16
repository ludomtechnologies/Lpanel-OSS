<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'

import AppShell from '../shared/components/AppShell.vue'
import { useAction } from '../shared/resource'
import { terminalPending } from '../shared/terminal-jobs'
import { useToasts } from '../shared/toasts'
import { useClientApi } from './api'
import { useSessionStore } from '../shared/session'
import { actions, extraCommands, groups, resellerGroups } from './navigation'
import { provideAppInstallPassword } from './app-install-password'
import AppInstallResult from './components/AppInstallResult.vue'
import { siteRoute, siteTabs } from './site-tabs'
import './styles.css'

const api = useClientApi()
const toast = useToasts()
const cancellation = useAction()
function cancelBuild(job: string) {
  void cancellation.run(async (signal) => {
    await api.cancelRuntimeJob(job, signal)
    if (!signal.aborted) toast.show('Cancellation requested.')
  }, 'Could not cancel the app job.')
}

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
      <template #terminal-actions="{ entry }">
        <button v-if="entry.snapshot?.job?.kind === 'runtime.build' && terminalPending(entry.snapshot)" type="button"
          :disabled="cancellation.busy.value" @click="cancelBuild(entry.id)">Cancel job</button>
      </template>
      <template #terminal-details="{ entry }"><AppInstallResult :entry="entry" /></template>
    </AppShell>
  </div>
</template>
