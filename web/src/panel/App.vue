<script setup lang="ts">
import { t } from '../shared/i18n'
import { computed } from 'vue'
import { useRoute } from 'vue-router'

import AppShell from '../shared/components/AppShell.vue'
import { useAction } from '../shared/resource'
import { terminalPending } from '../shared/terminal-jobs'
import { useToasts } from '../shared/toasts'
import { useClientApi } from './api'
import { useSessionStore } from '../shared/session'
import { actions, groups, resellerGroups } from './navigation'
import { provideAppInstallPassword } from './app-install-password'
import AppInstallResult from './components/AppInstallResult.vue'
import { useSiteCommandSources } from './site-settings'
import { siteTabs } from './site-tabs'
import './styles.css'

const api = useClientApi()
const toast = useToasts()
const cancellation = useAction()
function cancelBuild(job: string) {
  void cancellation.run(async (signal) => {
    await api.cancelRuntimeJob(job, signal)
    if (!signal.aborted) toast.show(t('cancellationRequested'))
  }, t('couldNotCancelTheAppJob'))
}

const { credential } = provideAppInstallPassword()
const route = useRoute()
const session = useSessionStore()
const reseller = computed(() => session.user?.role === 'reseller')
const pageLabel = computed(() => route.name === 'site-tab' ? siteTabs.find(({ id }) => id === route.params.tab)?.label : undefined)

function useCommandSources() {
  return useSiteCommandSources(api)
}
</script>

<template>
  <div class="client-panel">
    <AppShell :title="reseller ? t('ludomPanelResellerPanel') : t('ludomPanelClientPanel')" :page-label="pageLabel"
      :groups="reseller ? resellerGroups : groups" :actions="reseller ? [] : actions"
      :use-command-sources="session.user?.role === 'client' ? useCommandSources : undefined"
      :keep-terminal-id="credential?.id">
      <template #terminal-actions="{ entry }">
        <button v-if="entry.snapshot?.job?.kind === 'runtime.build' && terminalPending(entry.snapshot)" type="button"
          :disabled="cancellation.busy.value" @click="cancelBuild(entry.id)">{{ t('cancelJob') }}</button>
      </template>
      <template #terminal-details="{ entry }"><AppInstallResult :entry="entry" /></template>
    </AppShell>
  </div>
</template>
