<script setup lang="ts">
import { t } from '../../shared/i18n'

import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import StatusPill from '../../shared/components/StatusPill.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAdminApi } from '../api'
import { useAction, useSettingsResource } from '../resource'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.waf, () => t('couldNotLoadModsecurityStatus'))
const { busy, run } = useAction()

const { track, tracking } = useManagedTerminalJob(() => data.value?.pending_job_id, t('installingModsecurity'), '/settings/modsecurity', settled)

function enable() {
  void run(async (signal) => {
    const result = await api.enableWaf(signal)
    if (!signal.aborted) track(result.job_id)
  }, t('couldNotQueueModsecurityInstallation'))
}

async function settled() {
  await refresh()
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="modsecurity-title">
    <h3 id="modsecurity-title">ModSecurity</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p><StatusPill :tone="data.enabled ? 'success' : undefined">{{ data.enabled ? t('enabled') : data.unavailable_reason ? t('unavailable') : t('disabled') }}</StatusPill></p>
        <p v-if="data.enabled">{{ t('clientsCanConfigureTheOwaspCoreRuleSetFor') }}</p>
        <p v-else-if="data.unavailable_reason">{{ data.unavailable_reason }}</p>
        <template v-else>
          <p>{{ t('installTheDistributionsNginxConnectorAndOwaspCoreRule') }}</p>
          <button type="button" class="primary" :disabled="busy || tracking" @click="enable">
            {{ tracking ? t('enabling') : t('enableModsecurity') }}
          </button>
        </template>
      </template>
    </ResourceState>
  </section>
</template>
