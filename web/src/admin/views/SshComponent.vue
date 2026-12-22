<script setup lang="ts">
import { t } from '../../shared/i18n'

import StatusPill from '../../shared/components/StatusPill.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import { useAdminApi } from '../api'
import { useAction, useSettingsResource } from '../resource'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.sshComponent, () => t('couldNotLoadJailedSshStatus'))
const { busy, run } = useAction()

const { track, tracking } = useManagedTerminalJob(() => data.value?.pending_job_id, t('installingJailedSsh'), '/settings/ssh', settled)

function enable() {
  void run(async (signal) => {
    const result = await api.enableSshComponent(signal)
    if (!signal.aborted) track(result.job_id)
  }, t('couldNotQueueJailedSshActivation'))
}

async function settled() {
  await refresh()
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="jailed-ssh-heading">
    <h3 id="jailed-ssh-heading">{{ t('jailedSsh') }}</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p><StatusPill :tone="data.enabled ? 'success' : undefined">{{ data.enabled ? t('enabled') : data.recovery_pending ? t('recoveryPending') : data.available ? t('disabled') : t('unavailable') }}</StatusPill></p>
        <p v-if="data.enabled">{{ t('listeningOnTcpPort2222EnableSshOnThe') }}</p>
        <p v-else-if="!data.available">{{ t('thePanelHostNeedsOpensshAndAnEd25519Host') }}</p>
        <template v-else>
          <p v-if="data.recovery_pending">{{ t('activationWasInterruptedRetryToRestoreThePreviousState') }}</p>
          <p v-else>{{ t('enableTheListenerAndInstallTheDistributionsStaticBusybox') }}</p>
          <button type="button" class="primary" :disabled="busy || tracking" @click="enable">
            {{ tracking ? t('enabling') : t('enableJailedSsh') }}
          </button>
        </template>
      </template>
    </ResourceState>
  </section>
</template>
