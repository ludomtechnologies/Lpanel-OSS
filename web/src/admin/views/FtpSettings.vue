<script setup lang="ts">
import { t } from '../../shared/i18n'

import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import StatusPill from '../../shared/components/StatusPill.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAdminApi } from '../api'
import { useAction, useSettingsResource } from '../resource'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.ftpSettings, () => t('couldNotLoadFtpsSettings'))
const { busy, run } = useAction()

const { track, tracking } = useManagedTerminalJob(() => data.value?.pending_job_id, t('configuringFtps'), '/settings/ftp', settled)

async function settled() {
  await refresh()
}

function change(enabled: boolean) {
  void run(async (signal) => {
    const result = await api.setFtpEnabled(enabled, signal)
    if (!signal.aborted) track(result.job_id, enabled ? t('enablingFtps') : t('disablingFtps'))
  }, t('couldNotQueueTheFtpsChange'))
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="ftp-heading">
    <h3 id="ftp-heading">{{ t('ftpService') }}</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <dl class="admin-details">
          <dt>{{ t('status') }}</dt><dd><StatusPill :tone="data.running ? 'success' : data.enabled ? 'warning' : undefined">{{ data.running ? t('running') : data.enabled ? t('stopped') : data.installed ? t('disabled') : t('availableToInstall') }}</StatusPill></dd>
          <dt>{{ t('host') }}</dt><dd>{{ data.host }}</dd>
          <dt>{{ t('controlPort') }}</dt><dd>{{ data.port }}</dd>
          <dt>{{ t('passiveTcpPorts') }}</dt><dd>{{ data.passive_ports }}</dd>
        </dl>
        <p>{{ t('pureFtpdUsesExplicitTlsAndTheSystemCertificate', { host: data.host }) }}</p>
        <div class="actions">
          <button v-if="!data.enabled" class="primary" type="button" :disabled="busy || tracking" @click="change(true)">
            {{ data.installed ? t('enableFtps') : t('installAndEnableFtps') }}
          </button>
          <template v-else>
            <button type="button" :disabled="busy || tracking" @click="change(true)">{{ t('restartFtps') }}</button>
            <button type="button" :disabled="busy || tracking" @click="change(false)">{{ t('disableFtps') }}</button>
          </template>
        </div>
      </template>
    </ResourceState>
  </section>
</template>
