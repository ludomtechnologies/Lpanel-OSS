<script setup lang="ts">
import { t } from '../../shared/i18n'

import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import { useAdminApi } from '../api'
import { useAction, useSettingsResource } from '../resource'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.webmailSettings, () => t('couldNotLoadWebmailSettings'))
const { busy, run } = useAction()
const { track, tracking } = useManagedTerminalJob(() => data.value?.pending_job_id, t('configuringWebmail'), '/settings/webmail', refresh)

function change(enabled: boolean) {
  void run(async (signal) => {
    const result = await api.setWebmailEnabled(enabled, signal)
    if (!signal.aborted) {
      const title = enabled ? (data.value?.enabled ? t('refreshingWebmail') : t('enablingWebmail')) : t('disablingWebmail')
      track(result.job_id, title)
    }
  }, t('couldNotQueueTheWebmailChange'))
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="webmail-heading">
    <h3 id="webmail-heading">{{ t('roundcubeWebmail') }}</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <dl class="admin-details">
          <dt>{{ t('status') }}</dt>
          <dd><StatusPill :tone="data.issue ? 'warning' : data.enabled ? 'success' : undefined">{{ data.issue ? t('needsAttention') : data.enabled ? t('enabled') : data.installed ? t('disabled') : t('availableToInstall') }}</StatusPill></dd>
          <template v-if="data.host"><dt>{{ t('hostname') }}</dt><dd>{{ data.host }}</dd></template>
        </dl>
        <p v-if="data.issue" role="alert">{{ data.issue }}</p>
        <p v-if="!data.mail_hosting">{{ t('enableHostedMailBeforeSettingUpWebmail') }}</p>
        <p v-else-if="!data.enabled && data.host">{{ t('pointHostAtThisServerSoThePanelCan', { host: data.host }) }}</p>
        <p v-if="data.mail_hosting">{{ t('roundcubeUsesGeneralBrandingSettingsAndReceivesUpdatesThrough') }}</p>
        <div class="actions">
          <button v-if="!data.enabled" class="primary" type="button" :disabled="busy || tracking || !data.mail_hosting || !data.host" @click="change(true)">
            {{ data.installed ? t('enableWebmail') : t('installAndEnableWebmail') }}
          </button>
          <template v-else>
            <a v-if="data.url" class="button-link" :href="data.url" target="_blank" rel="noopener noreferrer">{{ t('openWebmail') }}</a>
            <button v-if="data.mail_hosting && data.host" type="button" :disabled="busy || tracking" @click="change(true)">{{ t('refreshConfiguration') }}</button>
            <button type="button" :disabled="busy || tracking" @click="change(false)">{{ t('disableWebmail') }}</button>
          </template>
        </div>
      </template>
    </ResourceState>
  </section>
</template>
