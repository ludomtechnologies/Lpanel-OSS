<script setup lang="ts">
import { t } from '../../shared/i18n'

import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAdminApi } from '../api'
import { useSettingsResource } from '../resource'
import EmailDeliverySettings from './EmailDeliverySettings.vue'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.settings, () => t('couldNotLoadSmtpSenderSettings'))
</script>

<template>
  <div class="settings-sections">
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <section v-if="data" id="smtp" tabindex="-1" class="admin-surface">
        <h3>{{ t('smtpSender') }}</h3>
        <p>{{ data.smtp_sender ?? t('noSenderConfigured') }}</p>
        <p>{{ t('set') }} <code>{{ t('lpanelSmtpFrom') }}</code> {{ t('in') }} <code>{{ t('etcLpanelLpanelConf') }}</code> {{ t('andRestart') }} <code>{{ t('lpanelApi') }}</code> {{ t('toChangeTheSender') }}</p>
      </section>
    </ResourceState>
    <EmailDeliverySettings />
  </div>
</template>
