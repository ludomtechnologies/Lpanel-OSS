<script setup lang="ts">
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAdminApi } from '../api'
import { useSettingsResource } from '../resource'
import EmailDeliverySettings from './EmailDeliverySettings.vue'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.settings, 'Could not load SMTP sender settings.')
</script>

<template>
  <div class="settings-sections">
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <section v-if="data" id="smtp" tabindex="-1" class="admin-surface">
        <h3>SMTP sender</h3>
        <p>{{ data.smtp_sender ?? 'No sender configured.' }}</p>
        <p>Set <code>LPANEL_SMTP_FROM</code> in <code>/etc/lpanel/lpanel.conf</code> and restart <code>lpanel-api</code> to change the sender.</p>
      </section>
    </ResourceState>
    <EmailDeliverySettings />
  </div>
</template>
