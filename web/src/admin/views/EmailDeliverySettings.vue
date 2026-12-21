<script setup lang="ts">
import { ref, watch } from 'vue'

import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { useAction, useSettingsResource } from '../resource'
import { trackSettingsDraft } from '../settings-form'
import SettingsField from '../components/SettingsField.vue'
import SettingsSave from '../components/SettingsSave.vue'
import StatusPill from '../../shared/components/StatusPill.vue'

const api = useAdminApi()
const toast = useToasts()
const { data, pending, error, refresh } = useSettingsResource(api.mailRelay, 'Could not load email delivery settings.')
const { busy, run } = useAction()
const host = ref('')
const port = ref(587)
const username = ref('')
const password = ref('')
const adopt = ref(false)
const recipient = ref('')
const delivery = ref<AdminSchema['RelayDelivery']>()

function resetRelay(config = data.value) {
  host.value = config?.host ?? ''
  port.value = config?.port ?? 587
  username.value = config?.username ?? ''
  password.value = ''
  adopt.value = false
}
watch(data, resetRelay)
const dirty = trackSettingsDraft(() => !!data.value && (host.value !== (data.value.host ?? '')
  || port.value !== (data.value.port ?? 587) || username.value !== (data.value.username ?? '')
  || password.value !== '' || adopt.value))

function saveRelay() {
  const body: AdminSchema['RelaySettings'] = {
    host: host.value,
    port: port.value,
    username: username.value,
    password: password.value || null,
    adopt_existing: adopt.value,
  }
  return run(async (signal) => {
    data.value = await api.saveMailRelay(body, signal)
    toast.show('Outbound SMTP relay saved.')
  }, 'Could not save the outbound relay.')
}

function disableRelay() {
  return run(async (signal) => {
    data.value = await api.disableMailRelay(signal)
    toast.show('Outbound SMTP relay disabled.')
  }, 'Could not disable the outbound relay.')
}

function sendTest() {
  delivery.value = undefined
  return run(async (signal) => {
    delivery.value = await api.testMailRelay({ to: recipient.value }, signal)
  }, 'Could not send the test email.')
}
</script>

<template>
  <section id="email-delivery" class="admin-surface" aria-labelledby="email-delivery-heading">
    <h3 id="email-delivery-heading">Email delivery</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p><StatusPill :tone="data.enabled ? 'success' : undefined">{{ data.enabled ? 'Enabled' : 'Disabled' }}</StatusPill></p>
        <form class="admin-form" method="post" @submit.prevent="saveRelay">
          <div>
            <SettingsField label="Relay host">
              <input id="smtp-relay-host" v-model.trim="host" required maxlength="253" :disabled="busy">
            </SettingsField>
            <SettingsField label="Port">
              <input id="smtp-relay-port" v-model.number="port" type="number" min="1" max="65535" required :disabled="busy">
            </SettingsField>
            <SettingsField label="Username">
              <input id="smtp-relay-username" v-model="username" required maxlength="512" :disabled="busy">
            </SettingsField>
            <SettingsField label="Password" :help="data.password_set ? 'Leave empty to keep the saved password.' : undefined">
              <input id="smtp-relay-password" v-model="password" type="password" autocomplete="new-password" maxlength="512" :required="!data.password_set" :disabled="busy">
            </SettingsField>
          </div>
          <label v-if="data.unmanaged_relay_detected" class="actions">
            <input v-model="adopt" type="checkbox" required :disabled="busy">
            Replace existing Postfix relay settings with these settings.
          </label>
          <SettingsSave v-if="dirty" :busy="busy" submit :label="data.enabled ? 'Save relay' : 'Enable relay'"
            :disabled="data.unmanaged_relay_detected && !adopt" @discard="resetRelay()" />
          <button v-if="data.enabled" type="button" :disabled="busy || dirty" @click="disableRelay">Disable relay</button>
        </form>
        <form class="admin-form smtp-test" method="post" @submit.prevent="sendTest">
          <h3>Test delivery</h3>
          <SettingsField label="Test recipient">
            <input id="smtp-test-recipient" v-model.trim="recipient" type="email" required maxlength="254" :disabled="busy">
          </SettingsField>
          <div class="actions">
            <button type="submit" :disabled="busy">Send test email</button>
          </div>
          <p v-if="delivery" role="status">
            {{ delivery.queue_id ? `Queue ID ${delivery.queue_id}. ` : '' }}
            Delivery {{ delivery.status }}<template v-if="delivery.dsn">. {{ delivery.dsn }}</template>
          </p>
        </form>
      </template>
    </ResourceState>
  </section>
</template>
