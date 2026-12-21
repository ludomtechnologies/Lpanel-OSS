<script setup lang="ts">
import { formatDate } from '../format'
import { t } from '../i18n'
import { onMounted, onScopeDispose, ref } from 'vue'

import { apiErrorMessage, responseData, usePanelApi } from '../api/panel'
import type { components } from '../api/schema'
import DataTable from '../components/DataTable.vue'
import PageHeader from '../components/PageHeader.vue'
import ResourceState from '../components/PanelResourceState.vue'

type Schemas = components['schemas']
type EventKind = Schemas['EventKind']
type Choice = 'default' | 'enabled' | 'disabled'
const deliveryStates = {
  queued: 'queued', sending: 'sending', sent: 'deliverySent', failed: 'failed', cancelled: 'deliveryCancelled',
} as const

const api = usePanelApi()
const admin = api.role === 'admin'
const path = admin ? '/api/admin/notifications' : '/api/client/notifications'
const logPath = admin ? '/api/admin/notifications/deliveries' : '/api/client/notifications/deliveries'
const defaultsPath = '/api/admin/notifications/defaults'
const surface = admin ? 'admin-surface' : 'client-surface'
const controller = new globalThis.AbortController()
const signal = controller.signal

const preferences = ref<Schemas['PreferencesView']>()
const defaults = ref<Schemas['Defaults']>()
const eventChoices = ref<Partial<Record<EventKind, Choice>>>({})
const defaultEvents = ref<Partial<Record<EventKind, boolean>>>({})
const email = ref<Choice>('default')
const emailDefault = ref(true)
const botToken = ref('')
const chatId = ref('')
const webhookUrl = ref('')
const webhookSecret = ref('')
const removeTelegram = ref(false)
const removeWebhook = ref(false)
const pending = ref(true)
const error = ref('')
const saving = ref(false)
const saveError = ref('')
const saved = ref('')
const defaultsError = ref('')
const defaultsSaved = ref('')
const savingDefaults = ref(false)

const deliveries = ref<Schemas['DeliveryPage']>()
const selectedPage = ref<string>()
const logPending = ref(true)
const logError = ref('')

function choice(value: boolean | null): Choice {
  return value === null ? 'default' : value ? 'enabled' : 'disabled'
}

function readPreferences(data: Schemas['PreferencesView']) {
  preferences.value = data
  email.value = choice(data.email)
  eventChoices.value = Object.fromEntries(data.events.map((event) => [event.kind, choice(event.override)]))
}

async function loadPreferences() {
  pending.value = true
  error.value = ''
  try {
    readPreferences(responseData(await api.client.GET(path, { signal })))
    if (admin) {
      defaults.value = responseData(await api.client.GET(defaultsPath, { signal }))
      emailDefault.value = defaults.value.email ?? true
      defaultEvents.value = Object.fromEntries(preferences.value?.events.map((event) => [event.kind, event.default]) ?? [])
    }
  } catch (cause) {
    error.value = apiErrorMessage(cause, t('couldNotLoadNotificationSettings'))
  } finally {
    pending.value = false
  }
}

async function loadDeliveries(before?: string) {
  logPending.value = true
  logError.value = ''
  selectedPage.value = before
  try {
    deliveries.value = responseData(await api.client.GET(logPath, { params: { query: { before } }, signal }))
  } catch (cause) {
    logError.value = apiErrorMessage(cause, t('couldNotLoadTheDeliveryLog'))
  } finally {
    logPending.value = false
  }
}

async function savePreferences() {
  saving.value = true
  saveError.value = saved.value = ''
  const body: Schemas['PreferencesEdit'] = {
    email: email.value === 'default' ? null : email.value === 'enabled',
    events: Object.fromEntries(Object.entries(eventChoices.value)
      .flatMap(([kind, value]) => value === 'default' ? [] : [[kind, value === 'enabled']])),
  }
  if (removeTelegram.value) body.telegram = null
  else if (botToken.value || chatId.value) body.telegram = { token: botToken.value, chat_id: chatId.value }
  if (removeWebhook.value) body.webhook = null
  else if (webhookUrl.value || webhookSecret.value) body.webhook = { url: webhookUrl.value, secret: webhookSecret.value }
  try {
    readPreferences(responseData(await api.client.PUT(path, { body, signal })))
    botToken.value = chatId.value = webhookUrl.value = webhookSecret.value = ''
    removeTelegram.value = removeWebhook.value = false
    saved.value = t('preferencesSaved')
  } catch (cause) {
    saveError.value = apiErrorMessage(cause, t('couldNotSavePreferencesCheckTheChannel'))
  } finally {
    saving.value = false
  }
}

async function saveDefaults() {
  savingDefaults.value = true
  defaultsError.value = defaultsSaved.value = ''
  try {
    const data = responseData(await api.client.PUT(defaultsPath, {
      body: { email: emailDefault.value, events: defaultEvents.value }, signal,
    }))
    defaults.value = data
    if (preferences.value) {
      preferences.value.email_default = data.email ?? true
      for (const event of preferences.value.events) event.default = data.events?.[event.kind] ?? event.default
    }
    defaultsSaved.value = t('defaultsSaved')
  } catch (cause) {
    defaultsError.value = apiErrorMessage(cause, t('couldNotSaveNotificationDefaults'))
  } finally {
    savingDefaults.value = false
  }
}

function dateTime(value: string) {
  return formatDate(value)
}

onMounted(() => {
  void loadPreferences()
  void loadDeliveries()
})
onScopeDispose(() => controller.abort())
</script>

<template>
  <div class="notification-settings">
    <PageHeader :title="t('notifications')" heading-id="notifications-heading" />
    <ResourceState :pending="pending" :error="error" @retry="loadPreferences">
      <form v-if="preferences" :class="surface" @submit.prevent="savePreferences">
        <h3>{{ t('myPreferences') }}</h3>
        <div class="notification-fields form-scroll-area" role="region" :aria-label="t('notificationPreferences')" tabindex="0">
          <fieldset :disabled="saving">
            <legend>{{ t('channels') }}</legend>
            <label class="field">
              {{ t('email') }}
              <select id="notification-email" v-model="email">
                <option value="default">{{ t('useDefaultValue', { value: preferences.email_default ? t('on2') : t('off2') }) }}</option>
                <option value="enabled">{{ t('on') }}</option>
                <option value="disabled">{{ t('off') }}</option>
              </select>
              <small>{{ preferences.email_address ?? t('aVerifiedEmailAddressIsNeededFor') }}</small>
            </label>
            <fieldset>
              <legend>{{ t('telegram') }}</legend>
              <p v-if="preferences.telegram_configured">{{ t('telegramIsConfiguredEnterBothFieldsTo') }}</p>
              <label class="field">
                {{ t('botToken') }}
                <input id="notification-telegram-token" v-model.trim="botToken" type="password" autocomplete="new-password" maxlength="128" :required="!!chatId && !removeTelegram" :disabled="removeTelegram">
              </label>
              <label class="field">
                {{ t('chatId') }}
                <input id="notification-telegram-chat" v-model.trim="chatId" type="text" pattern="-?[1-9][0-9]{0,18}" maxlength="20" autocomplete="off" :required="!!botToken && !removeTelegram" :disabled="removeTelegram">
              </label>
              <label v-if="preferences.telegram_configured">
                <input v-model="removeTelegram" type="checkbox"> {{ t('removeTelegramCredentials') }}
              </label>
            </fieldset>
            <fieldset>
              <legend>{{ t('webhook') }}</legend>
              <p v-if="preferences.webhook_configured">{{ t('aWebhookIsConfiguredEnterBothFields') }}</p>
              <label class="field">
                {{ t('httpsUrl') }}
                <input id="notification-webhook-url" v-model.trim="webhookUrl" type="url" autocomplete="off" maxlength="2048" :required="!!webhookSecret && !removeWebhook" :disabled="removeWebhook">
              </label>
              <label class="field">
                {{ t('signingSecret') }}
                <input id="notification-webhook-secret" v-model="webhookSecret" type="password" autocomplete="new-password" minlength="16" maxlength="256" :required="!!webhookUrl && !removeWebhook" :disabled="removeWebhook">
                <small>{{ t('useAtLeast16CharactersThe') }} <code>X-Lpanel-Signature</code> {{ t('headerContains') }} <code>sha256=</code> {{ t('followedByTheHexHmacSha256Of') }}</small>
              </label>
              <label v-if="preferences.webhook_configured">
                <input v-model="removeWebhook" type="checkbox"> {{ t('removeWebhookCredentials') }}
              </label>
            </fieldset>
          </fieldset>
          <fieldset id="notification-events" :disabled="saving">
            <legend>{{ t('events') }}</legend>
            <label v-for="event in preferences.events" :key="event.kind" class="field">
              {{ event.label }}
              <select v-model="eventChoices[event.kind]">
                <option value="default">{{ t('useDefaultValue', { value: event.default ? t('on2') : t('off2') }) }}</option>
                <option value="enabled">{{ t('on') }}</option>
                <option value="disabled">{{ t('off') }}</option>
              </select>
            </label>
          </fieldset>
        </div>
        <p v-if="saveError" class="error" role="alert">{{ saveError }}</p>
        <p v-if="saved" role="status">{{ saved }}</p>
        <div class="actions form-action-bar">
          <button class="primary" type="submit" :disabled="saving">{{ t('savePreferences') }}</button>
        </div>
      </form>
      <form v-if="admin && preferences && defaults" :class="surface" @submit.prevent="saveDefaults">
        <h3>{{ t('panelDefaults') }}</h3>
        <p>{{ t('theseSettingsApplyToUsersWhoChoose') }}</p>
        <fieldset :disabled="savingDefaults">
          <legend>{{ t('defaultDelivery') }}</legend>
          <label><input id="notification-default-email" v-model="emailDefault" type="checkbox"> {{ t('enableEmailByDefault') }}</label>
        </fieldset>
        <fieldset id="notification-default-events" :disabled="savingDefaults">
          <legend>{{ t('defaultEvents') }}</legend>
          <label v-for="event in preferences.events" :key="event.kind">
            <input v-model="defaultEvents[event.kind]" type="checkbox"> {{ event.label }}
          </label>
        </fieldset>
        <p v-if="defaultsError" class="error" role="alert">{{ defaultsError }}</p>
        <p v-if="defaultsSaved" role="status">{{ defaultsSaved }}</p>
        <button class="primary" type="submit" :disabled="savingDefaults">{{ t('saveDefaults') }}</button>
      </form>
    </ResourceState>
    <section :class="surface" aria-labelledby="notification-log">
      <h3 id="notification-log">{{ t('deliveryLog') }}</h3>
      <ResourceState :pending="logPending" :error="logError" @retry="loadDeliveries(selectedPage)">
        <template v-if="deliveries">
          <p v-if="!deliveries.items.length">{{ t('noDeliveriesOnThisPage') }}</p>
          <DataTable v-else v-slot="{ rows }" :label="t('notificationDeliveries')" :rows="deliveries.items" server-page compact>
            <thead role="rowgroup">
              <tr role="row"><th role="columnheader" scope="col">{{ t('event') }}</th><th role="columnheader" scope="col">{{ t('channel') }}</th><th role="columnheader" scope="col">{{ t('status') }}</th><th role="columnheader" scope="col">{{ t('attempts2') }}</th><th role="columnheader" scope="col">{{ t('queued') }}</th></tr>
            </thead>
            <tbody role="rowgroup">
              <tr role="row" v-for="row in rows" :key="row.id">
                <td role="cell" :data-label="t('event')">{{ row.message }}</td>
                <td role="cell" :data-label="t('channel')">{{ t(row.channel) }}</td>
                <td role="cell" :data-label="t('status')">
                  {{ t(deliveryStates[row.status]) }}
                  <small v-if="row.last_error">{{ row.last_error }}</small>
                  <small v-if="row.retry_at && row.attempts">{{ t('retryAfterDatetime', { dateTime: dateTime(row.retry_at) }) }}</small>
                </td>
                <td role="cell" :data-label="t('attempts2')">{{ row.attempts }}</td>
                <td role="cell" :data-label="t('queued')">{{ dateTime(row.created_at) }}</td>
              </tr>
            </tbody>
          </DataTable>
          <div class="actions">
            <button type="button" @click="loadDeliveries()">{{ selectedPage ? t('latestDeliveries') : t('refreshLog') }}</button>
            <button v-if="deliveries.next_before" type="button" @click="loadDeliveries(deliveries.next_before)">{{ t('olderDeliveries') }}</button>
            <button v-if="selectedPage" type="button" @click="loadDeliveries(selectedPage)">{{ t('refreshThisPage') }}</button>
          </div>
        </template>
      </ResourceState>
    </section>
  </div>
</template>

<style scoped>
.notification-settings, form, fieldset { display: grid; gap: 1rem; }
form, fieldset { justify-items: start; }
.notification-fields { display: grid; gap: 1rem; width: 100%; }
fieldset { width: 100%; min-width: 0; border: 0; margin: 0; padding: 0; }
fieldset fieldset { padding-block-start: .5rem; }
legend { font-weight: 600; margin-block-end: .5rem; }
.field { width: min(100%, 33rem); }
small { display: block; }
td { overflow-wrap: anywhere; }
</style>
