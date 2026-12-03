<script setup lang="ts">
import PageHeader from '../../shared/components/PageHeader.vue'
import { computed, ref, watch } from 'vue'

import { ApiError } from '../../shared/api/panel'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { useAction, useResource } from '../resource'
import QuickAppSettings from './QuickAppSettings.vue'

const api = useAdminApi()
const toast = useToasts()
const { data: settings, pending, error, refresh } = useResource(api.settings, 'Could not load settings.')
const save = useAction()
const brandName = ref('')
const logoUrl = ref('')
const signupsOpen = ref(false)
const stale = ref(false)
const update = computed<AdminSchema['SiteSettingsInput'] | null>(() => {
  const current = settings.value
  if (!current) return null
  const changes: AdminSchema['SiteSettingsInput'] = { revision: current.revision }
  if (brandName.value !== current.brand_name) changes.brand_name = brandName.value
  const logo = logoUrl.value || null
  if (logo !== current.logo_url) changes.logo_url = logo
  if (signupsOpen.value !== current.signups_open) changes.signups_open = signupsOpen.value
  return Object.keys(changes).length > 1 ? changes : null
})

watch(settings, (current) => {
  if (!current) return
  brandName.value = current.brand_name
  logoUrl.value = current.logo_url ?? ''
  signupsOpen.value = current.signups_open
})

function saveSettings() {
  const changes = update.value
  if (!changes || stale.value) return
  return save.run(async (signal) => {
    try {
      const current = await api.saveSettings(changes, signal)
      if (signal.aborted) return
      settings.value = current
      toast.show('Settings saved.')
    } catch (error) {
      if (!signal.aborted && error instanceof ApiError && error.status === 409) stale.value = true
      throw error
    }
  }, 'Could not save settings.')
}

async function reloadSettings() {
  await refresh()
  stale.value = false
}
</script>

<template>
  <section>
    <PageHeader title="Settings" description="Configure branding, signups, email, and quick apps." />
    <div class="dashboard-grid">
      <section id="branding" class="admin-surface">
        <h3>Landing site</h3>
        <ResourceState :pending="pending" :error="error" @retry="refresh">
          <form v-if="settings" method="post" @submit.prevent="saveSettings">
            <fieldset :disabled="save.busy.value || stale">
              <label class="field">Brand name
                <input v-model.trim="brandName" required maxlength="100">
              </label>
              <label class="field">Logo URL
                <input v-model.trim="logoUrl" type="url">
              </label>
              <label class="actions">
                <input v-model="signupsOpen" type="checkbox" role="switch">
                Open signups to clients
              </label>
              <div class="form-actions">
                <button class="primary" type="submit" :disabled="save.busy.value || stale || !update">
                  {{ save.busy.value ? 'Saving…' : 'Save settings' }}
                </button>
              </div>
            </fieldset>
          </form>
          <button v-if="stale && !pending" type="button" @click="reloadSettings">Reload settings</button>
        </ResourceState>
      </section>
      <section v-if="settings" id="smtp" tabindex="-1" class="admin-surface">
        <h3>SMTP sender</h3>
        <p>{{ settings.smtp_sender ?? 'No sender configured.' }}</p>
        <p>Set <code>LPANEL_SMTP_FROM</code> in <code>/etc/lpanel/lpanel.conf</code> and restart <code>lpanel-api</code> to change the sender.</p>
      </section>
      <QuickAppSettings />
    </div>
  </section>
</template>
