<script setup lang="ts">
import { ref, watch } from 'vue'

import ResourceState from '../../shared/components/PanelResourceState.vue'
import { appLabels } from '../../shared/quick-apps'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { useAction, useResource } from '../resource'

const api = useAdminApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.appSettings, 'Could not load app settings.')
const { busy, run } = useAction()
const drafts = ref<AdminSchema['AppSettings'][] | null>(null)
watch(data, (settings) => { drafts.value = settings?.map((app) => ({ ...app })) ?? null })

function save(app: AdminSchema['AppSettings']) {
  const body = { enabled: app.enabled, default_version: app.default_version?.trim() || null }
  return run(async (signal) => {
    const saved = await api.saveAppSettings(app.app, body, signal)
    if (!signal.aborted) {
      Object.assign(app, saved)
      toast.show(`${appLabels[app.app]} settings saved.`)
    }
  }, 'Could not save app settings.')
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="app-settings-title">
    <h3 id="app-settings-title" tabindex="-1">Quick apps</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div class="form-grid quick-app-grid">
        <form v-for="app in drafts" :key="app.app" method="post" @submit.prevent="save(app)">
          <fieldset :disabled="busy">
            <legend>{{ appLabels[app.app] }}</legend>
            <label class="actions">
              <input v-model="app.enabled" type="checkbox" role="switch">
              Offer {{ appLabels[app.app] }} for new installs
            </label>
            <label class="field">Default version
              <input v-model="app.default_version" type="text" maxlength="128" :placeholder="app.app === 'laravel' ? 'e.g. ^12.0' : 'Choose at install time'">
            </label>
            <div class="form-actions">
              <button class="primary" type="submit">Save {{ appLabels[app.app] }} settings</button>
            </div>
          </fieldset>
        </form>
      </div>
    </ResourceState>
  </section>
</template>
