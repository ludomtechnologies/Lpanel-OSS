<script setup lang="ts">
import { ref, watch } from 'vue'

import ResourceState from '../../shared/components/PanelResourceState.vue'
import { appLabels } from '../../shared/quick-apps'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { useAction, useSettingsResource } from '../resource'

const api = useAdminApi()
const toast = useToasts()
const { data, pending, error, refresh } = useSettingsResource(api.appSettings, 'Could not load app settings.')
const { busy, run } = useAction()
const drafts = ref<AdminSchema['AppSettings'][] | null>(null)
type SetDraft = { slug: string; plugins: string; theme: string }
const sets = ref<SetDraft[]>([])

function setDrafts(settings?: AdminSchema['AppSettings']): SetDraft[] {
  return settings?.wordpress_sets?.map(set => ({
    slug: set.slug, plugins: set.plugins?.join(', ') ?? '', theme: set.theme ?? '',
  })) ?? []
}

watch(data, (settings) => {
  drafts.value = settings?.map((app) => ({ ...app })) ?? null
  sets.value = setDrafts(settings?.find(app => app.app === 'wordpress'))
})

function save(app: AdminSchema['AppSettings']) {
  const body: AdminSchema['AppSettingsInput'] = {
    enabled: app.enabled,
    default_version: app.default_version?.trim() || null,
  }
  if (app.app === 'wordpress' && JSON.stringify(sets.value) !== JSON.stringify(setDrafts(app))) {
    body.wordpress_sets = sets.value.map(set => ({
      slug: set.slug, plugins: set.plugins.split(',').map(slug => slug.trim()).filter(Boolean),
      theme: set.theme || null,
    }))
  }
  return run(async (signal) => {
    const saved = await api.saveAppSettings(app.app, body, signal)
    if (!signal.aborted) {
      Object.assign(app, saved)
      if (app.app === 'wordpress') {
        app.wordpress_sets = saved.wordpress_sets ?? []
        sets.value = setDrafts(saved)
      }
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
            <template v-if="app.app === 'wordpress'">
              <fieldset v-for="(set, index) in sets" :key="index" class="form-grid">
                <legend>WordPress extension set</legend>
                <label class="field">Set name
                  <input v-model.trim="set.slug" required maxlength="100" pattern="[a-z0-9][a-z0-9_\-]*">
                </label>
                <label class="field">WordPress.org plugin slugs (up to five, separated by commas)
                  <input v-model.trim="set.plugins" maxlength="510">
                </label>
                <label class="field">WordPress.org theme slug
                  <input v-model.trim="set.theme" maxlength="100" pattern="[a-z0-9][a-z0-9_\-]*">
                </label>
                <button type="button" @click="sets.splice(index, 1)">Remove set</button>
              </fieldset>
              <button type="button" :disabled="sets.length >= 20" @click="sets.push({ slug: '', plugins: '', theme: '' })">Add extension set</button>
            </template>
            <div class="form-actions">
              <button class="primary" type="submit">Save {{ appLabels[app.app] }} settings</button>
            </div>
          </fieldset>
        </form>
      </div>
    </ResourceState>
  </section>
</template>
