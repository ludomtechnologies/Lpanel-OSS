<script setup lang="ts">
import { t } from '../../shared/i18n'

import { computed, ref, watch } from 'vue'

import ResourceState from '../../shared/components/PanelResourceState.vue'
import { appLabels } from '../../shared/quick-apps'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { useAction, useSettingsResource } from '../resource'
import { trackSettingsDraft } from '../settings-form'
import SettingsField from '../components/SettingsField.vue'
import SettingsSave from '../components/SettingsSave.vue'
import StatusPill from '../../shared/components/StatusPill.vue'

const api = useAdminApi()
const toast = useToasts()
const { data, pending, error, refresh } = useSettingsResource(api.appSettings, () => t('couldNotLoadAppSettings'))
const { busy, run } = useAction()
const drafts = ref<AdminSchema['AppSettings'][] | null>(null)
type SetDraft = { slug: string; plugins: string; theme: string }
const sets = ref<SetDraft[]>([])

function setDrafts(settings?: AdminSchema['AppSettings']): SetDraft[] {
  return settings?.wordpress_sets?.map(set => ({
    slug: set.slug, plugins: set.plugins?.join(', ') ?? '', theme: set.theme ?? '',
  })) ?? []
}

function restoreDrafts(settings = data.value) {
  drafts.value = settings?.map((app) => ({ ...app })) ?? null
  sets.value = setDrafts(settings?.find(app => app.app === 'wordpress'))
}
watch(data, restoreDrafts)

const baseline = ref<AdminSchema['AppSettings'][] | null>(null)
watch(data, (value) => { baseline.value = value })
const dirtyApps = computed(() => (drafts.value ?? []).filter((app) => {
  const saved = baseline.value?.find(({ app: key }) => key === app.app)
  return saved && (app.enabled !== saved.enabled
    || (app.default_version?.trim() || null) !== saved.default_version
    || (app.app === 'wordpress' && JSON.stringify(sets.value) !== JSON.stringify(setDrafts(saved))))
}))
const dirty = trackSettingsDraft(() => dirtyApps.value.length > 0)
function discard() {
  restoreDrafts(baseline.value)
}

function save() {
  return run(async (signal) => {
    for (const app of dirtyApps.value) {
      const body: AdminSchema['AppSettingsInput'] = {
        enabled: app.enabled, default_version: app.default_version?.trim() || null,
      }
      if (app.app === 'wordpress' && JSON.stringify(sets.value) !== JSON.stringify(setDrafts(app))) {
        body.wordpress_sets = sets.value.map(set => ({
          slug: set.slug, plugins: set.plugins.split(',').map(slug => slug.trim()).filter(Boolean),
          theme: set.theme || null,
        }))
      }
      const saved = await api.saveAppSettings(app.app, body, signal)
      if (signal.aborted) return
      baseline.value = baseline.value?.map(value => value.app === app.app ? saved : value) ?? [saved]
      Object.assign(app, saved)
      if (app.app === 'wordpress') sets.value = setDrafts(saved)
    }
    toast.show(t('quickAppSettingsSaved'))
  }, t('couldNotSaveAppSettings'))
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="app-settings-title">
    <h3 id="app-settings-title" tabindex="-1">{{ t('quickApps') }}</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <form class="quick-app-grid" method="post" @submit.prevent="save">
        <fieldset v-for="app in drafts" :key="app.app" :disabled="busy">
            <legend>{{ appLabels[app.app] }}</legend>
            <SettingsField :label="t('offerValueForNewInstalls', { value: appLabels[app.app] })">
              <input :id="`${app.app}-installer`" v-model="app.enabled" type="checkbox" role="switch">
              <StatusPill :tone="app.enabled ? 'success' : undefined">{{ app.enabled ? t('enabled') : t('disabled') }}</StatusPill>
            </SettingsField>
            <SettingsField :label="t('defaultVersion')">
              <input :id="`${app.app}-default-version`" v-model="app.default_version" type="text" maxlength="128" :placeholder="app.app === 'laravel' ? t('eG120') : t('chooseAtInstallTime')">
            </SettingsField>
            <template v-if="app.app === 'wordpress'">
              <fieldset v-for="(set, index) in sets" :key="index" class="form-grid">
                <legend>{{ t('wordpressExtensionSet') }}</legend>
                <label class="field">{{ t('setName') }}
                  <input v-model.trim="set.slug" required maxlength="100" pattern="[a-z0-9][a-z0-9_\-]*">
                </label>
                <label class="field">{{ t('wordpressOrgPluginSlugsUpToFiveSeparatedBy') }}
                  <input v-model.trim="set.plugins" maxlength="510">
                </label>
                <label class="field">{{ t('wordpressOrgThemeSlug') }}
                  <input v-model.trim="set.theme" maxlength="100" pattern="[a-z0-9][a-z0-9_\-]*">
                </label>
                <button type="button" @click="sets.splice(index, 1)">{{ t('removeSet') }}</button>
              </fieldset>
              <button type="button" :disabled="sets.length >= 20" @click="sets.push({ slug: '', plugins: '', theme: '' })">{{ t('addExtensionSet') }}</button>
            </template>
        </fieldset>
        <SettingsSave v-if="dirty" :busy="busy" :label="t('saveQuickAppSettings')" submit @discard="discard" />
      </form>
    </ResourceState>
  </section>
</template>
