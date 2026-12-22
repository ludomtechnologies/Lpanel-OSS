<script setup lang="ts">
import { computed, inject, ref, watch } from 'vue'

import { ApiError } from '../../shared/api/panel'
import { panelBrandingKey } from '../../shared/branding'
import { defaultLocale, localeLabels, t, type Locale } from '../../shared/i18n'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { useAction, useSettingsResource } from '../resource'
import { trackSettingsDraft } from '../settings-form'
import SettingsField from '../components/SettingsField.vue'
import SettingsSave from '../components/SettingsSave.vue'
import LandingContentFields from './LandingContentFields.vue'
import { landingDraft, type LandingDraft } from './landing-settings'

const props = defineProps<{ section: 'general' | 'landing' }>()

const api = useAdminApi()
const branding = inject(panelBrandingKey, null)
const toast = useToasts()
const { data: settings, pending, error, refresh } = useSettingsResource(api.settings, () => t('couldNotLoadSettings'))
const save = useAction()
const brandName = ref('')
const logoUrl = ref('')
const brandColor = ref('#c63131')
const signupsOpen = ref(false)
const language = ref<Locale>(defaultLocale)
const landing = ref<LandingDraft>()
const stale = ref(false)
const update = computed<AdminSchema['SiteSettingsInput'] | null>(() => {
  const current = settings.value
  if (!current) return null
  const changes: AdminSchema['SiteSettingsInput'] = { revision: current.revision }
  if (props.section === 'general') {
    if (brandName.value !== current.brand_name) changes.brand_name = brandName.value
    if (brandColor.value.toLowerCase() !== current.brand_color.toLowerCase()) changes.brand_color = brandColor.value
    const logo = logoUrl.value || null
    if (logo !== current.logo_url) changes.logo_url = logo
    if (signupsOpen.value !== current.signups_open) changes.signups_open = signupsOpen.value
    if (language.value !== (current.default_locale ?? defaultLocale)) changes.default_locale = language.value
  } else {
    for (const [key, draft] of Object.entries(landing.value ?? {})) {
      const field = key as keyof LandingDraft
      const value = draft === '' ? null : draft
      if (JSON.stringify(value) !== JSON.stringify(current[field])) Object.assign(changes, { [field]: value })
    }
  }
  return Object.keys(changes).length > 1 ? changes : null
})

function restoreDraft(current = settings.value) {
  if (!current) return
  brandName.value = current.brand_name
  logoUrl.value = current.logo_url ?? ''
  brandColor.value = current.brand_color
  signupsOpen.value = current.signups_open
  language.value = current.default_locale ?? defaultLocale
  landing.value = landingDraft(current)
}
watch(settings, restoreDraft)
const dirty = trackSettingsDraft(() => !!update.value)

function saveSettings() {
  const changes = update.value
  if (!changes || stale.value) return
  return save.run(async (signal) => {
    try {
      const current = await api.saveSettings(changes, signal)
      if (signal.aborted) return
      settings.value = current
      if ('brand_name' in changes || 'logo_url' in changes || 'default_locale' in changes) void branding?.refresh()
      toast.show(t('settingsSaved'))
    } catch (error) {
      if (!signal.aborted && error instanceof ApiError && error.status === 409) stale.value = true
      throw error
    }
  }, t('couldNotSaveSettings'))
}

async function reloadSettings() {
  await refresh()
  stale.value = false
}
</script>

<template>
  <section>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <form v-if="settings && landing" class="admin-form" method="post" @submit.prevent="saveSettings">
        <fieldset class="settings-fields" :disabled="save.busy.value || stale">
          <section v-if="section === 'general'" id="branding" class="admin-surface">
            <h3>{{ t('brandingAndSignups') }}</h3>
            <SettingsField :label="t('brandName')" :help="t('shownInThePanelAndPublicStorefront')">
              <input id="brand-name" v-model.trim="brandName" required maxlength="100">
            </SettingsField>
            <SettingsField :label="t('logoUrl')" :help="t('useALogoHostedOnTheSameDomainAs')">
              <input id="logo-url" v-model.trim="logoUrl" type="url" maxlength="2083">
            </SettingsField>
            <SettingsField :label="t('webmailAccentColor')" :help="t('usedOnTheRoundcubeSignInPageAndMail')">
              <input id="webmail-accent-color" v-model="brandColor" type="color">
            </SettingsField>
            <SettingsField :label="t('clientSignups')" :help="t('letNewClientsRegisterFromThePublicLandingPage')">
              <input id="client-signups" v-model="signupsOpen" type="checkbox" role="switch" :aria-label="t('openSignupsToClients')">
            </SettingsField>
            <SettingsField :label="t('defaultLanguage')" :help="t('defaultLanguageHelp')">
              <select id="default-language" v-model="language">
                <option v-for="(label, locale) in localeLabels" :key="locale" :value="locale" :lang="locale">{{ label }}</option>
              </select>
            </SettingsField>
          </section>
          <LandingContentFields v-else v-model="landing" />
        </fieldset>
        <div v-if="stale" class="actions">
          <p role="alert">{{ t('settingsChangedInAnotherSessionReloadBeforeSaving') }}</p>
          <button type="button" :disabled="pending" @click="reloadSettings">{{ t('reloadSettings') }}</button>
        </div>
        <SettingsSave v-if="dirty" :busy="save.busy.value" :disabled="stale" :label="t('saveSettings')" submit @discard="restoreDraft()" />
      </form>
    </ResourceState>
  </section>
</template>

<style scoped>
.settings-fields {
  display: grid;
  justify-items: start;
  gap: 1rem;
  padding: 0;
  border: 0;
}

.settings-fields > section { width: 100%; }
</style>
