<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, onMounted, ref, watch } from 'vue'

import Card from '../../shared/components/PanelCard.vue'
import { useTerminalJobs } from '../../shared/terminal-jobs'
import { useAppInstallPassword } from '../app-install-password'
import { appLabels } from '../../shared/quick-apps'
import { useAction, useResource } from '../../shared/resource'
import { useSessionStore } from '../../shared/session'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{ site: ClientSchema['SiteView'] }>()
const emit = defineEmits<{ close: [] }>()
const { appCatalog, installApp } = useClientApi()
const terminal = useTerminalJobs()
const { receive, protectRequest } = useAppInstallPassword()
const session = useSessionStore()
const { busy, run } = useAction()
type App = ClientSchema['AppInstallRequest']['app']
const { data: catalog, pending, error, refresh } = useResource(appCatalog, t('couldNotLoadAvailableApps'))
const app = ref<App | null>(null)
const version = ref('')
const extensionSet = ref('')
const extensionSets = computed(() => catalog.value?.find(entry => entry.app === 'wordpress')?.wordpress_sets ?? [])
watch(catalog, (apps) => { app.value = apps?.[0]?.app ?? null })
watch(app, (recipe) => {
  extensionSet.value = ''
  version.value = catalog.value?.find((entry) => entry.app === recipe)?.default_version ?? ''
})
const subfolder = ref('/')
const path = computed(() => app.value === 'laravel' ? '/' : subfolder.value)
const username = ref('')
const email = ref(session.user?.email ?? '')
const reviewing = ref(false)
const jobId = ref('')
const title = ref<globalThis.HTMLElement | null>(null)
onMounted(() => title.value?.focus?.())
const pathPattern = String.raw`/(?:[A-Za-z0-9][A-Za-z0-9_\-]{0,63}(?:/[A-Za-z0-9][A-Za-z0-9_\-]{0,63})*)?`
const releasePart = '(?:0|[1-9][0-9]*)'
const stableVersion = String.raw`${releasePart}\.${releasePart}`
const versionPattern = computed(() => {
  if (app.value === 'laravel') return String.raw`[0-9.*xX^~<>=!\| ,\-]+`
  if (app.value === 'wordpress') return String.raw`${stableVersion}(?:\.${releasePart})?`
  return String.raw`${stableVersion}\.${releasePart}`
})

function submit() {
  if (!app.value || jobId.value || busy.value || session.signingOut) return
  if (!reviewing.value) {
    reviewing.value = true
    return
  }
  const body: ClientSchema['AppInstallRequest'] = {
    app: app.value,
    version: version.value,
    path: path.value,
    ...(app.value !== 'laravel' ? { admin_user: username.value, admin_email: email.value } : {}),
    ...(app.value === 'wordpress' && extensionSet.value ? { wordpress_set: extensionSet.value } : {}),
  }
  const label = appLabels[body.app]
  void run((signal) => protectRequest(async () => {
    const queued = await installApp(props.site.id, body, signal)
    if (signal.aborted) return
    receive(queued.job_id, queued.password, { username: username.value })
    jobId.value = queued.job_id
    terminal.track(queued.job_id, t('installingLabelOnDomain', { label, domain: props.site.domain }))
    emit('close')
  }), t('couldNotStartTheInstallationCheckThe'))
}
</script>

<template>
  <Card class="client-form" aria-labelledby="install-app-title">
    <h3 id="install-app-title" ref="title" tabindex="-1">{{ t('installAppOnDomain', { domain: site.domain }) }}</h3>

    <div v-if="!jobId && !app">
      <p v-if="pending">{{ t('loadingAvailableApps') }}</p>
      <p v-else-if="error" role="alert">{{ error }}</p>
      <p v-else>{{ t('noAppsAreAvailableToInstall') }}</p>
      <div class="actions">
        <button v-if="error" type="button" @click="refresh">{{ t('retry') }}</button>
        <button type="button" @click="emit('close')">{{ t('cancel') }}</button>
      </div>
    </div>

    <form v-else-if="!jobId && app" method="post" @submit.prevent="submit">
      <fieldset :disabled="busy || session.signingOut">
        <template v-if="!reviewing">
          <label class="field">{{ t('application') }}
            <select v-model="app">
              <option v-for="entry in catalog" :key="entry.app" :value="entry.app">{{ appLabels[entry.app] }}</option>
            </select>
          </label>
          <label class="field">{{ t('version') }}
            <input v-model.trim="version" required :maxlength="app === 'laravel' ? 128 : 32"
              :pattern="versionPattern" :placeholder="app === 'laravel' ? '^12.0' : 'major.minor.patch'">
          </label>
          <label v-if="app !== 'laravel'" class="field">{{ t('installPath') }}
            <input v-model.trim="subfolder" required maxlength="201" :pattern="pathPattern">
          </label>
          <label v-if="app === 'wordpress' && extensionSets.length" class="field">{{ t('extensionSet') }}
            <select v-model="extensionSet">
              <option value="">{{ t('none') }}</option>
              <option v-for="set in extensionSets" :key="set.slug" :value="set.slug">{{ set.slug }}</option>
            </select>
          </label>
          <p v-if="app === 'laravel'">{{ t('laravelInstallsAtTheSiteRoot') }}</p>
          <p v-else>{{ t('useForTheSiteRootOrA') }}</p>
        </template>
        <template v-else>
          <p>{{ t('valueVersionOn', { value: appLabels[app], version }) }} <strong>{{ site.domain }}{{ path }}</strong></p>
          <p v-if="app === 'wordpress' && extensionSet">{{ t('extensionSetExtensionset', { extensionSet }) }}</p>
          <template v-if="app !== 'laravel'">
            <label class="field">{{ t('administratorUsername') }}
              <input v-model.trim="username" required maxlength="60" pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{0,59}">
            </label>
            <label class="field">{{ t('administratorEmail') }}
              <input v-model.trim="email" type="email" required maxlength="254">
            </label>
            <p>{{ t('saveTheGeneratedPasswordYouCanRecover') }}</p>
          </template>
          <p v-else>{{ t('laravelStartsWithoutABuiltInAdministrator') }}</p>
          <p>{{ t('theInstallationUsesOneDatabaseSlot') }}</p>
        </template>
        <div class="actions">
          <button v-if="reviewing" type="button" @click="reviewing = false">{{ t('back') }}</button>
          <button class="primary" type="submit">{{ reviewing ? t('startInstallation') : t('continue') }}</button>
          <button type="button" @click="emit('close')">{{ t('cancel') }}</button>
        </div>
      </fieldset>
    </form>

  </Card>
</template>
