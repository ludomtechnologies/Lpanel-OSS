<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'

import { usePanelApi } from '../../shared/api/panel'
import Card from '../../shared/components/PanelCard.vue'
import JobProgress from '../../shared/components/JobProgress.vue'
import { usePasswordCredential } from '../../shared/databaseCredential'
import { appLabels } from '../../shared/quick-apps'
import { useAction, useResource } from '../../shared/resource'
import { useSessionStore } from '../../shared/session'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{ site: ClientSchema['SiteView'] }>()
const emit = defineEmits<{ close: [] }>()
const { appCatalog, installApp } = useClientApi()
const { job } = usePanelApi()
const session = useSessionStore()
const { busy, run } = useAction()
const { credential, passwordProtected, copyPassword } = usePasswordCredential<
  { username: string; password: string }
>('sites', busy, 'app administrator')

type App = ClientSchema['AppInstallRequest']['app']
const { data: catalog, pending, error, refresh } = useResource(appCatalog, 'Could not load available apps.')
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
  void run(async (signal) => {
    const queued = await installApp(props.site.id, body, signal)
    if (signal.aborted) return
    if (queued.password !== null) credential.value = { username: username.value, password: queued.password }
    jobId.value = queued.job_id
  }, 'Could not start the installation. Check the version, path, and administrator details.')
}
</script>

<template>
  <Card class="client-form" aria-labelledby="install-app-title">
    <h3 id="install-app-title" ref="title" tabindex="-1">Install app on {{ site.domain }}</h3>

    <div v-if="!jobId && !app">
      <p v-if="pending">Loading available apps…</p>
      <p v-else-if="error" role="alert">{{ error }}</p>
      <p v-else>No apps are available to install.</p>
      <div class="actions">
        <button v-if="error" type="button" @click="refresh">Retry</button>
        <button type="button" @click="emit('close')">Cancel</button>
      </div>
    </div>

    <form v-else-if="!jobId && app" method="post" @submit.prevent="submit">
      <fieldset :disabled="busy || session.signingOut">
        <template v-if="!reviewing">
          <label class="field">Application
            <select v-model="app">
              <option v-for="entry in catalog" :key="entry.app" :value="entry.app">{{ appLabels[entry.app] }}</option>
            </select>
          </label>
          <label class="field">Version
            <input v-model.trim="version" required :maxlength="app === 'laravel' ? 128 : 32"
              :pattern="versionPattern" :placeholder="app === 'laravel' ? '^12.0' : 'major.minor.patch'">
          </label>
          <label v-if="app !== 'laravel'" class="field">Install path
            <input v-model.trim="subfolder" required maxlength="201" :pattern="pathPattern">
          </label>
          <label v-if="app === 'wordpress' && extensionSets.length" class="field">Extension set
            <select v-model="extensionSet">
              <option value="">None</option>
              <option v-for="set in extensionSets" :key="set.slug" :value="set.slug">{{ set.slug }}</option>
            </select>
          </label>
          <p v-if="app === 'laravel'">Laravel installs at the site root.</p>
          <p v-else>Use / for the site root or a subfolder such as /blog.</p>
        </template>
        <template v-else>
          <p>{{ appLabels[app] }} {{ version }} on <strong>{{ site.domain }}{{ path }}</strong></p>
          <p v-if="app === 'wordpress' && extensionSet">Extension set {{ extensionSet }}</p>
          <template v-if="app !== 'laravel'">
            <label class="field">Administrator username
              <input v-model.trim="username" required maxlength="60" pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{0,59}">
            </label>
            <label class="field">Administrator email
              <input v-model.trim="email" type="email" required maxlength="254">
            </label>
            <p>Save the generated password. You can recover it once from the installation job for a short time.</p>
          </template>
          <p v-else>Laravel starts without a built-in administrator login.</p>
          <p>The installation uses one database slot.</p>
        </template>
        <div class="actions">
          <button v-if="reviewing" type="button" @click="reviewing = false">Back</button>
          <button class="primary" type="submit">{{ reviewing ? 'Start installation' : 'Continue' }}</button>
          <button type="button" @click="emit('close')">Cancel</button>
        </div>
      </fieldset>
    </form>

    <template v-else>
      <div v-if="credential">
        <p>Save the password for <strong>{{ credential.username }}</strong> before selecting Done.</p>
        <label class="field">Generated administrator password
          <input :value="credential.password" readonly autocomplete="off" spellcheck="false">
        </label>
        <div class="actions">
          <button type="button" @click="copyPassword">Copy password</button>
          <button type="button" @click="credential = null">Done</button>
        </div>
      </div>
      <JobProgress :job-id="jobId" :load-job="job" />
      <div v-if="!passwordProtected" class="actions">
        <RouterLink :to="{ name: 'job', params: { id: jobId } }">Open job details</RouterLink>
        <button type="button" @click="emit('close')">Close</button>
      </div>
    </template>
  </Card>
</template>
