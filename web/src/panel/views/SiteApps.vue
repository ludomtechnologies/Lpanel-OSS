<script setup lang="ts">
import { ref } from 'vue'

import { usePanelApi } from '../../shared/api/panel'
import JobProgress from '../../shared/components/JobProgress.vue'
import ResourceState from '../../shared/components/ResourceState.vue'
import { appLabels } from '../../shared/quick-apps'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{ site: ClientSchema['SiteView']; active: boolean }>()
const api = useClientApi()
const { job } = usePanelApi()
const { data, pending, error, refresh } = useResource(
  (signal) => api.installedApps(props.site.id, signal), 'Could not load installed apps.',
)
const { busy, run } = useAction()
const jobId = ref('')
const updating = ref(false)
const loginFallback = ref<{ url: string; note: string }>()

function update(app: ClientSchema['InstalledApp']) {
  if (!props.active || updating.value) return
  return run(async (signal) => {
    const queued = await api.updateApp(props.site.id, app.path, signal)
    if (signal.aborted) return
    updating.value = true
    jobId.value = queued.id
  }, 'Could not queue the app update.')
}

function updated() {
  updating.value = false
  void refresh()
}

function login(app: ClientSchema['InstalledApp']) {
  if (!props.active || !props.site.ssl_enabled) return
  return run(async (signal) => {
    loginFallback.value = undefined
    const { url, note } = await api.appLogin(props.site.id, app.path, signal)
    if (signal.aborted) return
    const target = new globalThis.URL(url)
    if (target.host !== props.site.domain || target.username || target.password || target.protocol !== 'https:') {
      throw new Error('Invalid app login URL.')
    }
    if (note) {
      loginFallback.value = { url: target.href, note }
      return
    }
    globalThis.location.assign(target.href)
  }, 'Could not open the app login.')
}
</script>

<template>
  <div class="client-heading">
    <p v-if="!active">This account is inactive.</p>
    <p v-else-if="data?.length && !site.ssl_enabled">Issue SSL first to open app login for this site.</p>
    <button type="button" :disabled="pending || busy" @click="refresh">Refresh apps</button>
  </div>
  <ResourceState :pending="pending" :error="error" @retry="refresh">
    <div v-if="data?.length" class="client-table">
      <table aria-label="Installed apps">
        <thead><tr><th scope="col">App</th><th scope="col">Path</th><th scope="col">Version</th><th scope="col">Actions</th></tr></thead>
        <tbody>
          <tr v-for="app in data" :key="app.path">
            <th scope="row">{{ appLabels[app.app] }}</th>
            <td>{{ app.path }}</td>
            <td>{{ app.version ?? 'Unknown' }}</td>
            <td><div class="actions">
              <button type="button" :disabled="busy || updating || !active" @click="update(app)">Update</button>
              <button type="button" :disabled="busy || !active || !site.ssl_enabled" @click="login(app)">Log in as admin</button>
            </div></td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="client-surface">This site has no installed apps.</p>
  </ResourceState>
  <p v-if="loginFallback" role="status">
    {{ loginFallback.note }} <a :href="loginFallback.url">Open site</a>
  </p>
  <JobProgress v-if="jobId" :key="jobId" :job-id="jobId" :load-job="job" @settled="updated" />
</template>
