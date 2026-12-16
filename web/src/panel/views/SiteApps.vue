<script setup lang="ts">
import DataTable from '../../shared/components/DataTable.vue'
import RowActions from '../../shared/components/RowActions.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, ref, watch } from 'vue'

import { terminalPending, useTerminalJobs } from '../../shared/terminal-jobs'
import { installTarget } from '../../shared/terminal-lines'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { appLabels } from '../../shared/quick-apps'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi, type ClientSchema } from '../api'
import WordPressManager from '../components/WordPressManager.vue'

const props = defineProps<{ site: ClientSchema['SiteView']; active: boolean }>()
const api = useClientApi()
const terminal = useTerminalJobs()
const { data, pending, error, refresh } = useResource(
  (signal) => api.installedApps(props.site.id, signal), 'Could not load installed apps.',
)
const { busy, run } = useAction()
const jobId = ref('')
const updating = computed(() => Boolean(jobId.value) && !terminal.entries.get(`job:${jobId.value}`)?.unavailable
  && terminalPending(terminal.entries.get(`job:${jobId.value}`)?.snapshot))
const loginFallback = ref<{ url: string; note: string }>()
const wordpressId = ref('')
const wordpressApp = computed(() => data.value?.find(app => app.installation_id === wordpressId.value))

function update(app: ClientSchema['InstalledApp']) {
  if (!props.active || updating.value) return
  return run(async (signal) => {
    const queued = await api.updateApp(props.site.id, app.path, signal)
    if (signal.aborted) return
    jobId.value = queued.id
    terminal.track(queued.id, `Updating ${appLabels[app.app]} on ${props.site.domain}`)
  }, 'Could not queue the app update.')
}

watch(updating, (pending) => { if (!pending) void refresh() })
const completedInstall = computed(() => [...terminal.entries.values()].reverse().find(({ snapshot }) =>
  snapshot?.status === 'ok' && installTarget(snapshot.job)?.site_id === props.site.id)?.id)
watch(completedInstall, (id) => { if (id) void refresh() })

function login(app: ClientSchema['InstalledApp']) {
  if (!props.active || !props.site.ssl_enabled) return
  return run(async (signal) => {
    loginFallback.value = undefined
    const selection = app.installation_id
      ? { installation_id: app.installation_id }
      : { path: app.path }
    const { url, note } = await api.appLogin(props.site.id, selection, signal)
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
    <DataTable v-if="data?.length" label="Installed quick apps">
      <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">App</th><th role="columnheader" scope="col">Path</th><th role="columnheader" scope="col">Version</th><th role="columnheader" scope="col">Actions</th></tr></thead>
      <tbody role="rowgroup">
        <tr role="row" v-for="app in data" :key="app.path">
          <th role="rowheader" scope="row">{{ appLabels[app.app] }}</th>
          <td class="mono" role="cell" data-label="Path">{{ app.path }}</td>
          <td role="cell" data-label="Version">{{ app.version ?? 'Unknown' }}</td>
          <td role="cell" data-label="Actions"><RowActions :label="`Actions for ${appLabels[app.app]}`">
            <button v-if="app.installation_id" type="button" :disabled="busy || !active" @click="wordpressId = app.installation_id">Manage WordPress</button>
            <button v-if="app.app !== 'wordpress'" type="button" :disabled="busy || updating || !active" @click="update(app)">Update</button>
            <button type="button" :disabled="busy || !active || !site.ssl_enabled" @click="login(app)">Log in as admin</button>
          </RowActions></td>
        </tr>
      </tbody>
    </DataTable>
    <EmptyState v-else title="This site has no installed quick apps." />
  </ResourceState>
  <p v-if="loginFallback" role="status">
    {{ loginFallback.note }} <a :href="loginFallback.url">Open site</a>
  </p>
  <WordPressManager
    v-if="active && wordpressApp"
    :key="wordpressId" :site-id="site.id" :path="wordpressApp.path" :installation-id="wordpressId"
    :account-id="site.account_id" :domain="site.domain" :staging-for="wordpressApp.staging_for"
    @close="wordpressId = ''" @settled="refresh"
  />
</template>
