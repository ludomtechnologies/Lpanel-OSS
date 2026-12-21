<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref } from 'vue'
import { useRoute } from 'vue-router'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useTerminalJobs } from '../../shared/terminal-jobs'
import HostedAppWizard from '../components/HostedAppWizard.vue'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{ siteId: number; active: boolean }>()
const api = useClientApi()
const toast = useToasts()
const route = useRoute()
const terminal = useTerminalJobs()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const { data, pending, error, refresh } = useResource((signal) => api.siteRuntime(props.siteId, signal), t('couldNotLoadHostedAppsAndRedis'))
const inventory = useResource(api.runtimeInventory, t('couldNotLoadAvailableRuntimes'))
const { busy, run } = useAction()
const wizard = ref(false)
const selected = ref('')
const revealed = ref(false)
const logs = ref<{ id: string; path: string; text: string }>()
const runtimes = computed(() => inventory.data.value?.runtimes.filter(({ kind }) => kind === 'node'
  ? data.value?.node_enabled : data.value?.python_enabled) ?? [])
const labels = { node: 'Node.js', python: 'Python' }
const appStates = {
  running: 'runtimeRunning', starting: 'runtimeStarting', stopped: 'runtimeStopped', failed: 'stepFailed',
} as const
const app = computed(() => data.value?.apps.find(({ id }) => id === selected.value))

function created(app: ClientSchema['AppView']) {
  wizard.value = false
  selected.value = app.id
  toast.show(app.status === 'running' ? t('appIsRunning') : t('appAdded'))
  void refresh()
}

function build(app: ClientSchema['AppView'], operation: ClientSchema['BuildRequest']['operation']) {
  void run(async (signal) => {
    const { job_id } = await api.startRuntimeJob(props.siteId, app.id, operation, signal)
    if (!signal.aborted) terminal.track(job_id, operation === 'dependencies' ? t('installingDependencies') : t('buildingApp'), route.fullPath)
  }, t('couldNotStartTheAppJob'))
}

function control(app: ClientSchema['AppView'], operation: ClientSchema['AppControl']['operation']) {
  return run(async (signal) => {
    await api.controlRuntimeApp(props.siteId, app.id, { operation }, signal)
    if (signal.aborted) return
    if (operation === 'delete') {
      if (logs.value?.id === app.id) logs.value = undefined
      if (selected.value === app.id) selected.value = ''
    }
    await refresh()
  }, t('couldNotUpdateTheApp'))
}

function removeApp(app: ClientSchema['AppView']) {
  confirmation.value = {
    title: t('removeHostedApp'),
    message: t('removeTheServiceAndRouteForPath', { path: app.path }),
    action: t('removeApp'),
    danger: true,
    run: () => { void control(app, 'delete') },
  }
}

function showLogs(app: ClientSchema['AppView']) {
  void run(async (signal) => {
    const { text } = await api.runtimeLogs(props.siteId, app.id, signal)
    if (!signal.aborted) logs.value = { id: app.id, path: app.path, text }
  }, t('couldNotLoadAppLogs'))
}

function enableRedis() {
  void run(async (signal) => {
    await api.enableSiteRedis(props.siteId, signal)
    if (!signal.aborted) {
      revealed.value = true
      await refresh()
    }
  }, t('couldNotEnableRedis'))
}

function disableRedis() {
  confirmation.value = {
    title: t('removeRedisCache'),
    verification: 'DELETE',
    message: t('redisDataAndCredentialsWillBeRemoved'),
    action: t('removeCache'),
    danger: true,
    run: () => {
      void run(async (signal) => {
        await api.disableSiteRedis(props.siteId, signal)
        if (!signal.aborted) {
          revealed.value = false
          await refresh()
        }
      }, t('couldNotRemoveTheRedisCache'))
    },
  }
}
</script>

<template>
  <section class="client-surface" aria-labelledby="runtime-title">
    <h3 id="runtime-title">{{ t('hostedApps') }}</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <div class="runtime-toolbar">
          <p v-if="!data.apps.length">{{ t('thereAreNoHostedAppsOnThis') }}</p>
          <button v-if="runtimes.length && active" class="primary" type="button" @click="wizard = true">{{ t('newApp') }}</button>
        </div>
        <p v-if="!data.node_enabled && !data.apps.some(({ kind }) => kind === 'node')">{{ t('yourHostingProviderHasntEnabledNodeJs') }}</p>
        <p v-if="inventory.error.value" role="status">{{ inventory.error.value }} <button type="button" @click="inventory.refresh">{{ t('retry') }}</button></p>
        <ul v-if="data.apps.length" class="runtime-apps">
          <li v-for="entry in data.apps" :key="entry.id">
            <button type="button" :aria-pressed="selected === entry.id" @click="selected = entry.id">{{ entry.root.split('/').at(-1) }}</button>
            <span>{{ entry.path }} · {{ labels[entry.kind] }} {{ entry.version }} · {{ t(appStates[entry.status]) }}</span>
          </li>
        </ul>
        <section v-if="app" class="runtime-detail" aria-labelledby="runtime-app-title">
          <h4 id="runtime-app-title">{{ app.root.split('/').at(-1) }}</h4>
          <p><code>{{ app.root }}</code> · {{ app.listening_mode === 'port' ? t('port2') : t('socketFd3') }}</p>
          <div v-if="active && (app.kind === 'node' ? data.node_enabled : data.python_enabled)" class="actions">
            <button type="button" :disabled="busy" @click="build(app, 'dependencies')">{{ t('installDependencies') }}</button>
            <button v-if="app.kind === 'node'" type="button" :disabled="busy" @click="build(app, 'build')">{{ t('build') }}</button>
          </div>
          <div class="actions">
            <button v-if="app.status !== 'running'" type="button" :disabled="busy || !active" @click="control(app, 'start')">{{ t('start') }}</button>
            <button v-if="app.status !== 'stopped'" type="button" :disabled="busy" @click="control(app, 'stop')">{{ t('stop') }}</button>
            <button v-if="app.status === 'running'" type="button" :disabled="busy || !active" @click="control(app, 'restart')">{{ t('restart') }}</button>
            <button type="button" :disabled="busy" @click="showLogs(app)">{{ t('logs') }}</button>
            <button class="danger" type="button" :disabled="busy" @click="removeApp(app)">{{ t('remove') }}</button>
          </div>
          <div v-if="logs?.id === app.id">
            <div class="actions"><strong>{{ t('serviceLogs') }}</strong><button type="button" @click="logs = undefined">{{ t('closeLogs') }}</button></div>
            <pre class="runtime-logs">{{ logs.text || t('noLogEntriesYet') }}</pre>
          </div>
        </section>
        <template v-if="data.redis || (data.redis_enabled && inventory.data.value?.redis_available)">
          <h3>{{ t('redisCache') }}</h3>
          <p>{{ t('sitesOnThisHostingAccountShareOne') }}</p>
        </template>
        <template v-if="data.redis">
          <p>{{ t('socket') }} <code>{{ data.redis.socket }}</code> {{ t('memorymbMib', { memoryMb: data.redis.memory_mb }) }}</p>
          <div class="actions">
            <button v-if="'password' in data.redis" type="button" @click="revealed = !revealed">{{ revealed ? t('hideCredentials') : t('showCredentials') }}</button>
            <button class="danger" type="button" :disabled="busy" @click="disableRedis">{{ t('removeCache') }}</button>
          </div>
          <dl v-if="revealed && 'password' in data.redis">
            <dt>{{ t('username') }}</dt><dd><code>{{ data.redis.username }}</code></dd>
            <dt>{{ t('password') }}</dt><dd class="runtime-secret"><code>{{ data.redis.password }}</code></dd>
          </dl>
        </template>
        <button v-else-if="data.redis_enabled && inventory.data.value?.redis_available && active" class="primary" type="button" :disabled="busy" @click="enableRedis">{{ t('enableRedis') }}</button>

      </template>
    </ResourceState>
    <HostedAppWizard v-if="wizard" :site-id="siteId" :runtimes="runtimes" @close="wizard = false" @created="created" />
    <ConfirmDialog
      v-if="confirmation" :title="confirmation.title" :message="confirmation.message"
      :action="confirmation.action" :danger="confirmation.danger" :verification="confirmation.verification" @close="closeConfirmation" @confirm="confirmAction"
    />
  </section>
</template>

<style scoped>
.runtime-toolbar, .runtime-apps li { display: flex; align-items: center; gap: .75rem; flex-wrap: wrap; }
.runtime-apps { display: grid; gap: .5rem; padding: 0; list-style: none; }
.runtime-detail { display: grid; gap: .75rem; margin-block: 1rem; padding: 1rem; border: 1px solid var(--border); border-radius: var(--radius-surface); }
.runtime-detail :is(h4, p) { margin: 0; }
.runtime-logs { max-height: 20rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
.runtime-secret { overflow-wrap: anywhere; }
</style>
