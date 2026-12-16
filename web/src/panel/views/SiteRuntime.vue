<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{ siteId: number; active: boolean }>()
const api = useClientApi()
const toast = useToasts()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const { data, pending, error, refresh } = useResource(async (signal) => {
  const [site, inventory] = await Promise.all([api.siteRuntime(props.siteId, signal), api.runtimeInventory(signal)])
  return { site, inventory }
}, 'Could not load hosted apps and Redis.')
const { busy, run } = useAction()
const selection = ref('')
const name = ref('')
const route = ref('/')
const command = ref('')
const variables = ref('')
const formError = ref('')
const revealed = ref(false)
const logs = ref<{ id: string; path: string; text: string }>()
const runtimes = computed(() => data.value?.inventory.runtimes ?? [])
const runtimeKey = (runtime: ClientSchema['RuntimeVersion']) => `${runtime.kind}-${runtime.version}`
const labels = { node: 'Node.js', python: 'Python' }

watch(runtimes, (installed) => {
  if (installed[0] && !installed.some((runtime) => runtimeKey(runtime) === selection.value)) {
    selection.value = runtimeKey(installed[0])
  }
})

function create() {
  formError.value = ''
  const runtime = runtimes.value.find((runtime) => runtimeKey(runtime) === selection.value)
  if (!runtime) return
  let args: string[]
  let env: Record<string, string>
  try {
    const values: unknown = JSON.parse(command.value)
    if (!Array.isArray(values) || values.length === 0 || values.some((value: unknown) => typeof value !== 'string')) {
      formError.value = 'Enter the start arguments as a JSON array of strings.'
      return
    }
    args = values as string[]
  } catch {
    formError.value = 'Enter the start arguments as a JSON array of strings.'
    return
  }
  try {
    const values: unknown = JSON.parse(variables.value || '{}')
    if (values === null || typeof values !== 'object' || Array.isArray(values) || Object.values(values).some((value) => typeof value !== 'string')) {
      formError.value = 'Enter environment variables as a JSON object with string values.'
      return
    }
    env = values as Record<string, string>
  } catch {
    formError.value = 'Enter environment variables as a JSON object with string values.'
    return
  }
  void run(async (signal) => {
    await api.createRuntimeApp(props.siteId, { ...runtime, path: route.value.trim(), name: name.value.trim(), args, env }, signal)
    if (signal.aborted) return
    command.value = ''
    variables.value = ''
    toast.show('App created.')
    await refresh()
  }, 'Could not create the app.')
}

function control(app: ClientSchema['AppView'], operation: ClientSchema['AppControl']['operation']) {
  return run(async (signal) => {
    await api.controlRuntimeApp(props.siteId, app.id, { operation }, signal)
    if (signal.aborted) return
    if (operation === 'delete' && logs.value?.id === app.id) logs.value = undefined
    await refresh()
  }, 'Could not update the app.')
}

function removeApp(app: ClientSchema['AppView']) {
  confirmation.value = {
    title: 'Remove hosted app',
    message: `Remove the service and route for ${app.path}? Files in the app directory will be kept.`,
    action: 'Remove app',
    danger: true,
    run: () => { void control(app, 'delete') },
  }
}

function showLogs(app: ClientSchema['AppView']) {
  void run(async (signal) => {
    const { text } = await api.runtimeLogs(props.siteId, app.id, signal)
    if (!signal.aborted) logs.value = { id: app.id, path: app.path, text }
  }, 'Could not load app logs.')
}

function enableRedis() {
  void run(async (signal) => {
    await api.enableSiteRedis(props.siteId, signal)
    if (!signal.aborted) {
      revealed.value = true
      await refresh()
    }
  }, 'Could not enable Redis.')
}

function disableRedis() {
  confirmation.value = {
    title: 'Remove Redis cache',
    verification: 'DELETE',
    message: 'Redis data and credentials will be removed for this hosting account and all its sites.',
    action: 'Remove cache',
    danger: true,
    run: () => {
      void run(async (signal) => {
        await api.disableSiteRedis(props.siteId, signal)
        if (!signal.aborted) {
          revealed.value = false
          await refresh()
        }
      }, 'Could not remove the Redis cache.')
    },
  }
}
</script>

<template>
  <section class="client-surface" aria-labelledby="runtime-title">
    <h3 id="runtime-title">Node.js and Python</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p v-if="!data.site.apps.length">There are no hosted apps on this site.</p>
        <ul v-else class="runtime-apps">
          <li v-for="app in data.site.apps" :key="app.id">
            <strong>{{ app.path }}</strong> · {{ labels[app.kind] }} {{ app.version }} · {{ app.status }}
            <div class="actions">
              <button v-if="app.status !== 'running'" type="button" :disabled="busy || !active" @click="control(app, 'start')">Start</button>
              <button v-if="app.status !== 'stopped'" type="button" :disabled="busy" @click="control(app, 'stop')">Stop</button>
              <button type="button" :disabled="busy || !active" @click="control(app, 'restart')">Restart</button>
              <button type="button" :disabled="busy" @click="showLogs(app)">Logs</button>
              <button class="danger" type="button" :disabled="busy" @click="removeApp(app)">Remove</button>
            </div>
          </li>
        </ul>
        <div v-if="logs">
          <div class="actions"><strong>Logs for {{ logs.path }}</strong><button type="button" @click="logs = undefined">Close logs</button></div>
          <pre class="runtime-logs">{{ logs.text || 'No log entries yet.' }}</pre>
        </div>
        <p v-if="!runtimes.length">No Node.js or Python runtimes are installed.</p>
        <form v-else-if="active" class="client-form" method="post" @submit.prevent="create">
          <fieldset :disabled="busy">
            <legend>Add hosted app</legend>
            <div class="form-grid">
              <label class="field">Runtime
                <select v-model="selection" required>
                  <option v-for="runtime in runtimes" :key="runtimeKey(runtime)" :value="runtimeKey(runtime)">{{ labels[runtime.kind] }} {{ runtime.version }}</option>
                </select>
              </label>
              <label class="field">App name<input v-model="name" required maxlength="64" pattern="[a-z0-9][a-z0-9_\-]{0,63}" placeholder="my-app"><small>Place the app in apps/{{ name || 'my-app' }} in your home directory.</small></label>
              <label class="field">Site path<input v-model="route" required maxlength="201" placeholder="/app"></label>
              <label class="field">Start arguments<textarea v-model="command" required rows="2" placeholder='["server.js"]' /></label>
              <details class="easy-advanced"><summary>Advanced app settings</summary>
                <label class="field">Environment variables<textarea v-model="variables" rows="2" placeholder='{"APP_MODE": "production"}' /></label>
              </details>
            </div>
            <p>Pass arguments to the selected interpreter as a JSON array. Your app must serve HTTP on inherited file descriptor 3.</p>
            <p v-if="formError" role="alert">{{ formError }}</p>
            <button class="primary" type="submit">Create app</button>
          </fieldset>
        </form>

        <h3>Redis cache</h3>
        <p>Sites on this hosting account share one private Redis cache.</p>
        <template v-if="data.site.redis">
          <p>Socket <code>{{ data.site.redis.socket }}</code> · {{ data.site.redis.memory_mb }} MiB</p>
          <div class="actions">
            <button v-if="'password' in data.site.redis" type="button" @click="revealed = !revealed">{{ revealed ? 'Hide credentials' : 'Show credentials' }}</button>
            <button class="danger" type="button" :disabled="busy" @click="disableRedis">Remove cache</button>
          </div>
          <dl v-if="revealed && 'password' in data.site.redis">
            <dt>Username</dt><dd><code>{{ data.site.redis.username }}</code></dd>
            <dt>Password</dt><dd class="runtime-secret"><code>{{ data.site.redis.password }}</code></dd>
          </dl>
        </template>
        <button v-else-if="data.site.redis_enabled && data.inventory.redis_available && active" class="primary" type="button" :disabled="busy" @click="enableRedis">Enable Redis</button>
        <p v-else>Redis provisioning is unavailable for this site.</p>
      </template>
    </ResourceState>
    <ConfirmDialog
      v-if="confirmation" :title="confirmation.title" :message="confirmation.message"
      :action="confirmation.action" :danger="confirmation.danger" :verification="confirmation.verification" @close="closeConfirmation" @confirm="confirmAction"
    />
  </section>
</template>

<style scoped>
.runtime-apps { display: grid; gap: 0.75rem; padding-inline-start: 1.25rem; }
.runtime-logs { max-height: 20rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
.runtime-secret { overflow-wrap: anywhere; }
</style>
