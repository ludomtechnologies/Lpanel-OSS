<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import AppDialog from '../../shared/components/AppDialog.vue'
import { useAction } from '../../shared/resource'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{ siteId: number; runtimes: ClientSchema['RuntimeVersion'][] }>()
const emit = defineEmits<{ close: []; created: [app: ClientSchema['AppView']] }>()
const api = useClientApi()
const { busy, run } = useAction()
const nodeTemplates = [
  { id: 'express', label: 'Express', description: 'Start a simple web app or use your own Express project.' },
  { id: 'next', label: 'Next.js', description: 'Upload your project and serve it with npm run start.' },
  { id: 'nuxt', label: 'Nuxt', description: 'Upload your project and serve its generated Node.js server.' },
  { id: 'blank', label: 'Blank Node.js', description: 'Set up a Node.js app with your own entry point.' },
  { id: 'existing', label: 'Existing upload', description: 'Use project files already in your hosting account.' },
] as const
type Template = typeof nodeTemplates[number]['id']
const runtimeKey = (entry: ClientSchema['RuntimeVersion']) => `${entry.kind}-${entry.version}`
const runtimeChoice = ref(props.runtimes[0] ? runtimeKey(props.runtimes[0]) : '')
const selected = computed(() => props.runtimes.find((entry) => runtimeKey(entry) === runtimeChoice.value))
const labels = { node: 'Node.js', python: 'Python' }
const template = ref<Template>('express')
const step = ref(1)
const name = ref('')
const route = ref('/')
const args = ref('')
const env = ref('')
const starter = ref(true)
const listening = ref<ClientSchema['AppInput']['listening_mode']>('port')
const formError = ref('')
const detected = ref<ClientSchema['DetectedFramework']['framework']>('unknown')
const framework = computed(() => template.value === 'existing' ? detected.value : template.value)
const packageStart = computed(() => selected.value?.kind === 'node'
  && (framework.value === 'next' || framework.value === 'express' && !(template.value === 'express' && starter.value)))
const useStarter = computed(() => selected.value?.kind === 'node' && template.value === 'express' && starter.value)
const suggestedArgs = computed(() => selected.value?.kind === 'python' ? '["main.py"]'
  : framework.value === 'nuxt' ? '[".output/server/index.mjs"]' : '["server.js"]')
const startDescription = computed(() => selected.value?.kind === 'python' ? 'python3 main.py' : packageStart.value
  ? 'npm run start' : framework.value === 'nuxt' ? 'node .output/server/index.mjs' : 'node server.js')

watch([name, selected, template, step], ([path, runtime, recipe, currentStep], _, cleanup) => {
  detected.value = 'unknown'
  if (currentStep !== 2 || runtime?.kind !== 'node' || recipe !== 'existing' || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(path)) return
  const controller = new globalThis.AbortController()
  const timer = globalThis.setTimeout(() => {
    void api.detectRuntimeFramework(props.siteId, path, controller.signal)
      .then(({ framework }) => { if (!controller.signal.aborted) detected.value = framework })
      .catch(() => { /* Custom arguments are still available if detection fails. */ })
  }, 350)
  cleanup(() => { globalThis.clearTimeout(timer); controller.abort() })
})

function create() {
  const runtime = selected.value
  if (!runtime) return
  formError.value = ''
  let startArgs: string[]
  let variables: Record<string, string>
  try {
    const values: unknown = JSON.parse(useStarter.value || packageStart.value ? suggestedArgs.value : args.value || suggestedArgs.value)
    if (!Array.isArray(values) || !values.length || values.some((value: unknown) => typeof value !== 'string')) throw new Error()
    startArgs = values as string[]
  } catch {
    formError.value = 'Enter the start arguments as a JSON array of strings.'
    return
  }
  try {
    const values: unknown = JSON.parse(env.value || '{}')
    if (values === null || typeof values !== 'object' || Array.isArray(values) || Object.values(values).some((value: unknown) => typeof value !== 'string')) throw new Error()
    variables = values as Record<string, string>
  } catch {
    formError.value = 'Enter environment variables as a JSON object with string values.'
    return
  }
  void run(async (signal) => {
    const app = await api.createRuntimeApp(props.siteId, {
      ...runtime, path: route.value, name: name.value, args: startArgs, env: variables,
      start: useStarter.value, starter: useStarter.value, listening_mode: listening.value,
      start_command: packageStart.value ? 'package_start' : 'runtime',
    }, signal)
    if (!signal.aborted) emit('created', app)
  }, 'Could not create the app.')
}
</script>

<template>
  <AppDialog label="New app" close-button class="hosted-wizard" @close="emit('close')">
    <h2>New app</h2>
    <form v-if="step === 1" class="client-form" @submit.prevent="step = 2">
      <label class="field">Runtime
        <select v-model="runtimeChoice" required>
          <option v-for="runtime in runtimes" :key="runtimeKey(runtime)" :value="runtimeKey(runtime)">{{ labels[runtime.kind] }} {{ runtime.version }}</option>
        </select>
      </label>
      <fieldset v-if="selected?.kind === 'node'" class="template-choices">
        <legend>Choose a template</legend>
        <label v-for="item in nodeTemplates" :key="item.id" class="template-choice">
          <input v-model="template" type="radio" name="template" :value="item.id">
          <span><strong>{{ item.label }}</strong><small>{{ item.description }}</small></span>
        </label>
      </fieldset>
      <div class="actions wizard-actions"><button type="button" @click="emit('close')">Cancel</button><button class="primary" type="submit">Continue</button></div>
    </form>

    <form v-else class="client-form" @submit.prevent="create">
      <fieldset :disabled="busy" class="app-options">
        <legend>Configure your app</legend>
        <div class="form-grid">
          <label class="field">App name<input v-model.trim="name" required maxlength="64" pattern="[a-z0-9][a-z0-9_\-]{0,63}" placeholder="my-app"></label>
          <label class="field">Site path<input v-model.trim="route" required maxlength="201" placeholder="/app"></label>
        </div>
        <label v-if="selected?.kind === 'node' && template === 'express' && listening === 'port'" class="actions"><input v-model="starter" type="checkbox"> Create and start a starter project</label>
        <p v-if="useStarter">The panel writes a small hello app to <code>apps/{{ name || 'my-app' }}</code> and starts it.</p>
        <p v-else>Upload your project to <code>apps/{{ name || 'my-app' }}</code>. Install dependencies, build when needed, then start the app from Installed apps.</p>
        <p v-if="template === 'existing' && detected !== 'unknown'">Detected {{ nodeTemplates.find(({ id }) => id === detected)?.label }} from package.json.</p>

        <label class="field">Listening mode
          <select v-model="listening" @change="listening === 'socket' && (starter = false)">
            <option value="port">Port (recommended)</option>
            <option value="socket">Socket (fd 3)</option>
          </select>
          <small v-if="listening === 'port'">Your app listens on the private port in the PORT environment variable.</small>
          <small v-else>Your app must accept HTTP requests on inherited file descriptor 3.</small>
        </label>
        <div class="command-preview">
          <span>Start <code>{{ startDescription }}</code></span>
          <span v-if="selected?.kind === 'node'">Build <code>npm run build</code></span>
        </div>
        <details class="easy-advanced">
          <summary>Advanced app settings</summary>
          <label v-if="!useStarter && !packageStart" class="field">Start arguments<textarea v-model="args" rows="2" :placeholder="suggestedArgs" /></label>
          <label class="field">Environment variables<textarea v-model="env" rows="2" placeholder='{"APP_MODE": "production"}' /></label>
        </details>
        <p v-if="formError" role="alert">{{ formError }}</p>
        <div class="actions wizard-actions"><button type="button" @click="step = 1">Back</button><button class="primary" type="submit">{{ useStarter ? 'Create and start app' : 'Create app' }}</button></div>
      </fieldset>
    </form>
  </AppDialog>
</template>

<style scoped>
.hosted-wizard { width: min(39rem, calc(100% - 1.5rem)); max-height: calc(100dvh - 1.5rem); margin: auto; }
.hosted-wizard h2 { margin-block: 0 1rem; }
.template-choices, .app-options { display: grid; gap: .65rem; }
.template-choice { display: flex; align-items: center; gap: .8rem; padding: .7rem .85rem; border: 1px solid var(--border); border-radius: var(--radius-surface); }
.template-choice:has(input:checked) { border-color: var(--accent); background: var(--surface); }
.template-choice small { display: block; color: var(--muted); }
.wizard-actions { justify-content: end; margin-top: .6rem; }
.app-options p { margin: 0; }
.command-preview { display: flex; flex-wrap: wrap; gap: .5rem 1.25rem; }
</style>
