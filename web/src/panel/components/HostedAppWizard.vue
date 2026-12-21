<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref, watch } from 'vue'

import AppDialog from '../../shared/components/AppDialog.vue'
import { useAction } from '../../shared/resource'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{ siteId: number; runtimes: ClientSchema['RuntimeVersion'][] }>()
const emit = defineEmits<{ close: []; created: [app: ClientSchema['AppView']] }>()
const api = useClientApi()
const { busy, run } = useAction()
const nodeTemplates = [
  { id: 'express', label: 'Express', get description() { return t('startASimpleWebAppOrUse') } },
  { id: 'next', label: 'Next.js', get description() { return t('uploadYourProjectAndServeItWith') } },
  { id: 'nuxt', label: 'Nuxt', get description() { return t('uploadYourProjectAndServeItsGenerated') } },
  { id: 'blank', get label() { return t('blankNodeJs') }, get description() { return t('setUpANodeJsAppWith') } },
  { id: 'existing', get label() { return t('existingUpload') }, get description() { return t('useProjectFilesAlreadyInYourHosting') } },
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
    formError.value = t('enterTheStartArgumentsAsAJson')
    return
  }
  try {
    const values: unknown = JSON.parse(env.value || '{}')
    if (values === null || typeof values !== 'object' || Array.isArray(values) || Object.values(values).some((value: unknown) => typeof value !== 'string')) throw new Error()
    variables = values as Record<string, string>
  } catch {
    formError.value = t('enterEnvironmentVariablesAsAJsonObject')
    return
  }
  void run(async (signal) => {
    const app = await api.createRuntimeApp(props.siteId, {
      ...runtime, path: route.value, name: name.value, args: startArgs, env: variables,
      start: useStarter.value, starter: useStarter.value, listening_mode: listening.value,
      start_command: packageStart.value ? 'package_start' : 'runtime',
    }, signal)
    if (!signal.aborted) emit('created', app)
  }, t('couldNotCreateTheApp'))
}
</script>

<template>
  <AppDialog :label="t('newApp')" close-button class="hosted-wizard" @close="emit('close')">
    <h2>{{ t('newApp') }}</h2>
    <form v-if="step === 1" class="client-form" @submit.prevent="step = 2">
      <label class="field">{{ t('runtime') }}
        <select v-model="runtimeChoice" required>
          <option v-for="runtime in runtimes" :key="runtimeKey(runtime)" :value="runtimeKey(runtime)">{{ labels[runtime.kind] }} {{ runtime.version }}</option>
        </select>
      </label>
      <fieldset v-if="selected?.kind === 'node'" class="template-choices">
        <legend>{{ t('chooseATemplate') }}</legend>
        <label v-for="item in nodeTemplates" :key="item.id" class="template-choice">
          <input v-model="template" type="radio" name="template" :value="item.id">
          <span><strong>{{ item.label }}</strong><small>{{ item.description }}</small></span>
        </label>
      </fieldset>
      <div class="actions wizard-actions"><button type="button" @click="emit('close')">{{ t('cancel') }}</button><button class="primary" type="submit">{{ t('continue') }}</button></div>
    </form>

    <form v-else class="client-form" @submit.prevent="create">
      <fieldset :disabled="busy" class="app-options">
        <legend>{{ t('configureYourApp') }}</legend>
        <div class="form-grid">
          <label class="field">{{ t('appName') }}<input v-model.trim="name" required maxlength="64" pattern="[a-z0-9][a-z0-9_\-]{0,63}" placeholder="my-app"></label>
          <label class="field">{{ t('sitePath') }}<input v-model.trim="route" required maxlength="201" placeholder="/app"></label>
        </div>
        <label v-if="selected?.kind === 'node' && template === 'express' && listening === 'port'" class="actions"><input v-model="starter" type="checkbox"> {{ t('createAndStartAStarterProject') }}</label>
        <p v-if="useStarter">{{ t('thePanelWritesASmallHelloApp') }} <code>{{ `apps/${name || t('myApp')}` }}</code> {{ t('andStartsIt') }}</p>
        <p v-else>{{ t('uploadYourProjectTo') }} <code>{{ `apps/${name || t('myApp')}` }}</code>{{ t('installDependenciesBuildWhenNeededThenStart') }}</p>
        <p v-if="template === 'existing' && detected !== 'unknown'">{{ t('detectedLabelFromPackageJson', { label: nodeTemplates.find(({ id }) => id === detected)?.label }) }}</p>

        <label class="field">{{ t('listeningMode') }}
          <select v-model="listening" @change="listening === 'socket' && (starter = false)">
            <option value="port">{{ t('portRecommended') }}</option>
            <option value="socket">{{ t('socketFd3') }}</option>
          </select>
          <small v-if="listening === 'port'">{{ t('yourAppListensOnThePrivatePort') }}</small>
          <small v-else>{{ t('yourAppMustAcceptHttpRequestsOn') }}</small>
        </label>
        <div class="command-preview">
          <span>{{ t('start') }} <code>{{ startDescription }}</code></span>
          <span v-if="selected?.kind === 'node'">{{ t('build') }} <code>npm run build</code></span>
        </div>
        <details class="easy-advanced">
          <summary>{{ t('advancedAppSettings') }}</summary>
          <label v-if="!useStarter && !packageStart" class="field">{{ t('startArguments') }}<textarea v-model="args" rows="2" :placeholder="suggestedArgs" /></label>
          <label class="field">{{ t('environmentVariables') }}<textarea v-model="env" rows="2" placeholder="{&quot;APP_MODE&quot;: &quot;production&quot;}" /></label>
        </details>
        <p v-if="formError" role="alert">{{ formError }}</p>
        <div class="actions wizard-actions"><button type="button" @click="step = 1">{{ t('back') }}</button><button class="primary" type="submit">{{ useStarter ? t('createAndStartApp') : t('createApp') }}</button></div>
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
