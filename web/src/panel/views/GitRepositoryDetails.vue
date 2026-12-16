<script setup lang="ts">
import { ref } from 'vue'

import { useAction } from '../../shared/resource'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{
  siteId: number
  active: boolean
  repository: ClientSchema['GitRepositoryView']
}>()
const emit = defineEmits<{ changed: [] }>()
const api = useClientApi()
const { busy, run } = useAction()
const keyLabel = ref('')
const canPush = ref(false)
const canDeploy = ref(false)
const createdKey = ref<ClientSchema['GitKeyCreated']>()
const confirmRetire = ref(false)

function toggle(setting: keyof ClientSchema['GitSettings'], event: globalThis.Event) {
  const field = event.currentTarget as globalThis.HTMLInputElement
  const checked = field.checked
  field.checked = Boolean(props.repository[setting])
  const settings = { [setting]: checked }
  void run(async (signal) => {
    await api.configureGitRepository(props.siteId, props.repository.id, settings, signal)
    emit('changed')
  }, 'Could not save repository settings.')
}

async function deploy() {
  await run(async (signal) => {
    await api.deployGitRepository(props.siteId, props.repository.id, signal)
  }, 'Could not deploy the repository.')
  emit('changed')
}

function createKey() {
  createdKey.value = undefined
  void run(async (signal) => {
    createdKey.value = await api.addGitDeployKey(props.siteId, props.repository.id, {
      label: keyLabel.value.trim(),
      can_push: canPush.value,
      can_deploy: canPush.value && canDeploy.value,
    }, signal)
    keyLabel.value = ''
    canPush.value = false
    canDeploy.value = false
    emit('changed')
  }, 'Could not create the deploy key.')
}

function revokeKey(keyId: string) {
  void run(async (signal) => {
    await api.revokeGitDeployKey(props.siteId, props.repository.id, keyId, signal)
    createdKey.value = undefined
    emit('changed')
  }, 'Could not revoke the deploy key.')
}

async function retire() {
  await run(async (signal) => {
    await api.retireGitRepository(props.siteId, props.repository.id, signal)
  }, 'Could not retire the repository.')
  emit('changed')
}
</script>

<template>
  <div class="client-surface client-form">
    <template v-if="repository.status === 'ready'">
      <label class="field">HTTPS clone URL
        <input readonly :value="repository.clone_url" @focus="($event.target as HTMLInputElement).select()">
      </label>
      <label><input type="checkbox" :checked="repository.https_enabled" :disabled="!active || busy"
        @change="toggle('https_enabled', $event)">
        Enable HTTPS clone and push
      </label>
      <label><input type="checkbox" :checked="repository.deploy_on_push" :disabled="!active || busy"
        @change="toggle('deploy_on_push', $event)">
        Deploy when a key with deployment permission updates main
      </label>
      <p>Commit <code>.lpanel-deploy.json</code> with <code>{ "publish": "public" }</code> to publish the committed <code>public</code> directory to <a :href="repository.deploy_url">{{ repository.deploy_url }}</a>.</p>
      <button type="button" :disabled="!active || busy" @click="deploy">Deploy main</button>
      <p v-if="repository.deployed_revision">Last confirmed deployment <code>{{ repository.deployed_revision.slice(0, 12) }}</code></p>
      <p v-if="repository.deploy_error" role="alert">{{ repository.deploy_error }}</p>
      <h2>HTTPS deploy keys</h2>
      <p>Use <code>lpanel</code> as the Git username and the deploy key as the password.</p>
      <ul v-if="repository.keys.length">
        <li v-for="key in repository.keys" :key="key.id">
          {{ key.label }} ({{ key.can_deploy ? 'Read, push, and deploy' : key.can_push ? 'Read and push' : 'Read only' }})
          <button class="danger" type="button" :disabled="busy" @click="revokeKey(key.id)">Revoke</button>
        </li>
      </ul>
      <form v-if="active" class="client-form" @submit.prevent="createKey">
        <label class="field">Key label
          <input v-model="keyLabel" required maxlength="64">
        </label>
        <label><input v-model="canPush" type="checkbox" @change="canDeploy = false"> Allow pushes</label>
        <label v-if="canPush">
          <input v-model="canDeploy" type="checkbox">
          Allow automatic deployments and execution as this hosting account
        </label>
        <p v-if="canPush">A key with deployment permission can publish executable code with access to this account’s sites, private repositories, and other files.</p>
        <button type="submit" :disabled="busy">Create deploy key</button>
      </form>
      <div v-if="createdKey">
        <label class="field">Copy this key now. It is shown once.
          <input readonly :value="createdKey.token" @focus="($event.target as HTMLInputElement).select()">
        </label>
        <template v-if="createdKey.csrf_token">
          <label class="field">Copy this push CSRF token now. It is shown once.
            <input readonly :value="createdKey.csrf_token" @focus="($event.target as HTMLInputElement).select()">
          </label>
          <p>Set <code>LPANEL_GIT_CSRF_HEADER</code> to <code>X-CSRF-Token: &lt;token&gt;</code> in your environment and push with <code>git --config-env=http.extraHeader=LPANEL_GIT_CSRF_HEADER push</code>.</p>
        </template>
        <button type="button" @click="createdKey = undefined">Hide credentials</button>
      </div>
    </template>
    <div v-if="active">
      <button v-if="!confirmRetire" type="button" :disabled="busy" @click="confirmRetire = true">
        {{ repository.status === 'retiring' ? 'Retry retirement' : 'Retire repository' }}
      </button>
      <template v-else>
        <p>Retiring disables access and keeps the bare repository in your home directory. Published site files stay in place.</p>
        <button type="button" :disabled="busy" @click="retire">Confirm retirement</button>
        <button type="button" :disabled="busy" @click="confirmRetire = false">Cancel</button>
      </template>
    </div>
  </div>
</template>
