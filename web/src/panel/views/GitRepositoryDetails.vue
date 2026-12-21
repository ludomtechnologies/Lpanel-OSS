<script setup lang="ts">
import { t } from '../../shared/i18n'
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
  }, t('couldNotSaveRepositorySettings'))
}

async function deploy() {
  await run(async (signal) => {
    await api.deployGitRepository(props.siteId, props.repository.id, signal)
  }, t('couldNotDeployTheRepository'))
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
  }, t('couldNotCreateTheDeployKey'))
}

function revokeKey(keyId: string) {
  void run(async (signal) => {
    await api.revokeGitDeployKey(props.siteId, props.repository.id, keyId, signal)
    createdKey.value = undefined
    emit('changed')
  }, t('couldNotRevokeTheDeployKey'))
}

async function retire() {
  await run(async (signal) => {
    await api.retireGitRepository(props.siteId, props.repository.id, signal)
  }, t('couldNotRetireTheRepository'))
  emit('changed')
}
</script>

<template>
  <div class="client-surface client-form">
    <template v-if="repository.status === 'ready'">
      <label class="field">{{ t('httpsCloneUrl') }}
        <input readonly :value="repository.clone_url" @focus="($event.target as HTMLInputElement).select()">
      </label>
      <label><input type="checkbox" :checked="repository.https_enabled" :disabled="!active || busy"
        @change="toggle('https_enabled', $event)">
        {{ t('enableHttpsCloneAndPush') }}
      </label>
      <label><input type="checkbox" :checked="repository.deploy_on_push" :disabled="!active || busy"
        @change="toggle('deploy_on_push', $event)">
        {{ t('deployWhenAKeyWithDeploymentPermission') }}
      </label>
      <p>{{ t('commit') }} <code>.lpanel-deploy.json</code> {{ t('with') }} <code>{ "publish": "public" }</code> {{ t('toPublishTheCommitted') }} <code>public</code> {{ t('directoryTo') }} <a :href="repository.deploy_url">{{ repository.deploy_url }}</a>.</p>
      <button type="button" :disabled="!active || busy" @click="deploy">{{ t('deployMain') }}</button>
      <p v-if="repository.deployed_revision">{{ t('lastConfirmedDeployment') }} <code>{{ repository.deployed_revision.slice(0, 12) }}</code></p>
      <p v-if="repository.deploy_error" role="alert">{{ repository.deploy_error }}</p>
      <h2>{{ t('httpsDeployKeys') }}</h2>
      <p>{{ t('use') }} <code>lpanel</code> {{ t('asTheGitUsernameAndTheDeploy') }}</p>
      <ul v-if="repository.keys.length">
        <li v-for="key in repository.keys" :key="key.id">
          {{ key.label }} ({{ key.can_deploy ? t('readPushAndDeploy') : key.can_push ? t('readAndPush') : t('readOnly') }})
          <button class="danger" type="button" :disabled="busy" @click="revokeKey(key.id)">{{ t('revoke') }}</button>
        </li>
      </ul>
      <form v-if="active" class="client-form" @submit.prevent="createKey">
        <label class="field">{{ t('keyLabel') }}
          <input v-model="keyLabel" required maxlength="64">
        </label>
        <label><input v-model="canPush" type="checkbox" @change="canDeploy = false"> {{ t('allowPushes') }}</label>
        <label v-if="canPush">
          <input v-model="canDeploy" type="checkbox">
          {{ t('allowAutomaticDeploymentsAndExecutionAsThis') }}
        </label>
        <p v-if="canPush">{{ t('aKeyWithDeploymentPermissionCanPublish') }}</p>
        <button type="submit" :disabled="busy">{{ t('createDeployKey') }}</button>
      </form>
      <div v-if="createdKey">
        <label class="field">{{ t('copyThisKeyNowItIsShown') }}
          <input readonly :value="createdKey.token" @focus="($event.target as HTMLInputElement).select()">
        </label>
        <template v-if="createdKey.csrf_token">
          <label class="field">{{ t('copyThisPushCsrfTokenNowIt') }}
            <input readonly :value="createdKey.csrf_token" @focus="($event.target as HTMLInputElement).select()">
          </label>
          <p>{{ t('set') }} <code>LPANEL_GIT_CSRF_HEADER</code> {{ t('to2') }} <code>X-CSRF-Token: &lt;token></code> {{ t('inYourEnvironmentAndPushWith') }} <code>git --config-env=http.extraHeader=LPANEL_GIT_CSRF_HEADER push</code>.</p>
        </template>
        <button type="button" @click="createdKey = undefined">{{ t('hideCredentials') }}</button>
      </div>
    </template>
    <div v-if="active">
      <button v-if="!confirmRetire" type="button" :disabled="busy" @click="confirmRetire = true">
        {{ repository.status === 'retiring' ? t('retryRetirement') : t('retireRepository') }}
      </button>
      <template v-else>
        <p>{{ t('retiringDisablesAccessAndKeepsTheBare') }}</p>
        <button type="button" :disabled="busy" @click="retire">{{ t('confirmRetirement') }}</button>
        <button type="button" :disabled="busy" @click="confirmRetire = false">{{ t('cancel') }}</button>
      </template>
    </div>
  </div>
</template>
