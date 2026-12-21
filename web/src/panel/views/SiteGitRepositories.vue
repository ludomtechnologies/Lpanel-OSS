<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref } from 'vue'

import EmptyState from '../../shared/components/EmptyState.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi, type ClientSchema } from '../api'
import GitRepositoryDetails from './GitRepositoryDetails.vue'

const props = defineProps<{ siteId: number, active: boolean }>()
const api = useClientApi()
const { data, pending, error, refresh } = useResource(
  (signal) => api.gitRepositories(props.siteId, signal),
  t('couldNotLoadTheRepositories'),
  { keepDataOnError: true },
)
const { busy, run } = useAction()
const name = ref('')
const selectedId = ref('')
const selected = computed(() => data.value?.find(({ id }) => id === selectedId.value) ?? data.value?.[0])

function create(input: ClientSchema['GitRepositoryInput']) {
  void run(async (signal) => {
    try {
      const repository = await api.createGitRepository(props.siteId, input, signal)
      selectedId.value = repository.id
      name.value = ''
    } finally {
      if (!signal.aborted) await refresh()
    }
  }, t('couldNotInitializeTheRepositoryRefreshTo'))
}
</script>

<template>
  <ResourceState v-if="!data" :pending="pending" :error="error" @retry="refresh" />
  <template v-else>
    <div v-if="error" role="alert">
      {{ error }}
      <button type="button" @click="refresh">{{ t('retry') }}</button>
    </div>
    <form v-if="active" class="client-surface client-form" @submit.prevent="create({ name: name.trim() })">
      <label class="field">{{ t('newRepositoryName') }}
        <input v-model="name" required maxlength="48" pattern="[a-z][a-z0-9\-]{0,47}" placeholder="my-project">
      </label>
      <button class="primary" type="submit" :disabled="busy">{{ t('createRepository') }}</button>
    </form>
    <template v-if="selected">
      <div class="client-surface client-form">
        <label class="field">{{ t('repository') }}
          <select :value="selected.id" @change="selectedId = ($event.target as HTMLSelectElement).value">
            <option v-for="repo in data" :key="repo.id" :value="repo.id">{{ repo.name }}</option>
          </select>
        </label>
        <button type="button" :disabled="pending" @click="refresh">{{ t('refresh') }}</button>
        <button v-if="active && selected.status === 'initializing'" type="button" :disabled="busy"
          @click="create({ name: selected.name, https_enabled: selected.https_enabled, deploy_on_push: selected.deploy_on_push })">
          {{ t('retryInitialization') }}
        </button>
      </div>
      <GitRepositoryDetails :key="selected.id" :repository="selected" :site-id="siteId" :active="active" @changed="refresh" />
    </template>
    <EmptyState v-else :title="t('noGitRepositoriesForThisSite')" />
  </template>
</template>
