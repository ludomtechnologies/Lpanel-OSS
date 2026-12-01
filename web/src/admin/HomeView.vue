<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'

import { apiErrorMessage, type Updates, usePanelApi } from '../shared/api/panel'
import PanelHome from '../shared/components/PanelHome.vue'
import { waitForUpdate } from './updateProgress'

const api = usePanelApi()
const lifetime = new globalThis.AbortController()
const updates = ref<Updates | null>(null)
const busy = ref(true)
const progress = ref('')
const error = ref('')

async function refresh() {
  updates.value = await api.updates(lifetime.signal)
}

async function run(action: () => Promise<void>, fallback: string) {
  busy.value = true
  error.value = ''
  progress.value = ''
  try {
    await action()
  } catch (cause) {
    if (!lifetime.signal.aborted) {
      progress.value = ''
      error.value = apiErrorMessage(cause, fallback)
    }
  } finally {
    busy.value = false
  }
}

function check() {
  return run(async () => {
    progress.value = 'Checking for updates…'
    const result = await api.checkUpdate(lifetime.signal)
    await refresh()
    if (result.exit_code === 0) progress.value = 'You are running the latest release.'
    else if (result.exit_code === 10) progress.value = 'An update is available.'
    else {
      progress.value = ''
      error.value = `Update check failed with exit code ${result.exit_code}.`
    }
  }, 'Could not check for updates.')
}

function apply() {
  return run(async () => {
    progress.value = 'Starting the update…'
    const result = await api.applyUpdate(lifetime.signal)
    if (!result.started || !result.attempt_id) throw new Error('The update did not start.')
    progress.value = 'Update started. Waiting for the result…'
    const completed = await waitForUpdate(api.updates, result.attempt_id, lifetime.signal)
    if (lifetime.signal.aborted) return
    progress.value = ''
    if (!completed) {
      error.value = 'The update result could not be confirmed within 10 minutes.'
      return
    }
    updates.value = completed
    const status = completed.manual_status
    if (status.state === 'updated') progress.value = `Updated to ${status.current}.`
    else if (status.state === 'up_to_date') progress.value = 'You are running the latest release.'
    else error.value = status.message
  }, 'Could not start the update or refresh its status.')
}

onMounted(() => run(refresh, 'Could not load update status.'))
onUnmounted(() => lifetime.abort())
</script>

<template>
  <PanelHome />
  <section class="card" aria-labelledby="updates-title">
    <h2 id="updates-title">Updates</h2>
    <template v-if="updates">
      <p>Current version <strong>{{ updates.current_version }}</strong></p>
      <template v-if="updates.status">
        <p v-if="updates.status.latest">Latest version <strong>{{ updates.status.latest }}</strong></p>
        <p>Release channel <strong>{{ updates.status.channel }}</strong></p>
        <p>{{ updates.status.message }}</p>
      </template>
      <p v-else>Update status is unavailable.</p>
    </template>
    <p v-if="progress" role="status">{{ progress }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <div class="actions">
      <button type="button" :disabled="busy" @click="check">Check now</button>
      <button type="button" class="primary" :disabled="busy || !updates" @click="apply">Update now</button>
    </div>
  </section>
</template>
