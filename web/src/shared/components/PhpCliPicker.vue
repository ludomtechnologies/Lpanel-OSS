<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { components } from '../api/schema'
import { useAction, useResource } from '../resource'
import { useToasts } from '../toasts'
import ResourceState from './PanelResourceState.vue'

type View = components['schemas']['CliView']

const props = defineProps<{
  load: (signal: globalThis.AbortSignal) => Promise<View>
  save: (version: string | null, signal: globalThis.AbortSignal) => Promise<View>
}>()
const { data, pending, error, refresh } = useResource(props.load, 'Could not load PHP CLI versions.')
const { busy, run } = useAction()
const toast = useToasts()
const choice = ref('')
const unavailable = computed(() => {
  const selected = data.value?.selected_version
  return selected && !data.value?.versions.includes(selected) ? selected : null
})

watch(data, (value) => { choice.value = value?.selected_version ?? '' })

function submit() {
  const selected = choice.value || null
  if (!data.value || pending.value || selected === data.value.selected_version
    || (selected && !data.value.versions.includes(selected))) return
  void run(async (signal) => {
    const updated = await props.save(selected, signal)
    if (signal.aborted) return
    data.value = updated
    toast.show('PHP CLI version saved.')
  }, 'Could not save the PHP CLI version.')
}
</script>

<template>
  <section class="php-cli-picker">
    <h3>PHP command-line version</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh" />
    <form v-if="data" @submit.prevent="submit">
      <div class="php-cli-controls">
        <label class="field">Default PHP for this account
          <select v-model="choice" :disabled="busy || pending">
            <option value="">Automatic</option>
            <option v-if="unavailable" :value="unavailable" disabled>PHP {{ unavailable }} (unavailable)</option>
            <option v-for="version in data.versions" :key="version" :value="version">PHP {{ version }}</option>
          </select>
        </label>
        <button type="submit" class="primary" :disabled="busy || pending || (choice || null) === data.selected_version">Save CLI version</button>
      </div>
      <p v-if="unavailable" class="error">PHP {{ unavailable }} is no longer available on this plan.</p>
      <small v-if="data.effective_version">New SSH and terminal sessions and script cron jobs use PHP {{ data.effective_version }} when you run <code>php</code>.</small>
      <small v-else>No PHP CLI versions are available on this plan.</small>
    </form>
  </section>
</template>

<style scoped>
.php-cli-picker { display: grid; gap: var(--space-3); }
.php-cli-controls { display: flex; flex-wrap: wrap; align-items: end; gap: var(--space-3); margin-block-end: var(--space-2); }
.php-cli-controls .field { flex: 1 1 12rem; max-width: 24rem; margin: 0; }
</style>
