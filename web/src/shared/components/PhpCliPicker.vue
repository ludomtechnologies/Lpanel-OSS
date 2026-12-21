<script setup lang="ts">
import { t } from '../i18n'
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
const { data, pending, error, refresh } = useResource(props.load, t('couldNotLoadPhpCliVersions'))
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
    toast.show(t('phpCliVersionSaved'))
  }, t('couldNotSaveThePhpCliVersion'))
}
</script>

<template>
  <section class="php-cli-picker">
    <h3>{{ t('phpCommandLineVersion') }}</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh" />
    <form v-if="data" @submit.prevent="submit">
      <div class="php-cli-controls">
        <label class="field">{{ t('defaultPhpForThisAccount') }}
          <select v-model="choice" :disabled="busy || pending">
            <option value="">{{ t('automatic') }}</option>
            <option v-if="unavailable" :value="unavailable" disabled>{{ t('phpUnavailableUnavailable', { unavailable }) }}</option>
            <option v-for="version in data.versions" :key="version" :value="version">PHP {{ version }}</option>
          </select>
        </label>
        <button type="submit" class="primary" :disabled="busy || pending || (choice || null) === data.selected_version">{{ t('saveCliVersion') }}</button>
      </div>
      <p v-if="unavailable" class="error">{{ t('phpUnavailableIsNoLongerAvailableOn', { unavailable }) }}</p>
      <small v-if="data.effective_version">{{ t('newSshAndTerminalSessionsAndScript', { effectiveVersion: data.effective_version }) }} <code>php</code>.</small>
      <small v-else>{{ t('noPhpCliVersionsAreAvailableOn') }}</small>
    </form>
  </section>
</template>

<style scoped>
.php-cli-picker { display: grid; gap: var(--space-3); }
.php-cli-controls { display: flex; flex-wrap: wrap; align-items: end; gap: var(--space-3); margin-block-end: var(--space-2); }
.php-cli-controls .field { flex: 1 1 12rem; max-width: 24rem; margin: 0; }
</style>
