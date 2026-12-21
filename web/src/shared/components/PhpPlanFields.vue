<script setup lang="ts">
import { t } from '../i18n'
import { computed } from 'vue'
import { useResource } from '../resource'
import ResourceState from './PanelResourceState.vue'

const props = defineProps<{
  load: (signal: globalThis.AbortSignal) => Promise<string[]>
  showDefault?: boolean
  heading?: string
  emptyLabel?: string
}>()
const allowed = defineModel<string[]>('allowed', { required: true })
const defaultVersion = defineModel<string | null>('defaultVersion', { default: null })
const { data, pending, error, refresh } = useResource(props.load, t('couldNotLoadInstalledPhpVersions'))
const options = computed(() => [...new Set([...(data.value ?? []), ...allowed.value])])
const defaults = computed(() => (data.value ?? []).filter(version => !allowed.value.length || allowed.value.includes(version)))

function toggle(version: string) {
  const next = allowed.value.includes(version)
    ? allowed.value.filter(item => item !== version)
    : [...allowed.value, version]
  allowed.value = next
  if (next.length && defaultVersion.value && !next.includes(defaultVersion.value)) defaultVersion.value = null
}
</script>

<template>
  <fieldset class="php-plan">
    <legend>{{ heading ?? t('phpVersions') }}</legend>
    <p>{{ emptyLabel ?? t('leaveAllVersionsUncheckedToAllowEvery') }}</p>
    <ResourceState :pending="pending" :error="error" @retry="refresh" />
    <div v-if="options.length" class="php-checklist">
      <label v-for="version in options" :key="version">
        <input type="checkbox" :checked="allowed.includes(version)"
          :disabled="pending || !!error || (!data?.includes(version) && !allowed.includes(version))" @change="toggle(version)">
        PHP {{ version }} <small v-if="data && !data.includes(version)">{{ t('unavailable3') }}</small>
      </label>
    </div>
    <p v-else-if="data">{{ t('noPhpVersionsAreAvailable') }}</p>
    <label v-if="showDefault" class="field">{{ t('defaultPhpForNewWebsites') }}
      <select v-model="defaultVersion" :disabled="pending || !!error">
        <option :value="null">{{ t('automatic') }}</option>
        <option v-if="defaultVersion && !defaults.includes(defaultVersion)" :value="defaultVersion" disabled>{{ t('phpDefaultversionUnavailable', { defaultVersion }) }}</option>
        <option v-for="version in defaults" :key="version" :value="version">PHP {{ version }}</option>
      </select>
    </label>
  </fieldset>
</template>

<style scoped>
.php-plan {
  display: grid;
  gap: var(--space-3);
  padding: var(--space-4);
  border: 1px solid var(--border);
  border-radius: var(--radius-surface);
}
.php-plan legend { padding-inline: var(--space-2); font-weight: 650; }
.php-plan :is(p, label) { margin: 0; }
.php-plan p, .php-plan small { color: var(--muted); }
.php-plan .field { max-width: 24rem; }
.php-checklist { display: flex; flex-wrap: wrap; gap: var(--space-3) var(--space-5); }
.php-checklist label { display: flex; align-items: center; gap: var(--space-2); }
</style>
