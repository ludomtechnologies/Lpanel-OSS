<script setup lang="ts">
import { t } from '../i18n'
import { computed, ref, watch } from 'vue'

import { responseData, usePanelApi } from '../api/panel'
import type { paths } from '../api/schema'
import EmptyState from '../components/EmptyState.vue'
import ResourceState from '../components/PanelResourceState.vue'
import { useResource } from '../resource'

const props = defineProps<{ siteId: string }>()
const { role, client } = usePanelApi()
const path = role === 'admin' ? '/api/admin/sites/{id}/error-logs' : '/api/client/sites/{id}/error-logs'
type Query = NonNullable<paths[typeof path]['get']['parameters']['query']>
const source = ref<NonNullable<Query['source']>>('nginx')
const level = ref<NonNullable<Query['level']> | ''>('')
const search = ref('')
const kib = ref(64)
const levels = [
  ['emerg', t('emergency')], ['alert', t('alert')], ['crit', t('critical')], ['error', t('error')],
  ['warn', t('warning')], ['notice', t('notice')], ['info', t('info')], ['debug', t('debug')],
] as const

const { data, pending, error, refresh } = useResource(async (signal) => responseData(await client.GET(path, {
  params: { path: { id: props.siteId }, query: { source: source.value, kib: kib.value, level: level.value || undefined, search: search.value || undefined } },
  cache: 'no-store', signal,
})), t('couldNotLoadTheSiteErrorLog'))
watch([() => props.siteId, source, kib], refresh)
const download = computed(() => {
  const query = new globalThis.URLSearchParams({ source: source.value, kib: String(kib.value) })
  return path.replace('{id}', encodeURIComponent(props.siteId)) + '/download?' + query
})
</script>

<template>
  <section class="card" :aria-label="t('siteErrorLogs')">
    <h2>{{ t('errorLogs') }}</h2>
    <form class="actions" @submit.prevent="refresh">
      <label class="field">{{ t('log') }}
        <select v-model="source">
          <option value="nginx">{{ t('nginx') }}</option>
          <option value="php">{{ t('phpAndFastcgi') }}</option>
        </select>
      </label>
      <label class="field">{{ t('readUpTo') }}
        <select v-model.number="kib">
          <option v-for="size in [16, 32, 64, 128]" :key="size" :value="size">{{ size }} KiB</option>
        </select>
      </label>
      <label class="field">{{ t('level') }}
        <select v-model="level">
          <option value="">{{ t('anyLevel') }}</option>
          <option v-for="[value, label] in levels" :key="value" :value="value">{{ label }}</option>
        </select>
      </label>
      <label class="field">{{ t('searchLogText') }}
        <input v-model="search" maxlength="256" type="search">
      </label>
      <button :disabled="pending" type="submit">{{ t('refreshLogs') }}</button>
      <a class="button-link" :href="download" download>{{ t('downloadRecentLog') }}</a>
    </form>

    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <p v-if="data?.limited">{{ t('showingABoundedTailOfTheLog') }}</p>
      <pre v-if="data?.entries.length" class="log-output" tabindex="0" :aria-label="t('logEntries')">{{ data.entries.map(({ text }) => text).join('\n') }}</pre>
      <EmptyState v-else :title="t('noMatchingEntries')" />
    </ResourceState>
  </section>
</template>

<style scoped>
.log-output {
  max-height: 32rem;
  overflow: auto;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
</style>
