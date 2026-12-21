<script setup lang="ts">
import { Activity } from '@lucide/vue'
import { computed, ref, watch } from 'vue'

import { responseData, usePanelApi } from '../api/panel'
import type { paths } from '../api/schema'
import { useContextCommands } from '../command-search'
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
  ['emerg', 'Emergency'], ['alert', 'Alert'], ['crit', 'Critical'], ['error', 'Error'],
  ['warn', 'Warning'], ['notice', 'Notice'], ['info', 'Info'], ['debug', 'Debug'],
] as const

const { data, pending, error, refresh } = useResource(async (signal) => {
  const siteId = props.siteId
  const log = responseData(await client.GET(path, {
    params: { path: { id: siteId }, query: { source: source.value, kib: kib.value, level: level.value || undefined, search: search.value || undefined } },
    cache: 'no-store', signal,
  }))
  return { ...log, siteId }
}, 'Could not load the site error log.')
useContextCommands(() => role === 'admin' && data.value?.siteId === props.siteId ? [{
  label: 'Error logs (current site)', to: { name: 'admin-site-error-logs', params: { id: data.value.siteId } },
  icon: Activity, keywords: 'nginx php-fpm fastcgi',
}] : [])
watch([() => props.siteId, source, kib], refresh)
const download = computed(() => {
  const query = new globalThis.URLSearchParams({ source: source.value, kib: String(kib.value) })
  return path.replace('{id}', encodeURIComponent(props.siteId)) + '/download?' + query
})
</script>

<template>
  <section class="card" aria-label="Site error logs">
    <h2>Error logs</h2>
    <form class="actions" @submit.prevent="refresh">
      <label class="field">Log
        <select v-model="source">
          <option value="nginx">nginx</option>
          <option value="php">PHP and FastCGI</option>
        </select>
      </label>
      <label class="field">Read up to
        <select v-model.number="kib">
          <option v-for="size in [16, 32, 64, 128]" :key="size" :value="size">{{ size }} KiB</option>
        </select>
      </label>
      <label class="field">Level
        <select v-model="level">
          <option value="">Any level</option>
          <option v-for="[value, label] in levels" :key="value" :value="value">{{ label }}</option>
        </select>
      </label>
      <label class="field">Search log text
        <input v-model="search" maxlength="256" type="search">
      </label>
      <button :disabled="pending" type="submit">Refresh logs</button>
      <a class="button-link" :href="download" download>Download recent log</a>
    </form>

    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <p v-if="data?.limited">Showing a bounded tail of the log, newest first.</p>
      <pre v-if="data?.entries.length" class="log-output" tabindex="0" aria-label="Log entries">{{ data.entries.map(({ text }) => text).join('\n') }}</pre>
      <EmptyState v-else title="No matching entries" />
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
