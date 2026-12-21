<script setup lang="ts">
import { ref } from 'vue'

import { checkResponse, responseData, usePanelApi } from '../api/panel'
import { useAction, useResource } from '../resource'
import { useToasts } from '../toasts'
import ResourceState from './PanelResourceState.vue'

const { siteId } = defineProps<{ siteId: number }>()
const emit = defineEmits<{ changed: [] }>()
const { role, client } = usePanelApi()
const settingsPath = role === 'admin'
  ? '/api/admin/sites/{id}/page-cache'
  : '/api/client/sites/{id}/page-cache'
const purgePath = role === 'admin'
  ? '/api/admin/sites/{id}/page-cache/purge'
  : '/api/client/sites/{id}/page-cache/purge'
const params = { path: { id: siteId } }
const helperPath = '/api/' + role + '/sites/' + String(siteId) + '/page-cache/wordpress-helper'
const { data, pending, error, refresh } = useResource(async (signal) =>
  responseData(await client.GET(settingsPath, { params, signal })),
'Could not load the page cache.')
const { busy, run } = useAction()
const toast = useToasts()
const url = ref('')

function save(enabled: boolean, wordpress: boolean) {
  void run(async (signal) => {
    data.value = responseData(await client.PUT(settingsPath, { params, body: { enabled, wordpress }, signal }))
    emit('changed')
    toast.show('Page cache settings saved.')
  }, 'Could not save the page cache setting.')
}

function purge(requested: string | null) {
  void run(async (signal) => {
    checkResponse(await client.POST(purgePath, { params, body: { url: requested }, signal }))
    url.value = ''
    toast.show(requested === null ? 'Page cache purged.' : 'Cached URL purged.')
  }, 'Could not purge the page cache.')
}
</script>

<template>
  <section :class="role === 'admin' ? 'admin-surface' : 'client-surface'">
    <h3 id="site-page-cache">Page cache</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-if="data">
        <p v-if="!data.available">Page cache requires an active site on nginx with PHP-FPM.</p>
        <p v-else>Cache public PHP pages for anonymous visitors. This plan allows {{ data.plan_size_mb }} MiB per site. Applications can mark responses with <code>Cache-Control: public</code>, <code>s-maxage</code>, or <code>X-Accel-Expires</code>.</p>
        <button v-if="data.available" type="button" :disabled="busy" @click="save(!data.enabled, data.wordpress)">
          {{ data.enabled ? 'Disable page cache' : 'Enable page cache' }}
        </button>
        <p v-if="data.error" role="status">{{ data.error }}</p>
        <label v-if="data.available && data.enabled" class="field">
          Cache profile
          <select :value="data.wordpress ? 'wordpress' : 'application'" :disabled="busy"
            @change="save(true, ($event.target as HTMLSelectElement).value === 'wordpress')">
            <option value="application">Application opt-in</option>
            <option value="wordpress">WordPress</option>
          </select>
        </label>
        <p v-if="data.enabled && data.paused_for_protection">Caching is paused while directory password protection is active.</p>
        <template v-if="data.available && data.enabled && !data.paused_for_protection && !data.pending">
          <form @submit.prevent="purge(url.trim())">
            <label class="field">Exact URL or path
              <input :value="url" type="text" maxlength="2048" placeholder="/example/" required :disabled="busy"
                @input="url = ($event.target as HTMLInputElement).value">
            </label>
            <div class="actions">
              <button type="submit" :disabled="busy || !url.trim()">Purge URL</button>
              <button type="button" :disabled="busy" @click="purge(null)">Purge all</button>
            </div>
          </form>
          <p><a :href="helperPath" download>Download WordPress purge helper</a></p>
          <p>Put the PHP file in <code>wp-content/mu-plugins/</code>, then open Tools → LUDOM PANEL Page Cache in WordPress.</p>
        </template>
      </div>
    </ResourceState>
  </section>
</template>
