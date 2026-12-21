<script setup lang="ts">
import { t } from '../i18n'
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
t('couldNotLoadThePageCache'))
const { busy, run } = useAction()
const toast = useToasts()
const url = ref('')

function save(enabled: boolean, wordpress: boolean) {
  void run(async (signal) => {
    data.value = responseData(await client.PUT(settingsPath, { params, body: { enabled, wordpress }, signal }))
    emit('changed')
    toast.show(t('pageCacheSettingsSaved'))
  }, t('couldNotSaveThePageCacheSetting'))
}

function purge(requested: string | null) {
  void run(async (signal) => {
    checkResponse(await client.POST(purgePath, { params, body: { url: requested }, signal }))
    url.value = ''
    toast.show(requested === null ? t('pageCachePurged') : t('cachedUrlPurged'))
  }, t('couldNotPurgeThePageCache'))
}
</script>

<template>
  <section :class="role === 'admin' ? 'admin-surface' : 'client-surface'">
    <h3 id="site-page-cache">{{ t('pageCache') }}</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-if="data">
        <p v-if="!data.available">{{ t('pageCacheRequiresAnActiveSiteOn') }}</p>
        <p v-else>{{ t('cachePublicPhpPagesForAnonymousVisitors', { planSizeMb: data.plan_size_mb }) }} <code>Cache-Control: public</code>, <code>s-maxage</code>{{ t('or') }} <code>X-Accel-Expires</code>.</p>
        <button v-if="data.available" type="button" :disabled="busy" @click="save(!data.enabled, data.wordpress)">
          {{ data.enabled ? t('disablePageCache') : t('enablePageCache') }}
        </button>
        <p v-if="data.error" role="status">{{ data.error }}</p>
        <label v-if="data.available && data.enabled" class="field">
          {{ t('cacheProfile') }}
          <select :value="data.wordpress ? 'wordpress' : 'application'" :disabled="busy"
            @change="save(true, ($event.target as HTMLSelectElement).value === 'wordpress')">
            <option value="application">{{ t('applicationOptIn') }}</option>
            <option value="wordpress">WordPress</option>
          </select>
        </label>
        <p v-if="data.enabled && data.paused_for_protection">{{ t('cachingIsPausedWhileDirectoryPasswordProtection') }}</p>
        <template v-if="data.available && data.enabled && !data.paused_for_protection && !data.pending">
          <form @submit.prevent="purge(url.trim())">
            <label class="field">{{ t('exactUrlOrPath') }}
              <input :value="url" type="text" maxlength="2048" placeholder="/example/" required :disabled="busy"
                @input="url = ($event.target as HTMLInputElement).value">
            </label>
            <div class="actions">
              <button type="submit" :disabled="busy || !url.trim()">{{ t('purgeUrl') }}</button>
              <button type="button" :disabled="busy" @click="purge(null)">{{ t('purgeAll') }}</button>
            </div>
          </form>
          <p><a :href="helperPath" download>{{ t('downloadWordpressPurgeHelper') }}</a></p>
          <p>{{ t('putThePhpFileIn') }} <code>wp-content/mu-plugins/</code>{{ t('thenOpenToolsLudomPanelPageCache') }}</p>
        </template>
      </div>
    </ResourceState>
  </section>
</template>
