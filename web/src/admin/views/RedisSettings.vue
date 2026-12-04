<script setup lang="ts">
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useToasts } from '../../shared/toasts'
import { useAdminApi } from '../api'
import { useAction, useResource } from '../resource'

const api = useAdminApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.redisSettings, 'Could not load Redis settings.')
const { busy, run } = useAction()

function toggle(enabled: boolean) {
  void run(async (signal) => {
    const settings = await api.saveRedisSettings(enabled, signal)
    if (!signal.aborted) {
      data.value = settings
      toast.show('Redis settings saved.')
    }
  }, 'Could not save Redis settings.')
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="redis-settings-title">
    <h3 id="redis-settings-title">Redis</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p>Allow clients to create a private Redis cache for their hosting account.</p>
        <p v-if="!data.available">Redis must be installed on the panel server.</p>
        <button type="button" :disabled="busy || (!data.enabled && !data.available)" @click="toggle(!data.enabled)">
          {{ data.enabled ? 'Disable new Redis caches' : 'Enable Redis caches' }}
        </button>
      </template>
    </ResourceState>
  </section>
</template>
