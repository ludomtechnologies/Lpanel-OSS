<script setup lang="ts">
import { computed, ref } from 'vue'

import { ApiError } from '../../shared/api/panel'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { formatDate, useAction, useResource } from '../resource'
import ResourceState from '../../shared/components/ResourceState.vue'
import { boundedRequest, waitForUpdate } from '../update'

const api = useAdminApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource((signal) => boundedRequest(signal, api.updates), 'Could not load update status.')
const { busy, run } = useAction()
const progress = ref('')
const watching = ref(false)
const watchVersion = ref('')
const watchBaseline = ref<AdminSchema['UpdateStatus'] | null>(null)
const canWatch = computed(() => Boolean(watchBaseline.value || data.value?.state === 'updating'))
const canApply = computed(() => data.value?.state === 'available' && !canWatch.value)

function check() {
  void run(async (signal) => {
    const { exit_code: exitCode } = await api.checkUpdate(signal)
    if (signal.aborted) return
    await refresh()
    if (signal.aborted) return
    if ([0, 10].includes(exitCode)) toast.show(exitCode === 10 ? 'An update is available.' : 'Update check completed.')
    else toast.show(`Update check failed (exit code ${exitCode}).`, 'error')
  }, 'Could not check for updates.')
}

async function reconnect(signal: globalThis.AbortSignal) {
  const baseline = watchBaseline.value ?? data.value
  if (!baseline) return

  watchBaseline.value = baseline
  if (!watchVersion.value) watchVersion.value = baseline.current
  watching.value = true
  progress.value = 'Waiting for the panel to reconnect…'
  const result = await waitForUpdate(api, watchVersion.value, baseline, signal, (message) => {
    progress.value = message
  })
  watching.value = false
  if (result.state === 'cancelled') return
  if (result.state === 'timeout') {
    progress.value = 'The release change could not be confirmed yet. Reconnect to check again.'
    await refresh()
    return
  }
  watchBaseline.value = null
  watchVersion.value = ''
  if (result.state === 'updated') {
    progress.value = `Reconnected on Lpanel ${result.version}. Loading the updated panel…`
    globalThis.location.reload()
    return
  }
  progress.value = result.message
  await refresh()
}

function apply() {
  const baseline = data.value
  if (!baseline || !canApply.value || !globalThis.confirm('Update Lpanel now? The panel may be briefly unavailable.')) return

  void run(async (signal) => {
    watching.value = true
    progress.value = 'Starting update…'
    try {
      const { status, version } = await boundedRequest(signal, api.health)
      if (signal.aborted) return
      if (status !== 'ok' || !version || version !== baseline.current) {
        throw new Error('The running release differs from the update status. Refresh and try again.')
      }
      try {
        const { started } = await boundedRequest(signal, api.applyUpdate)
        if (!started) {
          progress.value = 'The updater did not start.'
          await refresh()
          return
        }
      } catch (error) {
        if (signal.aborted) return
        // A lost response can occur after the updater has already started.
        if (error instanceof ApiError && ![502, 503, 504].includes(error.status)) throw error
      }
      if (signal.aborted) return
      watchVersion.value = version
      watchBaseline.value = baseline
      await reconnect(signal)
    } catch (error) {
      progress.value = ''
      throw error
    } finally {
      watching.value = false
    }
  }, 'Could not start the update. Refresh the update status before trying again.')
}

function resume() {
  void run(reconnect, 'Could not check update progress.')
}
</script>

<template>
  <section>
    <div class="section-heading">
      <h2>Updates</h2>
      <button type="button" :disabled="busy || pending" @click="refresh">Refresh</button>
    </div>

    <div v-if="progress" class="admin-banner update-progress" role="status">
      <span>{{ progress }}</span>
      <progress v-if="watching" aria-label="Update progress" />
    </div>

    <section class="admin-surface" aria-label="Release status">
      <ResourceState :pending="pending" :error="error" @retry="refresh">
        <template v-if="data">
          <dl class="admin-details">
            <dt>Current release</dt><dd>{{ data.current }}</dd>
            <dt>Latest release</dt><dd>{{ data.latest || '—' }}</dd>
            <dt>Channel</dt><dd>{{ data.channel }}</dd>
            <dt>Automatic updates</dt><dd>{{ data.auto_update ? 'On' : 'Off' }}</dd>
            <dt>Last checked</dt><dd>{{ formatDate(data.checked_at) }}</dd>
            <dt>Status</dt><dd>{{ data.message || data.state }}</dd>
          </dl>
          <div class="actions">
            <button type="button" :disabled="busy || canWatch" @click="check">Check now</button>
            <button class="primary" type="button" :disabled="busy || !canApply" @click="apply">Update now</button>
          </div>
        </template>
      </ResourceState>
      <button v-if="canWatch && !watching" type="button" class="form-actions" :disabled="busy" @click="resume">Reconnect</button>
    </section>
  </section>
</template>
