<script setup lang="ts">
import PageHeader from '../../shared/components/PageHeader.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import { useConfirmation } from '../../shared/confirmation'
import { computed, ref, watch } from 'vue'

import { useToasts } from '../../shared/toasts'
import { useAdminApi } from '../api'
import { formatDate, useAction, useResource } from '../resource'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { boundedRequest, waitForUpdate } from '../update'

const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const api = useAdminApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource((signal) => boundedRequest(signal, api.updates), 'Could not load update status.')
const { busy, run } = useAction()
const progress = ref('')
const watching = ref(false)
const watchAttempt = ref('')
const status = computed(() => data.value?.status)
const updaterRunning = computed(() => data.value?.updater_running ?? status.value?.state === 'updating')
const updateInProgress = computed(() => watching.value || updaterRunning.value
  || (Boolean(watchAttempt.value) && data.value?.updater_running !== false))
const interrupted = computed(() => status.value?.state === 'updating' && data.value?.updater_running === false)
const canApply = computed(() => status.value?.state === 'available' && !updateInProgress.value)

watch(() => updaterRunning.value && !watching.value, (running, _, onCleanup) => {
  if (!running) return
  const timer = globalThis.setInterval(() => {
    if (!pending.value && !busy.value) void refresh()
  }, 2_000)
  onCleanup(() => globalThis.clearInterval(timer))
})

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
  if (!watchAttempt.value) return
  watching.value = true
  progress.value = 'Waiting for the panel to reconnect…'
  const result = await waitForUpdate(api.updates, watchAttempt.value, signal, (message) => {
    progress.value = message
  })
  watching.value = false
  if (signal.aborted) return
  if (!result) {
    progress.value = 'The update result could not be confirmed yet. Reconnect to check again.'
    await refresh()
    return
  }
  watchAttempt.value = ''
  const { state, current, message } = result.manual_status
  switch (state) {
    case 'updated':
      progress.value = `Reconnected on Lpanel ${current}. Loading the updated panel…`
      globalThis.location.reload()
      return
    case 'up_to_date':
      progress.value = 'You are running the latest release.'
      break
    case 'rolled_back':
      progress.value = `Update rolled back to Lpanel ${current}.`
      break
    case 'rollback_failed':
      progress.value = `Rollback failed. ${message}`
      break
    default:
      progress.value = message || 'The update did not complete.'
  }
  await refresh()
}

function requestApply() {
  if (!canApply.value) return
  confirmation.value = {
    title: 'Update Lpanel',
    message: 'Update Lpanel now? The panel may be briefly unavailable.',
    action: 'Confirm update',
    run: () => apply(),
  }
}

function apply() {
  const baseline = data.value
  if (!baseline || !canApply.value) return

  void run(async (signal) => {
    watching.value = true
    progress.value = 'Starting update…'
    try {
      const { status, version } = await boundedRequest(signal, api.health)
      if (signal.aborted) return
      if (status !== 'ok' || !version || version !== baseline.current_version) {
        throw new Error('The running release differs from the update status. Refresh and try again.')
      }
      const { started, attempt_id } = await api.applyUpdate(signal)
      if (signal.aborted) return
      if (!started || !attempt_id) {
        progress.value = 'The updater did not confirm that it started. Refresh to check its status.'
        await refresh()
        return
      }
      watchAttempt.value = attempt_id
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
    <PageHeader title="Updates" description="Review available releases and update status.">
      <button class="primary" type="button" :disabled="busy || pending" @click="refresh">Refresh</button>
    </PageHeader>

    <div v-if="progress" class="admin-banner update-progress" role="status">
      <span>{{ progress }}</span>
      <progress v-if="watching" aria-label="Update progress" />
    </div>

    <section class="admin-surface" aria-label="Release status">
      <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
        <template v-if="data">
          <dl class="admin-details">
            <dt>Current release</dt><dd>{{ data.current_version }}</dd>
            <dt>Latest release</dt><dd>{{ status?.latest || '—' }}</dd>
            <dt>Channel</dt><dd>{{ status?.channel || '—' }}</dd>
            <dt>Automatic updates</dt><dd>{{ status ? (status.auto_update ? 'On' : 'Off') : '—' }}</dd>
            <dt>Last checked</dt><dd>{{ formatDate(status?.checked_at ?? null) }}</dd>
            <dt>Status</dt><dd>{{ interrupted ? 'The updater stopped before reporting a result. Check again for updates.' : status?.message || status?.state || 'Update status is unavailable.' }}</dd>
          </dl>
          <div class="actions">
            <button id="check-updates" type="button" :disabled="busy || pending || updateInProgress" @click="check">Check now</button>
            <button id="install-update" class="primary" type="button" :disabled="busy || pending || !canApply" @click="requestApply">Update now</button>
          </div>
        </template>
      </ResourceState>
      <button v-if="watchAttempt && !watching" type="button" class="form-actions" :disabled="busy" @click="resume">Reconnect</button>
    </section>
    <ConfirmDialog
      v-if="confirmation"
      :title="confirmation.title"
      :message="confirmation.message"
      :action="confirmation.action"
      :danger="confirmation.danger"
      @close="closeConfirmation"
      @confirm="confirmAction"
    />
  </section>
</template>
