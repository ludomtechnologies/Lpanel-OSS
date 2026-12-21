<script setup lang="ts">
import PageHeader from '../../shared/components/PageHeader.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import { useConfirmation } from '../../shared/confirmation'
import { computed, ref, watch } from 'vue'

import { useToasts } from '../../shared/toasts'
import { useAdminApi } from '../api'
import { formatDate, useAction, useResource } from '../resource'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { boundedRequest } from '../update'
import { terminalPending, useTerminalJobs } from '../../shared/terminal-jobs'

const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const api = useAdminApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource((signal) => boundedRequest(signal, api.updates), 'Could not load update status.')
const { busy, run } = useAction()
const terminal = useTerminalJobs()
const watchAttempt = ref('')
const trackedUpdate = computed(() => [...terminal.entries.values()].find((entry) =>
  entry.source === 'update' && !entry.unavailable && terminalPending(entry.snapshot)))
const watching = computed(() => Boolean(trackedUpdate.value))
const status = computed(() => data.value?.status)
const updaterRunning = computed(() => data.value?.updater_running ?? status.value?.state === 'updating')
const updateInProgress = computed(() => watching.value || updaterRunning.value)
const interrupted = computed(() => status.value?.state === 'updating' && data.value?.updater_running === false)
const canApply = computed(() => status.value?.state === 'available' && !updateInProgress.value)

watch(() => updaterRunning.value && !watching.value, (running, _, onCleanup) => {
  if (!running) return
  const timer = globalThis.setInterval(() => {
    if (!globalThis.document?.hidden && !pending.value && !busy.value) void refresh()
  }, 2_000)
  onCleanup(() => globalThis.clearInterval(timer))
})

watch(watching, (running, previous) => { if (!running && previous) void refresh() })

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

function requestApply() {
  if (!canApply.value) return
  confirmation.value = {
    title: 'Update LUDOM PANEL',
    message: 'Update LUDOM PANEL now? The panel may be briefly unavailable.',
    action: 'Confirm update',
    run: () => apply(),
  }
}

function apply() {
  const baseline = data.value
  if (!baseline || !canApply.value) return

  void run(async (signal) => {
    const { status, version } = await boundedRequest(signal, api.health)
    if (signal.aborted) return
    if (status !== 'ok' || !version || version !== baseline.current_version) {
      throw new Error('The running release differs from the update status. Refresh and try again.')
    }
    const { started, attempt_id } = await api.applyUpdate(signal)
    if (signal.aborted) return
    if (!started || !attempt_id) {
      await refresh()
      throw new Error('The updater did not confirm that it started.')
    }
    watchAttempt.value = attempt_id
    terminal.track(attempt_id, 'Updating LUDOM PANEL', '/updates', true, 'update')
  }, 'Could not start the update. Refresh the update status before trying again.')
}

function resume() {
  terminal.dismiss(`update:${watchAttempt.value}`)
  terminal.track(watchAttempt.value, 'Updating LUDOM PANEL', '/updates', true, 'update')
}
</script>

<template>
  <section>
    <PageHeader title="Updates" description="Review available releases and update status.">
      <button class="primary" type="button" :disabled="busy || pending" @click="refresh">Refresh</button>
    </PageHeader>

    <section class="admin-surface" aria-label="Release status">
      <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
        <template v-if="data">
          <dl class="admin-details">
            <dt>Current release</dt><dd>{{ data.current_version }}</dd>
            <dt>Latest release</dt><dd>{{ status?.latest || '—' }}</dd>
            <dt>Channel</dt><dd id="update-channel">{{ status?.channel || '—' }}</dd>
            <dt>Automatic updates</dt><dd id="automatic-updates-state">{{ status ? (status.auto_update ? 'On' : 'Off') : '—' }}</dd>
            <dt>Last checked</dt><dd>{{ formatDate(status?.checked_at ?? null) }}</dd>
            <dt>Status</dt><dd>{{ interrupted ? 'The updater stopped before reporting a result. Check again for updates.' : status?.message || status?.state || 'Update status is unavailable.' }}</dd>
          </dl>
          <div class="actions">
            <button id="check-updates" type="button" :disabled="busy || pending || updateInProgress" @click="check">Check now</button>
            <button id="install-update" class="primary" type="button" :disabled="busy || pending || !canApply" @click="requestApply">Update now</button>
          </div>
        </template>
      </ResourceState>
      <button v-if="watchAttempt && !watching && interrupted" type="button" class="form-actions" :disabled="busy" @click="resume">Reconnect</button>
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
