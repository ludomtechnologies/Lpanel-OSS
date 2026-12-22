<script setup lang="ts">
import { t } from '../../shared/i18n'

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
const { data, pending, error, refresh } = useResource((signal) => boundedRequest(signal, api.updates), () => t('couldNotLoadUpdateStatus'))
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
    if ([0, 10].includes(exitCode)) toast.show(exitCode === 10 ? t('anUpdateIsAvailable') : t('updateCheckCompleted'))
    else toast.show(t('updateCheckFailedExitCodeExitcode', { exitCode }), 'error')
  }, t('couldNotCheckForUpdates'))
}

function requestApply() {
  if (!canApply.value) return
  confirmation.value = {
    title: t('updateLudomPanel'),
    message: t('updateLudomPanelNowThePanelMayBeBriefly'),
    action: t('confirmUpdate'),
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
      throw new Error(t('theRunningReleaseDiffersFromTheUpdateStatusRefresh'))
    }
    const { started, attempt_id } = await api.applyUpdate(signal)
    if (signal.aborted) return
    if (!started || !attempt_id) {
      await refresh()
      throw new Error(t('theUpdaterDidNotConfirmThatItStarted'))
    }
    watchAttempt.value = attempt_id
    terminal.track(attempt_id, t('updatingLudomPanel'), '/updates', true, 'update')
  }, t('couldNotStartTheUpdateRefreshTheUpdateStatus'))
}

function resume() {
  terminal.dismiss(`update:${watchAttempt.value}`)
  terminal.track(watchAttempt.value, t('updatingLudomPanel'), '/updates', true, 'update')
}
</script>

<template>
  <section>
    <PageHeader :title="t('updates')" :description="t('reviewAvailableReleasesAndUpdateStatus')">
      <button class="primary" type="button" :disabled="busy || pending" @click="refresh">{{ t('refresh') }}</button>
    </PageHeader>

    <section class="admin-surface" :aria-label="t('releaseStatus')">
      <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
        <template v-if="data">
          <dl class="admin-details">
            <dt>{{ t('currentRelease') }}</dt><dd>{{ data.current_version }}</dd>
            <dt>{{ t('latestRelease') }}</dt><dd>{{ status?.latest || '—' }}</dd>
            <dt>{{ t('channel') }}</dt><dd id="update-channel">{{ status?.channel || '—' }}</dd>
            <dt>{{ t('automaticUpdates') }}</dt><dd id="automatic-updates-state">{{ status ? (status.auto_update ? t('on') : t('off')) : '—' }}</dd>
            <dt>{{ t('lastChecked') }}</dt><dd>{{ formatDate(status?.checked_at ?? null) }}</dd>
            <dt>{{ t('status') }}</dt><dd>{{ interrupted ? t('theUpdaterStoppedBeforeReportingAResultCheckAgain') : status?.message || status?.state || t('updateStatusIsUnavailable') }}</dd>
          </dl>
          <div class="actions">
            <button id="check-updates" type="button" :disabled="busy || pending || updateInProgress" @click="check">{{ t('checkNow') }}</button>
            <button id="install-update" class="primary" type="button" :disabled="busy || pending || !canApply" @click="requestApply">{{ t('updateNow') }}</button>
          </div>
        </template>
      </ResourceState>
      <button v-if="watchAttempt && !watching && interrupted" type="button" class="form-actions" :disabled="busy" @click="resume">{{ t('reconnect') }}</button>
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
