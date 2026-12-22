<script setup lang="ts">
import { adminStatus } from '../status'
import { t } from '../../shared/i18n'

import { onMounted, onScopeDispose, reactive, ref } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { ApiError } from '../../shared/api/panel'
import { useAction, useResource } from '../../shared/resource'
import { useAdminApi, type AdminSchema } from '../api'

type Service = AdminSchema['ManagedService']
const labels = { get start() { return t('start') }, get stop() { return t('stop') }, get restart() { return t('restart') } }
type Action = keyof typeof labels
const api = useAdminApi()
const { data, pending, error, refresh } = useResource(api.managedServices, () => t('couldNotLoadManagedServices'), { keepDataOnError: true })
const { busy, run } = useAction()
const selection = ref<{ service: string; action: Action }>()
const operations = reactive(new Map<string, string>())
const results = reactive(new Map<string, { text: string; error?: boolean }>())
const polls = new Set<string>()
const storageKey = 'lpanel.service-operations'
const legacyStorageKey = 'lpanel.nginx-restart-job'
const controller = new globalThis.AbortController()
onScopeDispose(() => controller.abort())

onMounted(() => {
  try {
    const saved: unknown = JSON.parse(globalThis.sessionStorage?.getItem(storageKey) ?? '{}')
    const entries = saved && typeof saved === 'object' ? Object.entries(saved) : []
    const legacy = globalThis.sessionStorage?.getItem(legacyStorageKey)
    if (legacy && !entries.some(([service]) => service === 'nginx')) entries.push(['nginx', legacy])
    for (const [service, id] of entries) {
      if (/^[a-z0-9.-]{1,32}$/.test(service) && typeof id === 'string' && /^[1-9]\d{0,18}$/.test(id)) {
        operations.set(service, id)
        void pollOperation(service, id)
      }
    }
  } catch {
    // Tracking also works when browser storage is disabled.
  }
})

function rememberOperation(service: string, id?: string) {
  if (id) operations.set(service, id)
  else operations.delete(service)
  try {
    globalThis.sessionStorage?.setItem(storageKey, JSON.stringify(Object.fromEntries(operations)))
    if (service === 'nginx') globalThis.sessionStorage?.removeItem(legacyStorageKey)
  } catch {
    // Keep tracking in memory when browser storage is disabled.
  }
}

async function pollOperation(service: string, id: string) {
  if (polls.has(id)) return
  polls.add(id)
  const { signal } = controller
  const deadline = globalThis.performance.now() + 13 * 60_000
  try {
    while (!signal.aborted && globalThis.performance.now() < deadline) {
      try {
        const result = await api.serviceOperation(id, globalThis.AbortSignal.any([signal, globalThis.AbortSignal.timeout(5_000)]))
        if (signal.aborted) return
        if (result.status === 'running') {
          results.set(service, { text: t('valueRunningForServiceOperationId', { value: labels[result.action], service, id }) })
        } else {
          rememberOperation(service)
          const label = labels[result.action]
          if (result.status === 'succeeded') {
            results.set(service, { text: t('labelCompletedForService', { label, service }) })
          } else {
            const state = result.status === 'timed_out' ? t('timedOut') : t('serviceFailedLowercase')
            results.set(service, { text: t('labelStateForServiceValue', { label, state, service, value: result.error ? ` ${result.error}` : '' }), error: true })
          }
          await refresh()
          return
        }
      } catch (error) {
        if (signal.aborted) return
        if (error instanceof ApiError && error.status < 500) {
          if (error.status === 404) rememberOperation(service)
          results.set(service, { text: error.message || t('couldNotCheckOperationId', { id }), error: true })
          return
        }
        results.set(service, { text: t('waitingForThePanelToReconnectOperationId', { id }) })
      }
      await new Promise((resolve) => globalThis.setTimeout(resolve, 1_000))
    }
    if (!signal.aborted) results.set(service, { text: t('theResultForOperationIdIsStillUnavailable', { id }), error: true })
  } finally {
    polls.delete(id)
  }
}

function refreshServices() {
  for (const [service, id] of operations) void pollOperation(service, id)
  return refresh()
}

function request(service: Service, action: Action) {
  if (service.critical) {
    selection.value = { service: service.service, action }
  } else {
    void control(service.service, action, false)
  }
}

function confirm() {
  const choice = selection.value
  selection.value = undefined
  if (choice) void control(choice.service, choice.action, true)
}

function control(service: string, action: Action, confirmed: boolean) {
  results.delete(service)
  return run(async (signal) => {
    const { job_id, conflict } = await api.controlService(service, action, confirmed, signal)
    if (signal.aborted) return
    rememberOperation(service, job_id)
    if (!conflict && service === 'nginx' && action !== 'start') {
      try {
        await api.acknowledgeNginxControl(action, job_id, globalThis.AbortSignal.any([signal, globalThis.AbortSignal.timeout(5_000)]))
      } catch (error) {
        if (error instanceof ApiError && error.status < 500) throw error
      } finally {
        void pollOperation(service, job_id)
      }
    } else {
      void pollOperation(service, job_id)
    }
  }, t('couldNotSubmitTheServiceOperation', { service }))
}

function impact(service: string, action: Action) {
  if (service === 'nginx' && action === 'stop') {
    return t('stoppingNginxDisconnectsThePanelAndHostedSitesYou')
  }
  if (action === 'start') return t('startThePanelCriticalServiceService', { service })
  return t('valueMayInterruptPanelToolsOrHostedSitesThat', { value: labels[action], service })
}
</script>

<template>
  <section>
    <PageHeader :title="t('services')" :description="t('checkAndControlManagedServicesOnThePanelServer')">
      <button type="button" :disabled="pending || busy" @click="refreshServices">{{ t('refresh') }}</button>
    </PageHeader>
    <p v-for="[service, result] in results" :key="service" :role="result.error ? 'alert' : 'status'">{{ result.text }}</p>
    <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
      <DataTable v-if="data?.services.length" :label="t('managedServices')">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('service') }}</th><th role="columnheader" scope="col">{{ t('status') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th></tr></thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="service in data.services" :key="service.service">
            <th role="rowheader" scope="row">{{ service.service }}</th>
            <td role="cell" :data-label="t('status')"><StatusPill :tone="service.status === 'active' ? 'success' : service.status === 'failed' ? 'danger' : undefined">
              {{ adminStatus(service.status) }}
            </StatusPill></td>
            <td role="cell" :data-label="t('actions')"><div class="actions">
              <button v-for="action in (['start', 'stop', 'restart'] as const)" :key="action" type="button"
                :aria-label="t('serviceActionLabel', { action: labels[action], service: service.service })" :disabled="busy || pending || !!selection || !service.status || operations.has(service.service)"
                @click="request(service, action)">{{ labels[action] }}</button>
            </div></td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else :title="t('noManagedServicesFound')" />
    </ResourceState>
    <ConfirmDialog v-if="selection" :title="`${labels[selection.action]} ${selection.service}`"
      :message="impact(selection.service, selection.action)" :action="labels[selection.action]"
      :danger="selection.action === 'stop'" @close="selection = undefined" @confirm="confirm" />
  </section>
</template>
