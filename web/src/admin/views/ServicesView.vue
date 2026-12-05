<script setup lang="ts">
import { onMounted, ref } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { ApiError, usePanelApi } from '../../shared/api/panel'
import { useAction, useResource } from '../../shared/resource'
import { useAdminApi, type AdminSchema } from '../api'

type Service = AdminSchema['ManagedService']
const labels = { start: 'Start', stop: 'Stop', restart: 'Restart' }
type Action = keyof typeof labels
const api = useAdminApi()
const { job } = usePanelApi()
const { data, pending, error, refresh } = useResource(api.managedServices, 'Could not load managed services.')
const { busy, run } = useAction()
const selection = ref<{ service: string; action: Action }>()
const notice = ref('')
const restartError = ref('')
const restartStorageKey = 'lpanel.nginx-restart-job'
const restartJob = ref<string>()

onMounted(() => {
  try {
    const saved = globalThis.sessionStorage?.getItem(restartStorageKey)
    if (saved && /^[1-9]\d{0,18}$/.test(saved)) restartJob.value = saved
  } catch {
    // A browser that blocks storage can still track the job on this page.
  }
  if (restartJob.value) void checkRestart()
})

function rememberRestart(id?: string) {
  restartJob.value = id
  try {
    if (id) globalThis.sessionStorage?.setItem(restartStorageKey, id)
    else globalThis.sessionStorage?.removeItem(restartStorageKey)
  } catch {
    // The ID remains available in memory when storage is disabled.
  }
}

function isRequestRejection(error: unknown): error is ApiError {
  return error instanceof ApiError && error.status < 500
}

async function waitForRestart(id: string, signal: globalThis.AbortSignal) {
  const expires = globalThis.performance.now() + 12 * 60_000
  notice.value = 'Waiting for the nginx restart result…'
  while (!signal.aborted && globalThis.performance.now() < expires) {
    try {
      const result = await job(id, globalThis.AbortSignal.any([signal, globalThis.AbortSignal.timeout(5_000)]))
      if (signal.aborted) return
      if (result.kind !== 'nginx.restart') {
        rememberRestart()
        throw new ApiError(404, 'The nginx restart job was not found.')
      }
      notice.value = 'Waiting for the nginx restart result…'
      if (result.status === 'ok' || result.status === 'failed') {
        rememberRestart()
        notice.value = ''
        if (result.status === 'ok' && result.result?.service === 'nginx' && result.result.restarted === true) {
          notice.value = 'Restart completed for nginx.'
        } else {
          restartError.value = result.error || 'The nginx restart could not be verified.'
        }
        await refresh()
        return
      }
    } catch (error) {
      if (signal.aborted) return
      if (isRequestRejection(error)) {
        if (error.status === 404) rememberRestart()
        notice.value = ''
        throw error
      }
      notice.value = 'Waiting for the panel to reconnect…'
    }
    await new Promise((resolve) => globalThis.setTimeout(resolve, 1_000))
  }
  if (!signal.aborted) {
    notice.value = ''
    restartError.value = `The result for nginx restart job ${id} is still unavailable. Check the restart again.`
  }
}

function checkRestart() {
  const id = restartJob.value
  if (!id) return refresh()
  restartError.value = ''
  return run((signal) => waitForRestart(id, signal), 'Could not check the nginx restart result.')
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
  notice.value = ''
  restartError.value = ''
  return run(async (signal) => {
    if (service === 'nginx' && action === 'restart') {
      const { job_id } = await api.prepareNginxRestart(confirmed, signal)
      if (signal.aborted) return
      rememberRestart(job_id)
      try {
        await api.acknowledgeNginxRestart(job_id, globalThis.AbortSignal.any([signal, globalThis.AbortSignal.timeout(5_000)]))
      } catch (error) {
        if (isRequestRejection(error)) {
          rememberRestart()
          throw error
        }
      }
      await waitForRestart(job_id, signal)
      return
    }
    try {
      await api.controlService(service, action, confirmed, signal)
      if (!signal.aborted) notice.value = `${labels[action]} completed for ${service}.`
    } finally {
      if (!signal.aborted) await refresh()
    }
  }, `Could not confirm the ${service} operation. Check its status before retrying.`)
}

function impact(service: string, action: Action) {
  if (service === 'nginx' && action === 'stop') {
    return 'Stopping nginx disconnects the panel and hosted sites. You will need server access to start nginx again.'
  }
  if (action === 'start') return `Start the panel-critical service ${service}?`
  return `${labels[action]} may interrupt panel tools or hosted sites that depend on ${service}.`
}
</script>

<template>
  <section>
    <PageHeader title="Services" description="Check and control managed services on the panel server.">
      <button type="button" :disabled="pending || busy" @click="checkRestart">{{ restartJob ? 'Check restart' : 'Refresh' }}</button>
    </PageHeader>
    <p v-if="notice" role="status">{{ notice }}</p>
    <p v-if="restartError" role="alert">{{ restartError }}</p>
    <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
      <DataTable v-if="data?.services.length" label="Managed services">
        <thead><tr><th scope="col">Service</th><th scope="col">Status</th><th scope="col">Actions</th></tr></thead>
        <tbody>
          <tr v-for="service in data.services" :key="service.service">
            <th scope="row">{{ service.service }}</th>
            <td><StatusPill :tone="service.status === 'active' ? 'success' : service.status === 'failed' ? 'danger' : undefined">
              {{ service.status ?? 'Unavailable' }}
            </StatusPill></td>
            <td><div class="actions">
              <button v-for="action in (['start', 'stop', 'restart'] as const)" :key="action" type="button"
                :aria-label="`${labels[action]} ${service.service}`" :disabled="busy || pending || !!selection || !service.status || !!restartJob"
                @click="request(service, action)">{{ labels[action] }}</button>
            </div></td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else title="No managed services found." />
    </ResourceState>
    <ConfirmDialog v-if="selection" :title="`${labels[selection.action]} ${selection.service}`"
      :message="impact(selection.service, selection.action)" :action="labels[selection.action]"
      :danger="selection.action === 'stop'" @close="selection = undefined" @confirm="confirm" />
  </section>
</template>
