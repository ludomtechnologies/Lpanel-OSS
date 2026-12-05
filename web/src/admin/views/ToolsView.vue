<script setup lang="ts">
import PhpVersions from './PhpVersions.vue'
import FtpSettings from './FtpSettings.vue'
import ModSecurity from './ModSecurity.vue'
import SshComponent from './SshComponent.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import { computed, ref, watch } from 'vue'

import { usePanelApi } from '../../shared/api/panel'
import JobProgress from '../../shared/components/JobProgress.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAdminApi } from '../api'
import { formatDate, useAction, useResource } from '../resource'

const api = useAdminApi()
const { job } = usePanelApi()
const { data, pending, error, refresh } = useResource(api.phpMyAdmin, 'Could not load phpMyAdmin status.')
const { busy, run } = useAction()
const jobId = ref<string | null>(null)
const tracking = ref(false)
const controlsDisabled = computed(() => busy.value || pending.value || tracking.value)

function track(id: string) {
  jobId.value = id
  tracking.value = true
}

watch(() => data.value?.pending_job_id, (id) => {
  if (id) track(id)
})

async function updateSettled() {
  tracking.value = false
  await refresh()
}

function check() {
  void run(async (signal) => {
    await api.checkPhpMyAdmin(signal)
    if (!signal.aborted) await refresh()
  }, 'Could not check for phpMyAdmin releases.')
}

function update() {
  const version = data.value?.latest_version
  if (!version || !data.value?.update_available) return

  void run(async (signal) => {
    const result = await api.updatePhpMyAdmin(version, signal)
    if (!signal.aborted) track(result.job_id)
  }, 'Could not queue the phpMyAdmin update.')
}

function changeAutoUpdate(event: globalThis.Event) {
  const checkbox = event.currentTarget as globalThis.HTMLInputElement
  const enabled = checkbox.checked
  checkbox.checked = data.value?.auto_update ?? false
  void run(async (signal) => {
    await api.setPhpMyAdminAutoUpdate(enabled, signal)
    if (!signal.aborted) await refresh()
  }, 'Could not save the phpMyAdmin update setting.')
}
</script>

<template>
  <section>
    <PageHeader title="Tools" description="Install and maintain the tools available to hosting clients." />
    <section class="admin-surface" aria-labelledby="phpmyadmin-heading">
      <h3 id="phpmyadmin-heading">phpMyAdmin</h3>
      <ResourceState :pending="pending" :error="error" @retry="refresh">
        <template v-if="data">
          <dl class="admin-details">
            <dt>Installed version</dt><dd>{{ data.installed_version ?? 'Not installed' }}</dd>
            <dt>Latest version</dt><dd>{{ data.latest_version ?? 'Unknown' }}</dd>
            <dt>Last checked</dt><dd>{{ formatDate(data.checked_at) }}</dd>
          </dl>
          <p v-if="data.check_failed" role="status">The phpMyAdmin version feed could not be checked.</p>
          <p>
            <label>
              <input type="checkbox" role="switch" :checked="data.auto_update" :disabled="controlsDisabled" @change="changeAutoUpdate">
              Auto-update phpMyAdmin (patch releases only)
            </label>
          </p>
          <div class="actions">
            <button type="button" :disabled="controlsDisabled" @click="check">Check now</button>
            <button class="primary" type="button" :disabled="controlsDisabled || !data.update_available" @click="update">
              {{ tracking ? 'Updating…' : data.installed_version ? 'Update' : 'Install' }}
            </button>
          </div>
        </template>
      </ResourceState>
      <JobProgress v-if="jobId" :job-id="jobId" :load-job="job" @settled="updateSettled" />
    </section>
    <PhpVersions />
    <FtpSettings />
    <ModSecurity />
    <SshComponent />
  </section>
</template>
