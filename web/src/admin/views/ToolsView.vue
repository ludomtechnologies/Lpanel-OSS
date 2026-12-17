<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAdminApi } from '../api'
import { formatDate, useAction, useSettingsResource } from '../resource'
import { trackSettingsDraft } from '../settings-form'
import SettingsField from '../components/SettingsField.vue'
import SettingsSave from '../components/SettingsSave.vue'
import StatusPill from '../../shared/components/StatusPill.vue'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(api.phpMyAdmin, 'Could not load phpMyAdmin status.')
const { busy, run } = useAction()
const autoUpdate = ref(false)
function discard() { autoUpdate.value = data.value?.auto_update ?? false }
watch(data, (current, previous) => {
  if (!previous || autoUpdate.value === previous.auto_update) autoUpdate.value = current?.auto_update ?? false
})
const dirty = trackSettingsDraft(() => !!data.value && autoUpdate.value !== data.value.auto_update)
const controlsDisabled = computed(() => busy.value || pending.value || tracking.value)

const { track, tracking } = useManagedTerminalJob(() => data.value?.pending_job_id, 'Managing phpMyAdmin', '/settings/phpmyadmin', updateSettled)

async function updateSettled() {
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

  const title = `${data.value.installed_version ? 'Updating' : 'Installing'} phpMyAdmin ${version}`
  void run(async (signal) => {
    const result = await api.updatePhpMyAdmin(version, signal)
    if (!signal.aborted) track(result.job_id, title)
  }, 'Could not queue the phpMyAdmin update.')
}

function changeAutoUpdate() {
  const enabled = autoUpdate.value
  void run(async (signal) => {
    await api.setPhpMyAdminAutoUpdate(enabled, signal)
    if (data.value && !signal.aborted) data.value = { ...data.value, auto_update: enabled }
  }, 'Could not save the phpMyAdmin update setting.')
}
</script>

<template>
    <section class="admin-surface" aria-labelledby="phpmyadmin-heading">
      <h3 id="phpmyadmin-heading">phpMyAdmin</h3>
      <ResourceState :pending="pending" :error="error" @retry="refresh">
        <template v-if="data">
          <dl class="admin-details">
            <dt>Installed version</dt><dd><StatusPill :tone="data.installed_version ? 'success' : undefined">{{ data.installed_version ?? 'Not installed' }}</StatusPill></dd>
            <dt>Latest version</dt><dd>{{ data.latest_version ?? 'Unknown' }}</dd>
            <dt>Last checked</dt><dd>{{ formatDate(data.checked_at) }}</dd>
          </dl>
          <p v-if="data.check_failed" role="status">The phpMyAdmin version feed could not be checked.</p>
          <SettingsField label="Auto-update phpMyAdmin" help="Automatically install patch releases.">
            <input v-model="autoUpdate" type="checkbox" role="switch" :disabled="controlsDisabled">
          </SettingsField>
          <SettingsSave v-if="dirty" :busy="busy" :disabled="tracking" @discard="discard" @save="changeAutoUpdate" />
          <div class="actions">
            <button type="button" :disabled="controlsDisabled || dirty" @click="check">Check now</button>
            <button class="primary" type="button" :disabled="controlsDisabled || dirty || !data.update_available" @click="update">
              {{ tracking ? 'Updating…' : data.installed_version ? 'Update' : 'Install' }}
            </button>
          </div>
        </template>
      </ResourceState>
    </section>
</template>
