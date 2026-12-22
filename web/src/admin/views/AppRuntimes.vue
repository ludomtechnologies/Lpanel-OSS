<script setup lang="ts">
import { t } from '../../shared/i18n'

import { computed, ref, watch } from 'vue'
import { Boxes, Braces, Database, TriangleAlert } from '@lucide/vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useAction, useSettingsResource } from '../resource'
import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { trackSettingsDraft } from '../settings-form'
import SettingsField from '../components/SettingsField.vue'
import SettingsSave from '../components/SettingsSave.vue'

const api = useAdminApi()
const toast = useToasts()
const { data, pending, error, refresh } = useSettingsResource(api.runtimeStatus, () => t('couldNotLoadAppRuntimes'))
const { busy, run } = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const { track, tracking } = useManagedTerminalJob(() => data.value?.pending_job_id, t('appRuntimeChange'), '/settings/app-runtimes', () => { void refresh() })
const node = computed(() => data.value?.inventory.runtimes.filter(({ kind }) => kind === 'node') ?? [])
const python = computed(() => data.value?.inventory.runtimes.filter(({ kind }) => kind === 'python') ?? [])
const redis = computed(() => data.value?.inventory.redis_available ?? false)
const nodeEnabled = ref(false)
const pythonEnabled = ref(false)
const redisEnabled = ref(false)
function discard() {
  nodeEnabled.value = data.value?.node_enabled ?? false
  pythonEnabled.value = data.value?.python_enabled ?? false
  redisEnabled.value = data.value?.redis_enabled ?? false
}
const dirty = trackSettingsDraft(() => !!data.value && (
  nodeEnabled.value !== data.value.node_enabled || pythonEnabled.value !== data.value.python_enabled
  || redisEnabled.value !== data.value.redis_enabled
))
const major = ref<AdminSchema['InstallNode']['major']>()
watch(data, (next, previous) => {
  if (!previous) discard()
  const releases = next?.inventory.node_lts ?? []
  if (major.value === undefined || !releases.includes(major.value)) major.value = releases.at(-1)
})

function saveSettings() {
  if (!data.value) return
  const runtime = { node_enabled: nodeEnabled.value, python_enabled: pythonEnabled.value }
  const redis = redisEnabled.value
  void run(async (signal) => {
    if (data.value && (runtime.node_enabled !== data.value.node_enabled || runtime.python_enabled !== data.value.python_enabled)) {
      const updated = await api.saveRuntimeSettings(runtime, signal)
      if (data.value && !signal.aborted) data.value = { ...data.value, ...updated }
    }
    if (data.value && !signal.aborted && redis !== data.value.redis_enabled) {
      const updated = await api.saveRedisSettings(redis, signal)
      if (data.value && !signal.aborted) data.value = { ...data.value, redis_enabled: updated.enabled }
    }
    toast.show(t('appRuntimeSettingsSaved'))
  }, t('couldNotSaveAppRuntimeSettings'))
}

function change(change: Parameters<typeof api.changeRuntimePackage>[0], title: string) {
  void run(async (signal) => {
    const job = await api.changeRuntimePackage(change, signal)
    if (!signal.aborted) track(job.job_id, title)
  }, t('couldNotQueueTheRuntimeChange'))
}

function removeNode(version: string) {
  confirmation.value = {
    title: t('removeNodeJsVersion', { version }), message: t('aVersionCanBeRemovedAfterAllAppsUsing'),
    action: t('removeVersion'), danger: true,
    run: () => change({ action: 'node_remove', version }, t('removingNodeVersion', { version })),
  }
}
</script>

<template>
  <ResourceState :pending="pending" :error="error" @retry="refresh">
    <div v-if="data" class="runtime-settings">
      <section class="card runtime-card" aria-labelledby="node-runtime-title">
        <div class="runtime-heading"><Braces :size="21" aria-hidden="true" /><h2 id="node-runtime-title">Node.js</h2>
          <StatusPill :tone="data.node_enabled ? 'success' : undefined">{{ data.node_enabled ? t('enabled') : t('off') }}</StatusPill>
        </div>
        <SettingsField :label="t('allowNodeJsApps')" :help="t('letClientsProvisionAppsUsingInstalledNodeJsVersions')"><input v-model="nodeEnabled" type="checkbox" role="switch" :disabled="busy"></SettingsField>
        <p v-if="data.node_enabled && !node.length" class="runtime-attention"><TriangleAlert :size="16" aria-hidden="true" /> {{ t('installAVersionToLetClientsCreateNodeJs') }}</p>
        <div class="runtime-versions">
          <h3>{{ t('installedVersions') }}</h3>
          <p v-if="!node.length">{{ t('nodeJsIsNotInstalled') }}</p>
          <ul v-else>
            <li v-for="version in node" :key="version.version">
              <code>{{ version.version }}</code>
              <button v-if="version.managed" :disabled="busy || tracking" type="button" @click="removeNode(version.version)" :aria-label="t('removeNodeJsVersion2', { version: version.version })">{{ t('remove') }}</button>
            </li>
          </ul>
        </div>
        <form class="runtime-install" @submit.prevent="major && change({ action: 'node_install', major }, t('installingNodeLts', { major }))">
          <label class="field">{{ t('releaseLine') }}<select v-model="major" required :disabled="tracking">
            <option v-for="line in data.inventory.node_lts" :key="line" :value="line">{{ t('nodeJsLineLts', { line }) }}</option>
          </select></label>
          <button type="submit" class="primary" :disabled="busy || tracking || !major">{{ t('installNodeJs') }}</button>
        </form>
      </section>

      <section class="card runtime-card" aria-labelledby="python-runtime-title">
        <div class="runtime-heading"><Boxes :size="21" aria-hidden="true" /><h2 id="python-runtime-title">Python</h2>
          <StatusPill :tone="data.python_enabled ? 'success' : undefined">{{ data.python_enabled ? t('enabled') : t('off') }}</StatusPill>
        </div>
        <SettingsField :label="t('allowPythonApps')" :help="t('letClientsProvisionAppsUsingTheSystemPythonRuntime')"><input v-model="pythonEnabled" type="checkbox" role="switch" :disabled="busy"></SettingsField>
        <p v-if="data.python_enabled && !python.length" class="runtime-attention"><TriangleAlert :size="16" aria-hidden="true" /> {{ t('python3IsMissingFromTheServer') }}</p>
        <p v-else-if="python.length">{{ t('availableVersions') }} <code>{{ python.map(({ version }) => version).join(', ') }}</code></p>
        <p v-else>{{ t('python3IsNotInstalled') }}</p>
      </section>

      <section class="card runtime-card" aria-labelledby="port-network-title">
        <div class="runtime-heading"><h2 id="port-network-title">{{ t('portModeNetworking') }}</h2>
          <StatusPill :tone="data.inventory.port_network_available ? 'success' : undefined">{{ data.inventory.port_network_available ? t('installed') : t('required') }}</StatusPill>
        </div>
        <template v-if="!data.inventory.port_network_available">
          <p>{{ t('portModeAppsRequireTheDistributionSlirp4netnsPackageFor') }}</p>
          <div><button class="primary" type="button" :disabled="busy || tracking" @click="change({ action: 'network_install' }, t('installingPortModeNetworking'))">{{ t('installPortModeNetworking') }}</button></div>
        </template>
      </section>

      <section class="card runtime-card" aria-labelledby="redis-runtime-title">
        <div class="runtime-heading"><Database :size="21" aria-hidden="true" /><h2 id="redis-runtime-title">Redis</h2>
          <StatusPill :tone="data.redis_enabled && redis ? 'success' : undefined">{{ data.redis_enabled && redis ? t('enabled') : redis ? t('installed') : t('notInstalled') }}</StatusPill>
        </div>
        <p v-if="redis && data.inventory.redis_version">{{ t('installedVersion') }} <code>{{ data.inventory.redis_version }}</code></p>
        <p v-if="data.redis_enabled && !redis" class="runtime-attention"><TriangleAlert :size="16" aria-hidden="true" /> {{ t('installRedisToRestoreProvisioning') }}</p>
        <SettingsField v-if="redis || data.redis_enabled" :label="t('enableRedisProvisioning')" :help="t('letEligibleHostingAccountsCreatePrivateCaches')"><input v-model="redisEnabled" type="checkbox" role="switch" :disabled="busy || tracking"></SettingsField>
        <template v-if="!redis">
          <p>{{ t('installTheDistributionPackageSoClientsCanCreatePrivate') }}</p>
          <div><button class="primary" type="button" :disabled="busy || tracking" @click="change({ action: 'redis_install' }, t('installingRedis'))">{{ t('installRedis') }}</button></div>
        </template>
      </section>
      <section class="card runtime-card" aria-labelledby="image-tools-title">
        <div class="runtime-heading">
          <h2 id="image-tools-title">{{ t('imageOptimization') }}</h2>
          <StatusPill :tone="data.inventory.image_tools_available ? 'success' : undefined">{{ data.inventory.image_tools_available ? t('installed') : t('notInstalled') }}</StatusPill>
        </div>
        <template v-if="!data.inventory.image_tools_available">
          <p>{{ t('installJpegoptimOptipngAndCwebpFromTheDistributionSo') }}</p>
          <div><button class="primary" type="button" :disabled="busy || tracking" @click="change({ action: 'image_install' }, t('installingImageOptimizationTools'))">{{ t('installImageTools') }}</button></div>
        </template>
      </section>
      <SettingsSave v-if="dirty" :busy="busy" :disabled="tracking" @discard="discard" @save="saveSettings" />
    </div>
  </ResourceState>
  <ConfirmDialog v-if="confirmation" :title="confirmation.title" :message="confirmation.message"
    :action="confirmation.action" :danger="confirmation.danger" @close="closeConfirmation" @confirm="confirmAction" />
</template>

<style scoped>
.runtime-settings { display: grid; gap: 1rem; }
.runtime-card { display: grid; gap: .8rem; padding: 1.15rem 1.25rem; }
.runtime-card p, .runtime-heading :is(h2, h3), .runtime-versions h3 { margin: 0; }
.runtime-card code { color: inherit; }
.runtime-heading { display: flex; align-items: center; gap: .6rem; }
.runtime-heading h2 { flex: 1; font-size: 1.15rem; }
.runtime-heading > svg { color: var(--muted); }
.runtime-attention { display: flex; align-items: center; gap: .5rem; }
.runtime-attention { color: var(--text); }
.runtime-attention svg { flex: none; color: var(--accent); }
.runtime-versions { display: grid; gap: .35rem; }
.runtime-versions h3 { font-size: .9rem; }
.runtime-versions ul { display: grid; gap: .35rem; list-style: none; padding: 0; margin: 0; }
.runtime-versions li { display: flex; align-items: center; justify-content: space-between; gap: .5rem; padding: .35rem .5rem; border-bottom: 1px solid var(--border); }
.runtime-install { display: flex; flex-wrap: wrap; gap: .6rem; align-items: end; }
.runtime-install .field { min-width: min(100%, 13rem); margin: 0; }
</style>
