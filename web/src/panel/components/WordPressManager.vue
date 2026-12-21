<script setup lang="ts">
import { computed, reactive, ref, useId } from 'vue'

import { usePanelApi } from '../../shared/api/panel'
import DataTable from '../../shared/components/DataTable.vue'
import JobProgress from '../../shared/components/JobProgress.vue'
import PanelCard from '../../shared/components/PanelCard.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import RowActions from '../../shared/components/RowActions.vue'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{
  siteId: number; path: string; installationId: string; accountId: number; domain: string; stagingFor?: string | null
}>()
const emit = defineEmits<{ close: []; settled: [] }>()
const api = useClientApi()
const { job } = usePanelApi()
const { data, pending, error, refresh } = useResource(
  signal => api.wordpress(props.siteId, props.installationId, signal), 'Could not load WordPress.',
)
const { busy, run } = useAction()
const titleId = useId()
const jobId = ref('')
const jobPending = ref(false)
const slugs = reactive({ plugin: '', theme: '' })
const locked = computed(() => busy.value || jobPending.value || pending.value)
type CopyMode = ClientSchema['WordPressCopyRequest']['mode']
const copyMode = ref<CopyMode>()
const destination = ref<number>()
const confirmed = ref(false)
const sites = useResource(signal => copyMode.value ? api.sites(signal) : Promise.resolve([]), 'Could not load destination sites.')
const destinations = computed(() => sites.data.value?.filter(site =>
  site.id !== props.siteId && site.account_id === props.accountId && site.ssl_enabled && !site.pending_action
  && (copyMode.value !== 'staging' || site.domain.endsWith(`.${props.domain}`))
  && (copyMode.value !== 'push' || site.domain === props.stagingFor),
) ?? [])
const sections = computed(() => [
  { kind: 'plugin' as const, title: 'Plugins', items: data.value?.plugins ?? [] },
  { kind: 'theme' as const, title: 'Themes', items: data.value?.themes ?? [] },
])
const coreModes = [
  { value: 'off', label: 'Disabled' },
  { value: 'minor', label: 'Minor releases only' },
  { value: 'all', label: 'Major and minor releases' },
] as const

function setCoreAutoUpdates(event: { target: unknown }) {
  const select = event.target as { value: string }
  const mode = coreModes.find(option => option.value === select.value)?.value
  select.value = data.value?.core_auto_updates ?? ''
  if (mode) void change({ action: 'core_auto_updates', mode })
}

function change(action: ClientSchema['WordPressManagementRequest']['change']) {
  if (locked.value) return
  return run(async signal => {
    const queued = await api.manageWordPress(props.siteId, { installation_id: props.installationId, change: action }, signal)
    if (signal.aborted) return
    jobPending.value = true
    jobId.value = queued.id
  }, 'Could not queue the WordPress change.')
}

function settled() {
  jobPending.value = false
  void refresh()
  emit('settled')
}

function openCopy(mode: CopyMode) {
  copyMode.value = mode
  destination.value = undefined
  confirmed.value = false
  void sites.refresh()
}

function copy() {
  const mode = copyMode.value
  const siteId = mode === 'push' ? destinations.value[0]?.id : destination.value
  if (locked.value || !mode || !siteId || !destinations.value.some(site => site.id === siteId)
    || (mode === 'push' && !confirmed.value)) return
  return run(async signal => {
    const queued = await api.copyWordPress(props.siteId, {
      mode, installation_id: props.installationId, destination_site_id: siteId,
    }, signal)
    if (signal.aborted) return
    copyMode.value = undefined
    jobPending.value = true
    jobId.value = queued.id
  }, 'Could not queue the WordPress copy.')
}

</script>

<template>
  <PanelCard :aria-labelledby="titleId">
    <div class="client-heading">
      <h2 :id="titleId">WordPress <span class="mono">{{ path }}</span></h2>
      <button type="button" @click="emit('close')">Close manager</button>
    </div>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data && !data.ready">
        <p>Install WP-CLI to manage this WordPress site.</p>
        <button type="button" :disabled="locked" @click="change({ action: 'prepare' })">Set up WP-CLI</button>
      </template>
      <template v-else-if="data?.ready">
        <div class="client-heading">
          <button type="button" :disabled="locked" @click="change({ action: 'update_core' })">Update WordPress core</button>
          <template v-if="path === '/'">
            <button type="button" :disabled="locked" @click="openCopy('clone')">Clone WordPress</button>
            <button v-if="!stagingFor" type="button" :disabled="locked" @click="openCopy('staging')">Create staging copy</button>
            <button v-if="stagingFor" type="button" :disabled="locked" @click="openCopy('push')">Push to live</button>
          </template>
        </div>
        <form v-if="copyMode" method="post" @submit.prevent="copy">
          <fieldset :disabled="locked">
            <legend>{{ copyMode === 'push' ? 'Push to live' : copyMode === 'staging' ? 'Create staging copy' : 'Clone WordPress' }}</legend>
            <ResourceState :pending="sites.pending.value" :error="sites.error.value" @retry="sites.refresh">
              <template v-if="destinations.length">
                <template v-if="copyMode === 'push'">
                  <p>LUDOM PANEL backs up your account, then replaces WordPress on {{ stagingFor }} with this copy. The push uses another database slot and keeps the former live database.</p>
                  <label><input v-model="confirmed" type="checkbox" required> Replace the live WordPress files and database content</label>
                </template>
                <label v-else class="field">Destination site
                  <select v-model="destination" required>
                    <option :value="undefined" disabled>Select a site</option>
                    <option v-for="site in destinations" :key="site.id" :value="site.id">{{ site.domain }}</option>
                  </select>
                </label>
                <button class="primary" type="submit">{{ copyMode === 'push' ? 'Back up and push' : 'Copy WordPress' }}</button>
              </template>
              <p v-else>{{ copyMode === 'staging' ? 'Create an empty HTTPS subdomain of this site first.' : 'No eligible HTTPS destination sites.' }}</p>
            </ResourceState>
            <button type="button" @click="copyMode = undefined">Cancel</button>
          </fieldset>
        </form>
        <section v-if="data.object_cache" :aria-labelledby="`${titleId}-cache`">
          <h3 :id="`${titleId}-cache`">Redis object cache</h3>
          <p v-if="data.object_cache === 'unavailable'">Enable Redis for this hosting account in Hosted apps and Redis.</p>
          <p v-else-if="data.object_cache === 'occupied'">This installation already has an object-cache drop-in.</p>
          <p v-else-if="data.object_cache === 'needs_reconnect'">Disable the drop-in and enable it again after checking the hosting account’s Redis instance.</p>
          <p v-else>{{ data.object_cache === 'enabled' ? 'Enabled' : 'Disabled' }}</p>
          <div class="client-heading">
            <button v-if="data.object_cache === 'disabled'" type="button" :disabled="locked" @click="change({ action: 'object_cache_enable' })">Enable object cache</button>
            <button v-if="data.object_cache === 'enabled'" type="button" :disabled="locked" @click="change({ action: 'object_cache_flush' })">Flush object cache</button>
            <button v-if="data.object_cache === 'enabled' || data.object_cache === 'needs_reconnect'" type="button" :disabled="locked" @click="change({ action: 'object_cache_disable' })">Disable object cache</button>
          </div>
        </section>
        <div v-if="data.native_updates === 'on'" class="client-heading">
          <p>WordPress native automatic updates are enabled.</p>
          <button type="button" :disabled="locked" @click="change({ action: 'disable_native_updates' })">Disable native updates</button>
        </div>
        <label>
          LUDOM PANEL core automatic updates
          <select :value="data.core_auto_updates" :disabled="locked || (data.native_updates !== 'off' && data.core_auto_updates === 'off')" @change="setCoreAutoUpdates">
            <option v-for="mode in coreModes" :key="mode.value" :value="mode.value">{{ mode.label }}</option>
          </select>
        </label>
        <section v-for="section in sections" :key="section.kind">
          <h3>{{ section.title }}</h3>
          <p v-if="section.kind === 'theme'">Activating a theme deactivates the current theme.</p>
          <DataTable v-if="section.items.length" :label="section.title">
            <thead role="rowgroup">
              <tr role="row">
                <th role="columnheader" scope="col">Name</th><th role="columnheader" scope="col">Status</th><th role="columnheader" scope="col">Version</th>
                <th role="columnheader" scope="col">LUDOM PANEL automatic updates</th>
                <th role="columnheader" scope="col">Actions</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
              <tr v-for="item in section.items" :key="item.name" role="row">
                <th role="rowheader" scope="row">{{ item.name }}</th>
                <td role="cell" data-label="Status">{{ item.status }}</td>
                <td role="cell" data-label="Version">{{ item.version || 'Unknown' }}</td>
                <td role="cell" data-label="Automatic updates">{{ item.scheduled ? 'Enabled' : 'Disabled' }}</td>
                <td role="cell" data-label="Actions">
                  <RowActions :label="`Actions for ${item.name}`">
                    <button
                      v-if="item.status === 'inactive' || (section.kind === 'theme' && item.status === 'parent')"
                      type="button" :disabled="locked"
                      @click="change({ action: 'activate', kind: section.kind, slug: item.name })"
                    >Activate</button>
                    <button
                      v-if="section.kind === 'plugin' && item.status === 'active'"
                      type="button" :disabled="locked"
                      @click="change({ action: 'deactivate', slug: item.name })"
                    >Deactivate</button>
                    <button
                      v-if="item.update_version" type="button" :disabled="locked"
                      @click="change({ action: 'update', kind: section.kind, slug: item.name })"
                    >{{ item.update_version ? `Update to ${item.update_version}` : 'Check and update' }}</button>
                    <button
                      type="button" :disabled="locked || (!item.scheduled && data.native_updates !== 'off')"
                      @click="change({ action: 'auto_updates', kind: section.kind, slug: item.name, enabled: !item.scheduled })"
                    >{{ item.scheduled ? 'Disable' : 'Enable' }} LUDOM PANEL automatic updates</button>
                  </RowActions>
                </td>
              </tr>
            </tbody>
          </DataTable>
          <p v-else>No {{ section.title.toLowerCase() }} installed.</p>
          <form class="client-heading" @submit.prevent="change({ action: 'install', kind: section.kind, slug: slugs[section.kind] })">
            <label>
              WordPress.org {{ section.kind }} slug
              <input v-model="slugs[section.kind]" required maxlength="100" pattern="[a-z0-9][a-z0-9_\-]{0,99}" :disabled="locked">
            </label>
            <button type="submit" :disabled="locked">Install {{ section.kind }}</button>
          </form>
        </section>
      </template>
    </ResourceState>
    <JobProgress v-if="jobId" :key="jobId" :job-id="jobId" :load-job="job" @settled="settled" />
  </PanelCard>
</template>
