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

const props = defineProps<{ siteId: number; path: string; installationId: string }>()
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
        </div>
        <div v-if="data.native_updates === 'on'" class="client-heading">
          <p>WordPress native automatic updates are enabled.</p>
          <button type="button" :disabled="locked" @click="change({ action: 'disable_native_updates' })">Disable native updates</button>
        </div>
        <label>
          Lpanel core automatic updates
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
                <th scope="col">Name</th><th scope="col">Status</th><th scope="col">Version</th>
                <th scope="col">Lpanel automatic updates</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
              <tr v-for="item in section.items" :key="item.name" role="row">
                <th scope="row">{{ item.name }}</th>
                <td data-label="Status">{{ item.status }}</td>
                <td data-label="Version">{{ item.version || 'Unknown' }}</td>
                <td data-label="Automatic updates">{{ item.scheduled ? 'Enabled' : 'Disabled' }}</td>
                <td data-label="Actions">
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
                    >{{ item.scheduled ? 'Disable' : 'Enable' }} Lpanel automatic updates</button>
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
