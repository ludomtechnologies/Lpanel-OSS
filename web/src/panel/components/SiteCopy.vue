<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'

import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi, type ClientSchema } from '../api'

type CopyRequest = ClientSchema['CopyRequest']
type Site = ClientSchema['SiteView']
const props = defineProps<{ site: Site; sites: Site[] }>()
const api = useClientApi()
const mode = ref<CopyRequest['mode']>()
const destination = ref<number>()
const domain = ref('')
const password = ref('')
type Parts = NonNullable<CopyRequest['parts']>
const parts = ref<Parts>('both')
const pushParts = computed(() => props.site.staging_push_parts ?? [])
const partLabels: Record<Parts, string> = {
  both: 'Files and databases',
  files: 'Files only',
  database: 'Databases only',
}
const databaseIds = ref<string[]>([])
const confirmed = ref(false)
const jobId = ref('')
const { busy, run } = useAction()
const databases = useResource(
  signal => mode.value && mode.value !== 'push' ? api.databases(signal) : Promise.resolve([]),
  'Could not load databases.',
)
const candidates = computed(() => props.sites.filter(site =>
  site.id !== props.site.id && site.account_id === props.site.account_id &&
  !site.pending_action && !site.staging_for_site_id,
))
const live = computed(() => candidates.value.find(site => site.id === props.site.staging_for_site_id))
const readyDatabases = computed(() => databases.data.value?.filter(db =>
  db.account_id === props.site.account_id && !db.pending_action,
) ?? [])

function openCopy(value: CopyRequest['mode']) {
  mode.value = value
  destination.value = undefined
  domain.value = `staging.${props.site.domain}`
  password.value = ''
  parts.value = value === 'push' ? (pushParts.value[0] ?? 'both') : 'both'
  databaseIds.value = []
  confirmed.value = false
  if (value !== 'push') void databases.refresh()
}

function submit() {
  const action = mode.value
  if (!action || busy.value) return
  const body: CopyRequest = { mode: action }
  if (action === 'staging') {
    body.staging_domain = domain.value.trim()
    body.staging_password = password.value
  }
  if (action === 'clone') {
    if (!candidates.value.some(site => site.id === destination.value)) return
    body.destination_site_id = destination.value
  }
  if (action === 'push') {
    if (!confirmed.value || !live.value || !pushParts.value.includes(parts.value)) return
    body.parts = parts.value
  } else {
    body.parts = parts.value
    body.database_ids = parts.value === 'files' ? [] : databaseIds.value
  }
  return run(async signal => {
    const queued = await api.copySite(props.site.id, body, signal)
    if (signal.aborted) return
    jobId.value = queued.job_id
    password.value = ''
    mode.value = undefined
  }, 'Could not queue the site copy.')
}
</script>

<template>
  <section class="client-surface">
    <h3 id="site-copy">Staging and cloning</h3>
    <div class="client-heading">
      <template v-if="!site.staging_for_site_id">
        <button type="button" :disabled="busy" @click="openCopy('staging')">Create staging copy</button>
        <button type="button" :disabled="busy" @click="openCopy('clone')">Clone site</button>
      </template>
      <button v-else-if="live && pushParts.length" type="button" :disabled="busy" @click="openCopy('push')">Push staging to live</button>
    </div>
    <p v-if="jobId" role="status">
      Site copy queued. <RouterLink :to="{ name: 'job', params: { id: jobId } }">View job</RouterLink>
    </p>
    <form v-if="mode" @submit.prevent="submit">
      <fieldset :disabled="busy">
        <legend>{{ mode === 'staging' ? 'Staging copy' : mode === 'clone' ? 'Site clone' : 'Push to live' }}</legend>
        <template v-if="mode === 'staging'">
          <label class="field">Staging subdomain
            <input v-model="domain" required maxlength="253" />
          </label>
          <p>New subdomains need administrator approval before the panel can create them.</p>
          <label class="field">Staging password
            <input v-model="password" type="password" autocomplete="new-password" required minlength="12" maxlength="72" />
          </label>
          <p>Enable HTTPS on the staging site to open it. New protection uses the username <code>staging</code> and this password. Existing root protection keeps its current credentials.</p>
        </template>
        <label v-if="mode === 'clone'" class="field">Empty destination site
          <select v-model="destination" required>
            <option :value="undefined" disabled>Choose a site</option>
            <option v-for="candidate in candidates" :key="candidate.id" :value="candidate.id">{{ candidate.domain }}</option>
          </select>
        </label>
        <template v-if="mode === 'push'">
          <p>The panel backs up {{ live?.domain }} before replacing the selected parts. Live requests pause during the switch.</p>
          <label class="field">Parts to push
            <select v-model="parts">
              <option v-for="part in pushParts" :key="part" :value="part">{{ partLabels[part] }}</option>
            </select>
          </label>
          <p v-if="parts !== 'files'">Pushing databases uses available database slots and keeps the previous databases.</p>
          <label><input v-model="confirmed" type="checkbox" required /> Replace the selected parts of {{ live?.domain }}.</label>
        </template>
        <template v-else>
          <label class="field">Parts to copy
            <select v-model="parts">
              <option value="both">Files and databases</option>
              <option value="files">Files only (static sites)</option>
            </select>
          </label>
          <p v-if="parts === 'files'">Use this for sites that serve static files. Applications need a supported database configuration and a separate database copy.</p>
        </template>
        <ResourceState v-if="mode !== 'push' && parts === 'both'" :pending="databases.pending.value" :error="databases.error.value" @retry="databases.refresh">
          <p>Select the databases used by the applications in this site. Leave the list empty only for Laravel sites using local SQLite.</p>
          <fieldset v-if="readyDatabases.length">
            <legend>Databases used by this site</legend>
            <label v-for="db in readyDatabases" :key="db.id">
              <input v-model="databaseIds" type="checkbox" :value="db.id"
                :disabled="databaseIds.length >= 8 && !databaseIds.includes(db.id)" />
              {{ db.name }}
            </label>
          </fieldset>
        </ResourceState>
        <div class="client-heading">
          <button class="primary" type="submit" :disabled="mode !== 'push' && parts === 'both' && (databases.pending.value || !!databases.error.value)">
            {{ mode === 'staging' ? 'Create staging copy' : mode === 'clone' ? 'Clone site' : 'Back up and push' }}
          </button>
          <button type="button" @click="mode = undefined; password = ''">Cancel</button>
        </div>
      </fieldset>
    </form>
  </section>
</template>
