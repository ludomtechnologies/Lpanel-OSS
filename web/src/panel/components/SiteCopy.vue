<script setup lang="ts">
import { t } from '../../shared/i18n'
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
  get both() { return t('filesAndDatabases') },
  get files() { return t('filesOnly') },
  get database() { return t('databasesOnly') },
}
const databaseIds = ref<string[]>([])
const confirmed = ref(false)
const jobId = ref('')
const { busy, run } = useAction()
const databases = useResource(
  signal => mode.value && mode.value !== 'push' ? api.databases(signal) : Promise.resolve([]),
  t('couldNotLoadDatabases'),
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
  }, t('couldNotQueueTheSiteCopy'))
}
</script>

<template>
  <section class="client-surface">
    <h3 id="site-copy">{{ t('stagingAndCloning') }}</h3>
    <div class="client-heading">
      <template v-if="!site.staging_for_site_id">
        <button type="button" :disabled="busy" @click="openCopy('staging')">{{ t('createStagingCopy') }}</button>
        <button type="button" :disabled="busy" @click="openCopy('clone')">{{ t('cloneSite') }}</button>
      </template>
      <button v-else-if="live && pushParts.length" type="button" :disabled="busy" @click="openCopy('push')">{{ t('pushStagingToLive') }}</button>
    </div>
    <p v-if="jobId" role="status">
      {{ t('siteCopyQueued') }} <RouterLink :to="{ name: 'job', params: { id: jobId } }">{{ t('viewJob') }}</RouterLink>
    </p>
    <form v-if="mode" @submit.prevent="submit">
      <fieldset :disabled="busy">
        <legend>{{ mode === 'staging' ? t('stagingCopy') : mode === 'clone' ? t('siteClone') : t('pushToLive') }}</legend>
        <template v-if="mode === 'staging'">
          <label class="field">{{ t('stagingSubdomain') }}
            <input v-model="domain" required maxlength="253" />
          </label>
          <p>{{ t('newSubdomainsNeedAdministratorApprovalBeforeThe') }}</p>
          <label class="field">{{ t('stagingPassword') }}
            <input v-model="password" type="password" autocomplete="new-password" required minlength="12" maxlength="72" />
          </label>
          <p>{{ t('enableHttpsOnTheStagingSiteTo') }} <code>staging</code> {{ t('andThisPasswordExistingRootProtectionKeeps') }}</p>
        </template>
        <label v-if="mode === 'clone'" class="field">{{ t('emptyDestinationSite') }}
          <select v-model="destination" required>
            <option :value="undefined" disabled>{{ t('chooseASite') }}</option>
            <option v-for="candidate in candidates" :key="candidate.id" :value="candidate.id">{{ candidate.domain }}</option>
          </select>
        </label>
        <template v-if="mode === 'push'">
          <p>{{ t('thePanelBacksUpDomainBeforeReplacing', { domain: live?.domain }) }}</p>
          <label class="field">{{ t('partsToPush') }}
            <select v-model="parts">
              <option v-for="part in pushParts" :key="part" :value="part">{{ partLabels[part] }}</option>
            </select>
          </label>
          <p v-if="parts !== 'files'">{{ t('pushingDatabasesUsesAvailableDatabaseSlotsAnd') }}</p>
          <label><input v-model="confirmed" type="checkbox" required /> {{ t('replaceTheSelectedPartsOfDomain', { domain: live?.domain }) }}</label>
        </template>
        <template v-else>
          <label class="field">{{ t('partsToCopy') }}
            <select v-model="parts">
              <option value="both">{{ t('filesAndDatabases') }}</option>
              <option value="files">{{ t('filesOnlyStaticSites') }}</option>
            </select>
          </label>
          <p v-if="parts === 'files'">{{ t('useThisForSitesThatServeStatic') }}</p>
        </template>
        <ResourceState v-if="mode !== 'push' && parts === 'both'" :pending="databases.pending.value" :error="databases.error.value" @retry="databases.refresh">
          <p>{{ t('selectTheDatabasesUsedByTheApplications') }}</p>
          <fieldset v-if="readyDatabases.length">
            <legend>{{ t('databasesUsedByThisSite') }}</legend>
            <label v-for="db in readyDatabases" :key="db.id">
              <input v-model="databaseIds" type="checkbox" :value="db.id"
                :disabled="databaseIds.length >= 8 && !databaseIds.includes(db.id)" />
              {{ db.name }}
            </label>
          </fieldset>
        </ResourceState>
        <div class="client-heading">
          <button class="primary" type="submit" :disabled="mode !== 'push' && parts === 'both' && (databases.pending.value || !!databases.error.value)">
            {{ mode === 'staging' ? t('createStagingCopy') : mode === 'clone' ? t('cloneSite') : t('backUpAndPush') }}
          </button>
          <button type="button" @click="mode = undefined; password = ''">{{ t('cancel') }}</button>
        </div>
      </fieldset>
    </form>
  </section>
</template>
