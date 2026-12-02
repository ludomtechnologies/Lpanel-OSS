<script setup lang="ts">
import { watch } from 'vue'
import { RouterLink } from 'vue-router'

import ResourceState from '../../shared/components/ResourceState.vue'
import { formatDate, useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'

const api = useClientApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.sites, 'Could not load certificate status.', { keepDataOnError: true })
const { busy, run } = useAction()

function issuancePending(site: ClientSchema['SiteView']) {
  return Boolean(site.ssl_issue_pending || site.ssl_pending || site.ssl_job?.pending)
}

watch([data, pending, busy], ([sites, loading, issuing], _previous, onCleanup) => {
  if (loading || issuing || !sites?.some(issuancePending)) return
  const timer = globalThis.setTimeout(refresh, 3_000)
  onCleanup(() => globalThis.clearTimeout(timer))
})

function issue(site: ClientSchema['SiteView']) {
  if (pending.value || issuancePending(site)) return
  void run(async (signal) => {
    const { job_id } = await api.issueSsl(site.id, signal)
    if (signal.aborted) return
    data.value = data.value?.map(
      (item) => item.id === site.id
        ? { ...item, ssl_issue_pending: true, ssl_job: { id: job_id, pending: true } }
        : item,
    ) ?? null
    toast.show('SSL issuance queued.')
  }, 'Could not issue SSL.')
}
</script>

<template>
  <section aria-labelledby="ssl-title">
    <div class="client-heading">
      <h2 id="ssl-title">SSL</h2>
      <button type="button" :disabled="pending || busy" @click="refresh">Refresh</button>
    </div>
    <p v-if="data && error" class="error" role="alert">{{ error }}</p>
    <ResourceState :pending="pending && !data" :error="data ? '' : error" @retry="refresh">
      <div v-if="data?.length" class="client-table">
        <table aria-label="Site certificates">
          <thead><tr><th scope="col">Domain</th><th scope="col">SSL status</th><th scope="col">Certificate expires</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            <tr v-for="site in data" :key="site.id">
              <th scope="row">{{ site.domain }}</th>
              <td>{{ site.ssl_enabled ? 'Enabled' : 'Disabled' }}</td>
              <td>{{ formatDate(site.certificate_expires_at) }}</td>
              <td>
                <div class="actions">
                  <button type="button" :disabled="busy || pending || issuancePending(site)" @click="issue(site)">{{ site.ssl_enabled ? 'Reissue SSL' : 'Issue SSL' }}</button>
                  <RouterLink v-if="site.ssl_job" :to="{ name: 'job', params: { id: site.ssl_job.id } }">View SSL job</RouterLink>
                  <span v-if="issuancePending(site)">SSL issuance in progress.</span>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="client-surface">Add a site before issuing an SSL certificate.</p>
    </ResourceState>
  </section>
</template>
