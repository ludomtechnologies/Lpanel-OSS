<script setup lang="ts">
import { ref } from 'vue'
import { RouterLink } from 'vue-router'

import ResourceState from '../../shared/components/ResourceState.vue'
import { formatDate, useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'

const api = useClientApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.sites, 'Could not load certificate status.')
const { busy, run } = useAction()
const jobs = ref(new Map<number, string>())

function issue(site: ClientSchema['SiteView']) {
  void run(async (signal) => {
    const { job_id } = await api.issueSsl(site.id, signal)
    if (signal.aborted) return
    jobs.value.set(site.id, job_id)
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
    <ResourceState :pending="pending" :error="error" @retry="refresh">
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
                  <button type="button" :disabled="busy" @click="issue(site)">{{ site.ssl_enabled ? 'Reissue SSL' : 'Issue SSL' }}</button>
                  <RouterLink v-if="jobs.has(site.id)" :to="{ name: 'job', params: { id: jobs.get(site.id) } }">View SSL job</RouterLink>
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
