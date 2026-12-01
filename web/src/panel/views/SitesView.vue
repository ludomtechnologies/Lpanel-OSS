<script setup lang="ts">
import { computed, ref } from 'vue'

import ResourceState from '../../shared/components/ResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'

const api = useClientApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(async (signal) => {
  const [accounts, sites] = await Promise.all([api.accounts(signal), api.sites(signal)])
  return { accounts, sites }
}, 'Could not load your sites.')
const available = computed(() => data.value?.accounts.filter(
  (account) => account.status === 'active' && account.site_count < account.plan.max_sites,
) ?? [])
const { busy, run } = useAction()
const accountId = ref<number | ''>('')
const domain = ref('')

function create() {
  const account = available.value.find(({ id }) => id === accountId.value)
  if (pending.value || !account || !domain.value) return
  const body = { account_id: account.id, domain: domain.value }
  void run(async (signal) => {
    await api.createSite(body, signal)
    if (signal.aborted) return
    domain.value = ''
    toast.show('Site created.')
    await refresh()
  }, 'Could not create the site.')
}

function remove(site: ClientSchema['SiteView']) {
  if (pending.value || busy.value || !globalThis.confirm(`Delete the site for ${site.domain}?`)) return
  void run(async (signal) => {
    await api.deleteSite(site.id, signal)
    if (signal.aborted) return
    toast.show('Site deleted.')
    await refresh()
  }, 'Could not delete the site.')
}
</script>

<template>
  <section aria-labelledby="sites-title">
    <div class="client-heading">
      <h2 id="sites-title">Sites</h2>
      <button type="button" :disabled="pending || busy" @click="refresh">Refresh</button>
    </div>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <form v-if="available.length" class="client-surface client-form" @submit.prevent="create">
        <h3>Add a site</h3>
        <fieldset :disabled="busy">
          <label class="field">Account
            <select v-model="accountId" required>
              <option value="" disabled>Select an account</option>
              <option v-for="account in available" :key="account.id" :value="account.id">{{ account.username }}</option>
            </select>
          </label>
          <label class="field">Domain<input v-model.trim="domain" required maxlength="253" placeholder="example.com"></label>
          <button class="primary" type="submit">Create site</button>
        </fieldset>
      </form>
      <p v-else class="client-surface">No active account has room for another site.</p>

      <div v-if="data?.sites.length" class="client-table">
        <table aria-label="Sites">
          <thead><tr><th scope="col">Domain</th><th scope="col">Account</th><th scope="col">PHP</th><th scope="col">Aliases</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            <tr v-for="site in data.sites" :key="site.id">
              <th scope="row">{{ site.domain }}</th>
              <td>{{ data.accounts.find(({ id }) => id === site.account_id)?.username || '—' }}</td>
              <td>{{ site.php_version }}</td><td>{{ site.aliases.join(', ') || '—' }}</td>
              <td><button type="button" :disabled="busy" :aria-label="`Delete ${site.domain}`" @click="remove(site)">Delete</button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="client-surface">You have no sites yet.</p>
    </ResourceState>
  </section>
</template>
