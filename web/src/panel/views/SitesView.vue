<script setup lang="ts">
import { computed, ref } from 'vue'

import ResourceState from '../../shared/components/ResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'
import InstallAppWizard from '../components/InstallAppWizard.vue'

const pendingLabels: Record<NonNullable<ClientSchema['SiteView']['pending_action']>, string> = {
  create: 'Creation pending',
  delete: 'Deletion pending',
  set_php: 'PHP change pending',
  set_aliases: 'Alias change pending',
}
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
const editing = ref<ClientSchema['SiteView'] | null>(null)
const installing = ref<ClientSchema['SiteView'] | null>(null)
const phpVersion = ref('')

function closeInstaller() {
  installing.value = null
  void refresh()
}

function editPhp(site: ClientSchema['SiteView']) {
  editing.value = site
  phpVersion.value = site.php_version
}

function savePhp() {
  const site = editing.value
  const version = phpVersion.value
  if (pending.value || !site || !version || version === site.php_version) return
  void run(async (signal) => {
    await api.setSitePhp(site.id, { php_version: version }, signal)
    if (signal.aborted) return
    editing.value = null
    toast.show('Account PHP version updated.')
    await refresh()
  }, 'Could not change the PHP version.')
}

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
    <InstallAppWizard v-if="installing" :site="installing" @close="closeInstaller" />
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
          <p>An administrator must approve the domain for this account before you can add it.</p>
          <button class="primary" type="submit">Create site</button>
        </fieldset>
      </form>
      <p v-else class="client-surface">No active account has room for another site.</p>

      <form v-if="editing" class="client-surface client-form" @submit.prevent="savePhp">
        <h3>Change PHP for {{ editing.domain }}</h3>
        <p>This changes the PHP-FPM version for every site on the account.</p>
        <fieldset :disabled="busy">
          <label class="field">Installed PHP version
            <input v-model.trim="phpVersion" required pattern="[0-9]+\.[0-9]+" maxlength="255" placeholder="8.3">
          </label>
          <div class="actions">
            <button class="primary" type="submit" :disabled="phpVersion === editing.php_version">Save PHP version</button>
            <button type="button" @click="editing = null">Cancel</button>
          </div>
        </fieldset>
      </form>
      <div v-if="data?.sites.length" class="client-table">
        <table aria-label="Sites">
          <thead><tr><th scope="col">Domain</th><th scope="col">Account</th><th scope="col">PHP</th><th scope="col">Aliases</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            <tr v-for="site in data.sites" :key="site.id">
              <th scope="row">
                {{ site.domain }}
                <small v-if="site.pending_action">{{ pendingLabels[site.pending_action] }}</small>
              </th>
              <td>{{ data.accounts.find(({ id }) => id === site.account_id)?.username || '—' }}</td>
              <td>{{ site.php_version }}</td><td>{{ site.aliases.join(', ') || '—' }}</td>
              <td><div class="actions">
                <button v-if="data.accounts.some(({ id, status }) => id === site.account_id && status === 'active')"
                  type="button" :disabled="busy" :aria-label="`Change PHP for ${site.domain}`" @click="editPhp(site)">Change PHP</button>
                <button v-if="data.accounts.some(({ id, status }) => id === site.account_id && status === 'active')"
                  type="button" :disabled="busy || !!installing" :aria-label="`Install app on ${site.domain}`" @click="installing = site">Install app</button>
                <RouterLink v-if="site.app_install_job_id"
                  :to="{ name: 'job', params: { id: site.app_install_job_id } }"
                  :aria-label="`Installation job for ${site.domain}`">Installation job</RouterLink>
                <button type="button" :disabled="busy || !!editing" :aria-label="`Delete ${site.domain}`" @click="remove(site)">Delete</button>
              </div></td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="client-surface">You have no sites yet.</p>
    </ResourceState>
  </section>
</template>
