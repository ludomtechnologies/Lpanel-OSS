<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'

import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { formatDate, splitLines, useAction, useResource } from '../resource'
import ResourceState from '../../shared/components/ResourceState.vue'

const api = useAdminApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.sites, 'Could not load sites.')
const system = useResource(api.system, 'Could not load installed PHP versions.')
const { busy, run } = useAction()
const editing = ref<{ site: AdminSchema['AdminSiteView']; php: string; aliases: string } | null>(null)
const job = ref<string | null>(null)
const versions = computed(() => {
  const installed = system.data.value?.php_versions
  if (!installed?.length || !editing.value) return []
  return [...new Set([editing.value.site.php_version, ...installed])]
})

function edit(site: AdminSchema['AdminSiteView']) {
  editing.value = { site, php: site.php_version, aliases: site.aliases.join('\n') }
}

function save() {
  if (!editing.value) return
  const draft = editing.value
  const { site, php, aliases } = draft
  void run(async (signal) => {
    if (php !== site.php_version) {
      draft.site = await api.setSitePhp(site.id, { php_version: php }, signal)
    }
    if (signal.aborted) return
    const names = splitLines(aliases)
    if (names.length !== site.aliases.length || names.some((name, index) => name !== site.aliases[index])) {
      draft.site = await api.setSiteAliases(site.id, { aliases: names }, signal)
    }
    if (signal.aborted) return
    editing.value = null
    toast.show('Site saved.')
    await refresh()
  }, 'Could not save the site.')
}

function issue(site: AdminSchema['AdminSiteView']) {
  void run(async (signal) => {
    const result = await api.issueSsl(site.id)
    if (signal.aborted) return
    job.value = String(result.id)
    toast.show('SSL issuance queued.')
  }, 'Could not issue SSL.')
}
</script>

<template>
  <section>
    <div class="section-heading">
      <h2>Sites</h2>
      <button type="button" :disabled="busy || pending || !!editing" @click="refresh">Refresh</button>
    </div>
    <p v-if="job" class="admin-banner" role="status">
      SSL issuance queued. <RouterLink :to="{ name: 'job', params: { id: job } }">View job #{{ job }}</RouterLink>
    </p>
    <form v-if="editing" class="admin-surface admin-form" @submit.prevent="save">
      <h3>Edit {{ editing.site.domain }}</h3>
      <fieldset :disabled="busy">
        <label class="field">PHP version
          <select v-if="versions.length" v-model="editing.php">
            <option v-for="version in versions" :key="version">{{ version }}</option>
          </select>
          <input v-else v-model.trim="editing.php" required pattern="[0-9]+\.[0-9]+">
        </label>
        <label class="field">Aliases (one domain per line)<textarea v-model="editing.aliases" rows="4" /></label>
        <div class="actions">
          <button class="primary" type="submit">Save site</button>
          <button type="button" @click="editing = null">Cancel</button>
        </div>
      </fieldset>
    </form>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-if="data?.length" class="table-scroll">
        <table aria-label="Sites">
          <thead>
            <tr>
              <th scope="col">Domain</th><th scope="col">Account ID</th><th scope="col">PHP</th>
              <th scope="col">Aliases</th><th scope="col">SSL</th><th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="site in data" :key="site.id">
              <th scope="row">{{ site.domain }}</th><td>{{ site.account_id }}</td><td>{{ site.php_version }}</td>
              <td>{{ site.aliases.join(', ') || '—' }}</td>
              <td>
                {{ site.ssl_enabled ? 'Enabled' : 'Disabled' }}
                <small v-if="site.certificate?.expires_at">Expires {{ formatDate(site.certificate?.expires_at) }}</small>
              </td>
              <td>
                <div class="actions">
                  <button type="button" :disabled="busy || !!editing" @click="edit(site)">Edit</button>
                  <button type="button" :disabled="busy || !!editing" @click="issue(site)">Issue SSL</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="admin-empty">No sites.</p>
    </ResourceState>
  </section>
</template>
