<script setup lang="ts">
import { ref } from 'vue'
import { ApiError } from '../../shared/api/panel'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi, type ClientDatabase } from '../api'

const { database } = defineProps<{ database: ClientDatabase }>()
defineEmits<{ close: [] }>()
const api = useClientApi()
const { data, pending, error, refresh } = useResource(
  (signal) => api.remoteMysql(database.id, signal),
  'Could not load remote MySQL access.',
)
const { busy, run } = useAction()
const source = ref('')

function save(address: string, add: boolean) {
  const current = data.value
  if (!current || pending.value) return
  void run(async (signal) => {
    try {
      const updated = await api.saveRemoteMysql(database.id, {
        source: address, add, expected_revision: current.revision,
      }, signal)
      if (!signal.aborted) {
        data.value = updated
        if (add) source.value = ''
      }
    } catch (failure) {
      if (!signal.aborted && failure instanceof ApiError && failure.status === 409) await refresh()
      throw failure
    }
  }, 'Could not save remote MySQL sources.')
}

function downloadCertificate() {
  if (!data.value?.certificate) return
  const file = new globalThis.Blob([data.value.certificate], { type: 'application/x-pem-file' })
  const url = globalThis.URL.createObjectURL(file)
  const link = globalThis.document.createElement('a')
  link.href = url
  link.download = 'mariadb-server.pem'
  link.click()
  globalThis.setTimeout(() => globalThis.URL.revokeObjectURL(url), 1000)
}
</script>

<template>
  <section class="client-surface client-form" aria-labelledby="remote-mysql-title">
    <h3 id="remote-mysql-title">Remote access for {{ database.name }}</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p v-if="!data.enabled">Remote MySQL access is disabled on this server.</p>
        <p v-else-if="!data.limit">Your plan does not allow new remote MySQL sources.</p>
        <p v-else>{{ data.used }} of {{ data.limit }} source rules are in use for this hosting account.</p>
        <p v-if="data.host">
          Connect to <code>{{ data.host }}</code> on port <code>3306</code> as
          <code>{{ database.db_user }}</code> with your database password. Require TLS and verify the server
          certificate.
        </p>
        <button v-if="data.certificate" type="button" @click="downloadCertificate">Download TLS certificate</button>
        <ul v-if="data.sources.length">
          <li v-for="address in data.sources" :key="address" class="actions">
            <code>{{ address }}</code>
            <button type="button" :aria-label="`Remove ${address}`" :disabled="busy"
              @click="save(address, false)">Remove</button>
          </li>
        </ul>
        <p v-else>No remote sources are allowed for this database.</p>
        <form v-if="data.can_add" @submit.prevent="save(source, true)">
          <label class="field">Source IP or IPv4 CIDR
            <input v-model.trim="source" required maxlength="49" placeholder="198.51.100.24 or 198.51.100.0/24"
              :disabled="busy" spellcheck="false">
          </label>
          <button class="primary" type="submit" :disabled="busy || !source">Add source</button>
        </form>
      </template>
    </ResourceState>
    <button type="button" :disabled="busy" @click="$emit('close')">Close remote access</button>
  </section>
</template>
