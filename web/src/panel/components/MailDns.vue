<script setup lang="ts">
import { ref, watch } from 'vue'

import DataTable from '../../shared/components/DataTable.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi } from '../api'

const props = defineProps<{ siteId: number }>()
const api = useClientApi()
const { data, pending, error, refresh } = useResource(
  (signal) => api.mailDns(props.siteId, signal), 'Could not load mail DNS records.', { keepDataOnError: true },
)
const rotation = useAction()
const checker = useAction()
const clipboard = useAction()
const copied = ref('')
const checks = ref<Awaited<ReturnType<typeof api.checkMailDns>>>()
const labels = { pass: 'Pass', warn: 'Warning', fail: 'Fail' }
const dnsStatus = {
  external: 'Add these TXT records at your DNS provider.',
  publishing: 'The panel is publishing the TXT records to your hosted DNS zone.',
  managed: 'These TXT records are published in your hosted DNS zone.',
  conflict: 'Review your DNS zone for conflicting records, space for new records, or publication errors.',
}

watch([data, pending, error], ([current, loading, failure], _previous, cleanup) => {
  if (loading || failure || !current) return
  if (current.signing !== 'pending' && !current.pending_selector && current.dns_mode !== 'publishing') return
  const timer = globalThis.setTimeout(() => void refresh(), 10_000)
  cleanup(() => globalThis.clearTimeout(timer))
})

async function rotate() {
  await rotation.run(async (signal) => {
    data.value = await api.rotateMailDkim(props.siteId, signal)
    checks.value = undefined
  }, 'Could not request DKIM rotation.')
}

async function check() {
  await checker.run(async (signal) => {
    checks.value = await api.checkMailDns(props.siteId, signal)
  }, 'Could not check public mail DNS.')
}

async function copy(name: string, value: string) {
  await clipboard.run(async () => {
    await globalThis.navigator.clipboard.writeText(value)
    copied.value = name
  }, 'Could not copy the TXT value.')
}
</script>

<template>
  <section class="client-surface client-form" aria-labelledby="mail-dns-title">
    <h3 id="mail-dns-title">Mail DNS and deliverability</h3>
    <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
      <template v-if="data">
        <p>{{ dnsStatus[data.dns_mode] }}</p>
        <p v-if="data.active_selector">Active DKIM selector <strong>{{ data.active_selector }}</strong></p>
        <p v-if="data.pending_selector">
          DKIM will switch to <strong>{{ data.pending_selector }}</strong> after its public key is visible in public DNS.
        </p>
        <p v-if="data.signing === 'disabled'">Ask your administrator to enable Rspamd for DKIM signing.</p>
        <p v-else-if="data.signing === 'unsupported'">This domain is too long for a DKIM selector.</p>
        <p v-else-if="data.signing === 'error'">DKIM setup could not finish. The panel will retry.</p>
        <p v-else-if="data.signing === 'pending' && !data.pending_selector">Preparing DKIM signing.</p>
        <DataTable label="Mail DNS records">
          <thead role="rowgroup"><tr role="row">
            <th scope="col" role="columnheader">Name</th>
            <th scope="col" role="columnheader">Type</th>
            <th scope="col" role="columnheader">TTL</th>
            <th scope="col" role="columnheader">Value</th>
          </tr></thead>
          <tbody role="rowgroup">
            <tr v-for="record in data.records" :key="record.name" role="row">
              <th scope="row" role="rowheader" class="mail-dns-name">{{ record.name }}</th>
              <td role="cell" data-label="Type">{{ record.type }}</td>
              <td role="cell" data-label="TTL">{{ record.ttl }}</td>
              <td role="cell" data-label="Value">
                <textarea readonly :aria-label="`TXT value for ${record.name}`" :value="record.value" rows="2" />
                <button type="button" :aria-label="`Copy TXT value for ${record.name}`" @click="copy(record.name, record.value)">Copy</button>
                <small v-if="record.expires_at">Keep until {{ new Date(record.expires_at * 1000).toLocaleString() }}</small>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p v-if="copied" role="status">Copied the TXT value for {{ copied }}</p>
        <div class="mail-dns-actions">
          <button type="button" :disabled="checker.busy.value" @click="check">Check deliverability</button>
          <button v-if="data.can_rotate" type="button" :disabled="rotation.busy.value" @click="rotate">Rotate DKIM key</button>
          <button type="button" :disabled="pending" @click="refresh">Refresh records</button>
        </div>
        <DataTable v-if="checks" label="Public DNS results" aria-live="polite">
          <thead role="rowgroup"><tr role="row">
            <th scope="col" role="columnheader">Record</th>
            <th scope="col" role="columnheader">Status</th>
            <th scope="col" role="columnheader">Result</th>
          </tr></thead>
          <tbody role="rowgroup">
            <tr v-for="item in checks" :key="`${item.kind}:${item.name}`" role="row">
              <th scope="row" role="rowheader" class="mail-dns-name">{{ item.kind }} · {{ item.name }}</th>
              <td role="cell" data-label="Status">{{ labels[item.status] }}</td>
              <td role="cell" data-label="Result">{{ item.message }}</td>
            </tr>
          </tbody>
        </DataTable>
      </template>
    </ResourceState>
  </section>
</template>

<style scoped>
.mail-dns-name {
  overflow-wrap: anywhere;
}
textarea {
  width: 100%;
  min-width: min(15rem, 100%);
  resize: vertical;
}
small {
  display: block;
}
.mail-dns-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
}
</style>
