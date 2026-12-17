<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import { useAdminApi, type AdminSchema } from '../../admin/api'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import StatusPill from '../components/StatusPill.vue'
import { useConfirmation } from '../confirmation'
import { useAction } from '../resource'
import { useManagedTerminalJob } from '../terminal-jobs'

const props = defineProps<{ status: AdminSchema['DnsSetupStatus'] }>()
const emit = defineEmits<{ changed: [] }>()
const api = useAdminApi()
const { busy, run } = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const { track, tracking, failure } = useManagedTerminalJob(
  () => props.status.pending_job_id, 'Configuring authoritative DNS', '/dns', () => emit('changed'),
)
const nameservers = ref<string[]>([])
watch(() => props.status.nameservers.join(' '), () => {
  nameservers.value = props.status.nameservers.length ? [...props.status.nameservers] : ['', '']
}, { immediate: true })
const names = computed(() => nameservers.value.map((name) => name.trim()).filter(Boolean))
const recordType = computed(() => props.status.public_ip?.includes(':') ? 'AAAA' : 'A')
const listener = computed(() => props.status.powerdns?.listen_ip)
const forwarded = computed(() => listener.value && props.status.public_ip && listener.value !== props.status.public_ip)
const health = computed(() => {
  const service = props.status.powerdns
  if (!service) return { label: 'PowerDNS status unavailable', tone: 'warning' as const }
  if (!service.active) return { label: 'PowerDNS inactive', tone: 'danger' as const }
  if (!service.ping || !service.paths_secure) return { label: 'PowerDNS needs attention', tone: 'warning' as const }
  return { label: 'PowerDNS active', tone: 'success' as const }
})

function enable() {
  void run(async (signal) => {
    const job = await api.enableDns(names.value, signal)
    if (!signal.aborted) track(job.job_id, 'Enabling authoritative DNS')
  }, 'Could not queue DNS enablement.')
}

function disable() {
  confirmation.value = {
    title: 'Disable authoritative DNS?',
    message: 'DNS editing and publication will stop. Published zones will continue serving.',
    action: 'Disable DNS',
    danger: true,
    run: () => {
      void run(async (signal) => {
        const job = await api.disableDns(signal)
        if (!signal.aborted) track(job.job_id, 'Disabling DNS publication')
      }, 'Could not queue DNS disablement.')
    },
  }
}
</script>

<template>
  <section class="card dns-service" aria-labelledby="authoritative-dns">
    <header class="service-heading">
      <h2 id="authoritative-dns">Authoritative DNS</h2>
      <StatusPill v-if="status.enabled" :tone="health.tone">{{ health.label }}</StatusPill>
      <StatusPill v-else>Disabled</StatusPill>
    </header>
    <p v-if="failure" role="alert">{{ failure }}</p>
    <p v-if="status.configuration_error" role="alert">{{ status.configuration_error }}</p>
    <p v-if="listener">Listening on {{ listener }}<template v-if="forwarded"> (public {{ status.public_ip }}) - forward UDP/TCP 53 on your router</template></p>
    <template v-if="status.enabled">
      <p>Create these {{ recordType }} records at the nameservers’ parent DNS provider. Set them to DNS only.</p>
      <dl class="nameserver-records">
        <div v-for="name in status.nameservers" :key="name">
          <dt><code>{{ name }}</code></dt>
          <dd v-if="status.public_ip"><span>{{ recordType }}</span> <code>{{ status.public_ip }}</code></dd>
        </div>
      </dl>
      <p><template v-if="!forwarded">Allow inbound UDP and TCP port 53. </template>After a zone is published, check delegation with <code>dig +trace your-zone.example NS</code>.</p>
      <div><button type="button" :disabled="busy || tracking" @click="disable">Disable DNS</button></div>
    </template>
    <form v-else class="dns-enable" @submit.prevent="enable">
      <p>Install PowerDNS to publish zones for hosted domains. Use nameserver hostnames in a domain you manage externally.</p>
      <p v-if="!status.public_ip" role="alert">Configure the server’s public IP before enabling DNS.</p>
      <div class="nameserver-fields">
        <label v-for="(_, index) in nameservers" :key="index" class="field">
          Nameserver {{ index + 1 }}
          <input v-model="nameservers[index]" :aria-label="'Nameserver ' + (index + 1)" type="text"
            placeholder="ns1.example.com" maxlength="254" autocomplete="off" spellcheck="false" :disabled="busy || tracking">
        </label>
      </div>
      <div class="actions">
        <button type="submit" class="primary" :disabled="busy || tracking || !names.length || !status.public_ip">Enable authoritative DNS</button>
        <button v-if="nameservers.length < 8" type="button" :disabled="busy || tracking" @click="nameservers.push('')">Add nameserver</button>
      </div>
    </form>
  </section>
  <ConfirmDialog v-if="confirmation" :title="confirmation.title" :message="confirmation.message"
    :action="confirmation.action" :danger="confirmation.danger" @close="closeConfirmation" @confirm="confirmAction" />
</template>

<style scoped>
.dns-service { display: grid; gap: .85rem; margin-bottom: 1rem; padding: 1.2rem 1.25rem; }
.service-heading { align-items: center; display: flex; flex-wrap: wrap; gap: .6rem; justify-content: space-between; }
.service-heading h2 { font-size: 1.15rem; margin: 0; }
.dns-service p { margin: 0; }
.dns-enable { display: grid; gap: .85rem; }
.nameserver-fields { display: grid; gap: .75rem; grid-template-columns: repeat(auto-fit, minmax(min(100%, 15rem), 1fr)); }
.nameserver-fields .field { margin: 0; }
.nameserver-records { display: grid; gap: .4rem; margin: 0; }
.nameserver-records div { display: flex; flex-wrap: wrap; gap: .4rem 1rem; }
.nameserver-records dt { min-width: min(100%, 14rem); }
.nameserver-records dd { display: flex; gap: .55rem; margin: 0; }
.dns-service code { color: inherit; overflow-wrap: anywhere; }
</style>
