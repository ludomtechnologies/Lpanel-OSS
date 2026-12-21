<script setup lang="ts">
import { t } from '../i18n'
import { computed, ref, watch } from 'vue'

import { useAdminApi, type AdminSchema } from '../../admin/api'
import SettingsField from '../../admin/components/SettingsField.vue'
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
  () => props.status.pending_job_id, t('configuringAuthoritativeDns'), '/dns', () => emit('changed'),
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
  if (!service) return { label: t('powerdnsStatusUnavailable'), tone: 'warning' as const }
  if (!service.active) return { label: t('powerdnsInactive'), tone: 'danger' as const }
  if (!service.ping || !service.paths_secure) return { label: t('powerdnsNeedsAttention'), tone: 'warning' as const }
  return { label: t('powerdnsActive'), tone: 'success' as const }
})

function enable() {
  void run(async (signal) => {
    const job = await api.enableDns(names.value, signal)
    if (!signal.aborted) track(job.job_id, t('enablingAuthoritativeDns'))
  }, t('couldNotQueueDnsEnablement'))
}

function disable() {
  confirmation.value = {
    title: t('disableAuthoritativeDns'),
    message: t('dnsEditingAndPublicationWillStopPublished'),
    action: t('disableDns'),
    danger: true,
    run: () => {
      void run(async (signal) => {
        const job = await api.disableDns(signal)
        if (!signal.aborted) track(job.job_id, t('disablingDnsPublication'))
      }, t('couldNotQueueDnsDisablement'))
    },
  }
}
</script>

<template>
  <section class="admin-surface dns-service" aria-labelledby="authoritative-dns">
    <header class="service-heading">
      <h3 id="authoritative-dns">{{ t('authoritativeDns') }}</h3>
      <StatusPill v-if="status.enabled" :tone="health.tone">{{ health.label }}</StatusPill>
      <StatusPill v-else>{{ t('disabled') }}</StatusPill>
    </header>
    <p v-if="failure" role="alert">{{ failure }}</p>
    <p v-if="status.configuration_error" role="alert">{{ status.configuration_error }}</p>
    <p v-if="listener">{{ forwarded
      ? t('listeningOnForwardedAddress', { listener, publicIp: status.public_ip })
      : t('listeningOnListener', { listener }) }}</p>
    <template v-if="status.enabled">
      <p>{{ t('createTheseRecordtypeRecordsAtTheNameservers', { recordType }) }}</p>
      <dl class="nameserver-records">
        <div v-for="name in status.nameservers" :key="name">
          <dt><code>{{ name }}</code></dt>
          <dd v-if="status.public_ip"><span>{{ recordType }}</span> <code>{{ status.public_ip }}</code></dd>
        </div>
      </dl>
      <p><template v-if="!forwarded">{{ t('allowInboundUdpAndTcpPort53') }} </template>{{ t('afterAZoneIsPublishedCheckDelegation') }} <code>dig +trace your-zone.example NS</code>.</p>
      <div><button type="button" :disabled="busy || tracking" @click="disable">{{ t('disableDns') }}</button></div>
    </template>
    <form v-else class="admin-form" @submit.prevent="enable">
      <p>{{ t('installPowerdnsToPublishZonesForHosted') }}</p>
      <p v-if="!status.public_ip" role="alert">{{ t('configureTheServersPublicIpBeforeEnabling') }}</p>
      <div>
        <SettingsField v-for="(_, index) in nameservers" :key="index" :label="t('nameserver') + (index + 1)">
          <input v-model="nameservers[index]" :aria-label="t('nameserver') + (index + 1)" type="text"
            placeholder="ns1.example.com" maxlength="254" autocomplete="off" spellcheck="false" :disabled="busy || tracking">
        </SettingsField>
      </div>
      <div class="actions">
        <button type="submit" class="primary" :disabled="busy || tracking || !names.length || !status.public_ip">{{ t('enableAuthoritativeDns') }}</button>
        <button v-if="nameservers.length < 8" type="button" :disabled="busy || tracking" @click="nameservers.push('')">{{ t('addNameserver') }}</button>
      </div>
    </form>
  </section>
  <ConfirmDialog v-if="confirmation" :title="confirmation.title" :message="confirmation.message"
    :action="confirmation.action" :danger="confirmation.danger" @close="closeConfirmation" @confirm="confirmAction" />
</template>

<style scoped>
.dns-service { display: grid; gap: var(--space-4); margin-bottom: var(--space-4); }
.service-heading { align-items: center; display: flex; flex-wrap: wrap; gap: var(--space-2); justify-content: space-between; }
.service-heading h3 { margin: 0; }
.dns-service p { margin: 0; }
.nameserver-records { display: grid; gap: .4rem; margin: 0; }
.nameserver-records div { display: flex; flex-wrap: wrap; gap: .4rem 1rem; }
.nameserver-records dt { min-width: min(100%, 14rem); }
.nameserver-records dd { display: flex; gap: .55rem; margin: 0; }
.dns-service code { color: inherit; overflow-wrap: anywhere; }
</style>
