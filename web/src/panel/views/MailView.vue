<script setup lang="ts">
import { computed, inject, ref, watch } from 'vue'
import { routerKey } from 'vue-router'

import EmptyState from '../../shared/components/EmptyState.vue'
import OpenWebmail from '../components/OpenWebmail.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useResource } from '../../shared/resource'
import MailEditor from '../components/MailEditor.vue'
import MailDns from '../components/MailDns.vue'
import MailLists from '../components/MailLists.vue'
import MailTracking from '../components/MailTracking.vue'
import { useClientApi, type ClientSchema } from '../api'
import { smtpSettings } from '../email-flow'

const props = defineProps<{ openDns?: boolean }>()
const api = useClientApi()
const router = inject(routerKey, null)
const { data, pending, error, refresh } = useResource(api.mail, 'Could not load mail domains.', { keepDataOnError: true })
const selection = ref<number>()
const showTracking = ref(false)
const showDns = ref(false)
const trackingKey = ref(0)
const domain = computed(() => data.value?.domains.find(({ site_id }) => site_id === selection.value) ?? data.value?.domains[0])
const canTrack = computed(() => domain.value?.authorized && domain.value.state === 'applied' && domain.value.mailboxes.length > 0)
const canCheckDns = computed(() => domain.value && canCheckDomainDns(domain.value))

function canCheckDomainDns(item: ClientSchema['MailView']) {
  return item.authorized && item.can_clear && item.state === 'applied'
}

watch([() => props.openDns, data], ([open, mail]) => {
  if (!open || !mail?.enabled) return
  const eligible = canCheckDns.value ? domain.value : mail.domains.find(canCheckDomainDns)
  if (eligible) {
    selection.value = eligible.site_id
    showDns.value = true
  }
}, { immediate: true })

function clearDnsTarget() {
  if (props.openDns && router) void router.replace({ query: router.currentRoute.value.query, hash: '' })
}

function selectDomain(event: globalThis.Event) {
  selection.value = Number((event.target as globalThis.HTMLSelectElement).value)
  clearDnsTarget()
}

function toggleDns() {
  showDns.value = !showDns.value
  if (!showDns.value) clearDnsTarget()
}

watch(domain, () => { trackingKey.value += 1 })

watch(
  () => [domain.value?.state, pending.value, error.value] as const,
  ([state, loading, failure], _previous, cleanup) => {
    if (state !== 'pending' || loading || failure) return
    const timer = globalThis.setTimeout(() => void refresh(), 2000)
    cleanup(() => globalThis.clearTimeout(timer))
  },
)
</script>

<template>
  <section aria-labelledby="mail-title">
    <PageHeader title="Email" description="Create email addresses and manage forwarding." heading-id="mail-title">
      <RouterLink class="button-link primary" :to="{ name: 'new-email' }">Create an email address</RouterLink>
      <template #secondary>
        <OpenWebmail :url="data?.webmail_url" />
        <button type="button" :disabled="pending" @click="refresh">Refresh</button>
      </template>
    </PageHeader>
    <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
      <EmptyState v-if="!data?.enabled" title="Mail hosting is disabled on this server." />
      <EmptyState v-else-if="!domain" title="Add a site to manage mail for its domain." text="Mailboxes and forwarding are managed per hosted domain.">
        <RouterLink class="button-link primary" :to="{ name: 'sites', hash: '#add-site' }">View sites</RouterLink>
      </EmptyState>
      <template v-else>
        <div class="client-surface client-form">
          <label class="field">Domain
            <select :value="domain.site_id" @change="selectDomain">
              <option v-for="item in data.domains" :key="item.site_id" :value="item.site_id">{{ item.domain }}</option>
            </select>
          </label>
          <p id="mail-server-settings">Incoming mail server <strong>{{ data.host }}</strong> · IMAP 993 · POP3 995 · TLS required</p>
          <dl v-if="data.submission">
            <template v-for="setting in smtpSettings(data.host, data.submission)" :key="setting.label">
              <dt>{{ setting.label }}</dt>
              <dd>{{ setting.value }}</dd>
            </template>
          </dl>
          <p v-if="data.submission">Sign in with your full email address and mailbox password.</p>
          <button v-if="canTrack" type="button" :aria-expanded="showTracking" @click="showTracking = !showTracking">
            {{ showTracking ? 'Hide delivery tracking' : 'Delivery tracking' }}
          </button>
          <button v-if="canCheckDns" id="mail-dns" type="button" :aria-expanded="showDns" @click="toggleDns">
            {{ showDns ? 'Hide mail DNS' : 'Mail DNS and deliverability' }}
          </button>
        </div>
        <MailTracking v-if="canTrack && showTracking" :key="trackingKey" :site-id="domain.site_id" />
        <MailDns v-if="canCheckDns && showDns" :key="domain.site_id" :site-id="domain.site_id" />
        <MailLists v-if="domain.authorized && domain.published_lists?.length"
          :key="domain.site_id" :site-id="domain.site_id" :domain="domain.domain" :lists="domain.published_lists" />
        <MailEditor v-if="domain.authorized" :key="`${domain.site_id}:${domain.revision}`"
          :domain="domain" @saved="refresh" />
        <EmptyState v-else title="An administrator must authorize mail hosting for this domain." />
      </template>
    </ResourceState>
  </section>
</template>
