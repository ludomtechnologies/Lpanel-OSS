<script setup lang="ts">
import { computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import CopyText from '../../shared/components/CopyText.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { useResource } from '../../shared/resource'
import { useClientApi } from '../api'
import { connectionStatus, registrarRecords } from '../domain-flow'
import { siteRoute } from '../site-tabs'

const api = useClientApi()
const route = useRoute()
const router = useRouter()
const sites = useResource(api.sites, 'Could not load your websites. Try again in a moment.')
const site = computed(() => {
  const id = route.query.site
  return sites.data.value?.find((site) => String(site.id) === id) ?? sites.data.value?.[0]
})

function selectSite(event: globalThis.Event) {
  const site = (event.target as globalThis.HTMLSelectElement).value
  void router.replace({ query: { ...route.query, site } })
}
const check = useResource(async (signal) => {
  const current = site.value
  return current ? { id: current.id, info: await api.domainConnection(current.id, signal) } : null
}, 'Could not check the domain. Press Check again.')
const connection = computed(() => check.data.value?.id === site.value?.id ? check.data.value?.info : undefined)
const zone = useResource(async (signal) => {
  const current = site.value
  if (!current) return null
  const zones = await api.dnsZones(signal)
  if (!zones.some(({ domain, status }) => domain === current.domain && status === 'published')) return null
  return api.dnsZone(current.domain, signal)
}, 'Managed nameserver details are unavailable.')
watch(site, () => { void check.refresh(); void zone.refresh() })
watch([connection, check.pending, site], ([result, pending, selected], _, cleanup) => {
  if (!selected || pending || result?.status === 'connected' || check.error.value) return
  const timer = globalThis.setTimeout(check.refresh, 15_000)
  cleanup(() => globalThis.clearTimeout(timer))
})
const records = computed(() => site.value ? registrarRecords(site.value, connection.value?.address ?? null) : [])
const nameservers = computed(() => zone.data.value?.domain === site.value?.domain && zone.data.value?.status === 'published' ? zone.data.value.nameservers : [])
</script>

<template>
  <section class="easy-touch">
    <PageHeader title="Connect my domain" description="Send visitors from a domain you own to your website." />
    <ResourceState :pending="sites.pending.value" :error="sites.error.value" @retry="sites.refresh">
      <section v-if="site" class="card guided-card">
        <label class="field">Website address
          <select :value="site.id" @change="selectSite">
            <option v-for="item in sites.data.value" :key="item.id" :value="item.id">{{ item.domain }}</option>
          </select>
        </label>
        <h2>Update your domain records</h2>
        <p>Sign in where you bought your domain. Open DNS settings and add or update these website records.</p>
        <dl v-if="records.length" class="guided-summary">
          <div v-for="record in records" :key="record.name">
            <dt><strong>{{ record.name }}</strong> <small>{{ record.type }} record</small></dt>
            <dd><span class="mono">{{ record.value }}</span> <CopyText :text="record.value" :label="`Copy address for ${record.name}`" /></dd>
          </div>
        </dl>
        <p v-else-if="!check.pending.value">Ask your hosting provider for the address to enter at your registrar.</p>
        <details v-if="nameservers.length" class="easy-advanced">
          <summary>Use the hosting nameservers instead</summary>
          <p>Copy any existing email and verification records into the hosting DNS zone before replacing your current nameservers.</p>
          <ul><li v-for="server in nameservers" :key="server"><span class="mono">{{ server }}</span> <CopyText :text="server" :label="`Copy ${server}`" /></li></ul>
        </details>
        <div class="actions">
          <StatusPill :tone="connection?.status === 'connected' ? 'success' : 'info'" role="status">
            {{ check.pending.value ? 'Checking…' : connectionStatus(connection?.status) }}
          </StatusPill>
          <button type="button" :disabled="check.pending.value" @click="check.refresh">Check again</button>
        </div>
        <p><small>We check the main website address from this server. If you use a DNS proxy such as Cloudflare, verify its origin settings with your provider.</small></p>
        <div class="actions">
          <RouterLink class="button-link primary" :to="siteRoute(site.id, 'ssl')">Set up secure browsing</RouterLink>
          <RouterLink :to="{ name: 'domain-help' }">Domain setup help</RouterLink>
        </div>
      </section>
      <p v-else>Create a website first so this panel can show the right settings. <RouterLink :to="{ name: 'new-website' }">Create a website</RouterLink>.</p>
    </ResourceState>
  </section>
</template>
