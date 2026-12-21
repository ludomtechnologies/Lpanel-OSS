<script setup lang="ts">
import { t } from '../../shared/i18n'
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
const sites = useResource(api.sites, t('couldNotLoadYourWebsitesTryAgain'))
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
}, t('couldNotCheckTheDomainPressCheck'))
const connection = computed(() => check.data.value?.id === site.value?.id ? check.data.value?.info : undefined)
const zone = useResource(async (signal) => {
  const current = site.value
  if (!current) return null
  const zones = await api.dnsZones(signal)
  if (!zones.some(({ domain, status }) => domain === current.domain && status === 'published')) return null
  return api.dnsZone(current.domain, signal)
}, t('managedNameserverDetailsAreUnavailable'))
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
    <PageHeader :title="t('connectMyDomain')" :description="t('sendVisitorsFromADomainYouOwn')" />
    <ResourceState :pending="sites.pending.value" :error="sites.error.value" @retry="sites.refresh">
      <section v-if="site" class="card guided-card">
        <label class="field">{{ t('websiteAddress') }}
          <select :value="site.id" @change="selectSite">
            <option v-for="item in sites.data.value" :key="item.id" :value="item.id">{{ item.domain }}</option>
          </select>
        </label>
        <h2>{{ t('updateYourDomainRecords') }}</h2>
        <p>{{ t('signInWhereYouBoughtYourDomain') }}</p>
        <dl v-if="records.length" class="guided-summary">
          <div v-for="record in records" :key="record.name">
            <dt><strong>{{ record.name }}</strong> <small>{{ t('typeRecord', { type: record.type }) }}</small></dt>
            <dd><span class="mono">{{ record.value }}</span> <CopyText :text="record.value" :label="t('copyAddressForName', { name: record.name })" /></dd>
          </div>
        </dl>
        <p v-else-if="!check.pending.value">{{ t('askYourHostingProviderForTheAddress') }}</p>
        <details v-if="nameservers.length" class="easy-advanced">
          <summary>{{ t('useTheHostingNameserversInstead') }}</summary>
          <p>{{ t('copyAnyExistingEmailAndVerificationRecords') }}</p>
          <ul><li v-for="server in nameservers" :key="server"><span class="mono">{{ server }}</span> <CopyText :text="server" :label="t('copyServer', { server })" /></li></ul>
        </details>
        <div class="actions">
          <StatusPill :tone="connection?.status === 'connected' ? 'success' : 'info'" role="status">
            {{ check.pending.value ? t('checking') : connectionStatus(connection?.status) }}
          </StatusPill>
          <button type="button" :disabled="check.pending.value" @click="check.refresh">{{ t('checkAgain') }}</button>
        </div>
        <p><small>{{ t('weCheckTheMainWebsiteAddressFrom') }}</small></p>
        <div class="actions">
          <RouterLink class="button-link primary" :to="siteRoute(site.id, 'ssl')">{{ t('setUpSecureBrowsing') }}</RouterLink>
          <RouterLink :to="{ name: 'domain-help' }">{{ t('domainSetupHelp') }}</RouterLink>
        </div>
      </section>
      <p v-else>{{ t('createAWebsiteFirstSoThisPanel') }} <RouterLink :to="{ name: 'new-website' }">{{ t('createAWebsite') }}</RouterLink>.</p>
    </ResourceState>
  </section>
</template>
