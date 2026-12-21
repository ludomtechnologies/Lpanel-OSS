<script setup lang="ts">
import { t } from '../../shared/i18n'
import PageHeader from '../../shared/components/PageHeader.vue'
import Badge from '../../shared/components/StatusPill.vue'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, watch } from 'vue'
import { RouterLink } from 'vue-router'

import ResourceState from '../../shared/components/PanelResourceState.vue'
import { formatDate, useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{ siteId?: number }>()
const api = useClientApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.sites, t('couldNotLoadCertificateStatus'), { keepDataOnError: true })
const { busy, run } = useAction()

const certificates = computed(() => data.value?.filter(({ id }) => props.siteId === undefined || id === props.siteId))

function issuancePending(site: ClientSchema['SiteView']) {
  return Boolean(site.ssl_issue_pending || site.ssl_pending || site.ssl_job?.pending)
}

watch([certificates, pending, busy], ([sites, loading, issuing], _previous, onCleanup) => {
  if (loading || issuing || !sites?.some(issuancePending)) return
  const timer = globalThis.setTimeout(refresh, 3_000)
  onCleanup(() => globalThis.clearTimeout(timer))
})

function issue(site: ClientSchema['SiteView']) {
  if (pending.value || issuancePending(site)) return
  void run(async (signal) => {
    const { job_id } = await api.issueSsl(site.id, signal)
    if (signal.aborted) return
    data.value = data.value?.map(
      (item) => item.id === site.id
        ? { ...item, ssl_issue_pending: true, ssl_job: { id: job_id, pending: true } }
        : item,
    ) ?? null
    toast.show(t('wereRequestingYourFreeSecurityCertificate'))
  }, t('couldNotRequestACertificateConnectYour'), false)
}
</script>

<template>
  <section aria-labelledby="ssl-title">
    <PageHeader :title="t('securityCertificateHttps')" :description="t('protectVisitorsWithAFreeCertificateFor')" heading-id="ssl-title">
      <button class="primary" type="button" :disabled="pending || busy" @click="refresh">{{ t('refresh') }}</button>
    </PageHeader>
    <p v-if="data && error" class="error" role="alert">{{ error }}</p>
    <ResourceState :pending="pending && !data" :error="data ? '' : error" @retry="refresh">
      <DataTable v-if="certificates?.length" :label="t('siteCertificates')">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('domain') }}</th><th role="columnheader" scope="col">{{ t('sslStatus') }}</th><th role="columnheader" scope="col">{{ t('certificateExpires') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th></tr></thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="site in certificates" :key="site.id">
            <th class="mono" role="rowheader" scope="row">{{ site.domain }}</th>
            <td role="cell" :data-label="t('sslStatus')"><Badge :tone="site.ssl_enabled ? 'success' : undefined">{{ site.ssl_enabled ? t('secureBrowsingIsOn') : t('notSecureYet') }}</Badge></td>
            <td role="cell" :data-label="t('certificateExpires')">{{ formatDate(site.certificate_expires_at) }}</td>
            <td role="cell" :data-label="t('actions')">
              <div class="actions">
                <button type="button" :disabled="busy || pending || issuancePending(site)" @click="issue(site)">{{ site.ssl_enabled ? t('renewCertificate') : t('getFreeCertificate') }}</button>
                <RouterLink v-if="site.ssl_job" :to="{ name: 'job', params: { id: site.ssl_job.id } }">{{ t('checkRequestDetails') }}</RouterLink>
                <span v-if="issuancePending(site)">{{ t('wereGettingYourFreeCertificateCheckBack') }}</span>
              </div>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else :title="t('createAWebsiteBeforeRequestingACertificate')" />
    </ResourceState>
  </section>
</template>
