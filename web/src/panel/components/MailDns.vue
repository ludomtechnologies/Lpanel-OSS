<script setup lang="ts">
import { formatDate } from '../../shared/format'
import { t } from '../../shared/i18n'
import { ref, watch } from 'vue'

import DataTable from '../../shared/components/DataTable.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi } from '../api'

const props = defineProps<{ siteId: number }>()
const api = useClientApi()
const { data, pending, error, refresh } = useResource(
  (signal) => api.mailDns(props.siteId, signal), t('couldNotLoadMailDnsRecords'), { keepDataOnError: true },
)
const rotation = useAction()
const checker = useAction()
const clipboard = useAction()
const copied = ref('')
const checks = ref<Awaited<ReturnType<typeof api.checkMailDns>>>()
const labels = { get pass() { return t('pass') }, get warn() { return t('warning') }, get fail() { return t('fail') } }
const dnsStatus = {
  get external() { return t('addTheseTxtRecordsAtYourDns') },
  get publishing() { return t('thePanelIsPublishingTheTxtRecords') },
  get managed() { return t('theseTxtRecordsArePublishedInYour') },
  get conflict() { return t('reviewYourDnsZoneForConflictingRecords') },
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
  }, t('couldNotRequestDkimRotation'))
}

async function check() {
  await checker.run(async (signal) => {
    checks.value = await api.checkMailDns(props.siteId, signal)
  }, t('couldNotCheckPublicMailDns'))
}

async function copy(name: string, value: string) {
  await clipboard.run(async () => {
    await globalThis.navigator.clipboard.writeText(value)
    copied.value = name
  }, t('couldNotCopyTheTxtValue'))
}
</script>

<template>
  <section class="client-surface client-form" aria-labelledby="mail-dns-title">
    <h3 id="mail-dns-title">{{ t('mailDnsAndDeliverability') }}</h3>
    <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
      <template v-if="data">
        <p>{{ dnsStatus[data.dns_mode] }}</p>
        <p v-if="data.active_selector">{{ t('activeDkimSelector') }} <strong>{{ data.active_selector }}</strong></p>
        <p v-if="data.pending_selector">
          {{ t('dkimWillSwitchTo') }} <strong>{{ data.pending_selector }}</strong> {{ t('afterItsPublicKeyIsVisibleIn') }}
        </p>
        <p v-if="data.signing === 'disabled'">{{ t('askYourAdministratorToEnableRspamdFor') }}</p>
        <p v-else-if="data.signing === 'unsupported'">{{ t('thisDomainIsTooLongForA') }}</p>
        <p v-else-if="data.signing === 'error'">{{ t('dkimSetupCouldNotFinishThePanel') }}</p>
        <p v-else-if="data.signing === 'pending' && !data.pending_selector">{{ t('preparingDkimSigning') }}</p>
        <DataTable :label="t('mailDnsRecords')">
          <thead role="rowgroup"><tr role="row">
            <th scope="col" role="columnheader">{{ t('name') }}</th>
            <th scope="col" role="columnheader">{{ t('type') }}</th>
            <th scope="col" role="columnheader">{{ t('ttl') }}</th>
            <th scope="col" role="columnheader">{{ t('value') }}</th>
          </tr></thead>
          <tbody role="rowgroup">
            <tr v-for="record in data.records" :key="record.name" role="row">
              <th scope="row" role="rowheader" class="mail-dns-name">{{ record.name }}</th>
              <td role="cell" :data-label="t('type')">{{ record.type }}</td>
              <td role="cell" :data-label="t('ttl')">{{ record.ttl }}</td>
              <td role="cell" :data-label="t('value')">
                <textarea readonly :aria-label="t('txtValueForName', { name: record.name })" :value="record.value" rows="2" />
                <button type="button" :aria-label="t('copyTxtValueForName', { name: record.name })" @click="copy(record.name, record.value)">{{ t('copy') }}</button>
                <small v-if="record.expires_at">{{ t('keepUntilValue', { value: formatDate(record.expires_at * 1000) }) }}</small>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p v-if="copied" role="status">{{ t('copiedTheTxtValueForCopied', { copied }) }}</p>
        <div class="mail-dns-actions">
          <button type="button" :disabled="checker.busy.value" @click="check">{{ t('checkDeliverability') }}</button>
          <button v-if="data.can_rotate" type="button" :disabled="rotation.busy.value" @click="rotate">{{ t('rotateDkimKey') }}</button>
          <button type="button" :disabled="pending" @click="refresh">{{ t('refreshRecords') }}</button>
        </div>
        <DataTable v-if="checks" :label="t('publicDnsResults')" aria-live="polite">
          <thead role="rowgroup"><tr role="row">
            <th scope="col" role="columnheader">{{ t('record') }}</th>
            <th scope="col" role="columnheader">{{ t('status') }}</th>
            <th scope="col" role="columnheader">{{ t('result') }}</th>
          </tr></thead>
          <tbody role="rowgroup">
            <tr v-for="item in checks" :key="`${item.kind}:${item.name}`" role="row">
              <th scope="row" role="rowheader" class="mail-dns-name">{{ item.kind }} · {{ item.name }}</th>
              <td role="cell" :data-label="t('status')">{{ labels[item.status] }}</td>
              <td role="cell" :data-label="t('result')">{{ item.message }}</td>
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
