<script setup lang="ts">
import { adminStatus } from '../status'
import { t } from '../../shared/i18n'

import { computed, defineAsyncComponent, ref, watch } from 'vue'
import { useAdminApi, type AdminSchema } from '../api'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useAction, useResource } from '../../shared/resource'

const SpamPolicy = defineAsyncComponent(() => import('../components/SpamPolicy.vue'))
const MailQueue = defineAsyncComponent(() => import('../components/MailQueue.vue'))

const api = useAdminApi()
const showQueue = ref(false)
const { data, pending, error, refresh } = useResource(api.mail, () => t('couldNotLoadMailboxes'))
const rows = computed(() => data.value?.domains.flatMap((domain) =>
  domain.mailboxes.map((mailbox) => ({ domain, mailbox, address: `${mailbox.local}@${domain.domain}` })),
) ?? [])
const mailAccounts = computed(() => {
  const accounts = new Map<number, { name: string; pending: boolean }>()
  for (const domain of data.value?.domains ?? []) {
    if (!domain.authorized && !domain.can_clear) continue
    accounts.set(domain.account_id, {
      name: domain.account,
      pending: domain.state === 'pending' || Boolean(accounts.get(domain.account_id)?.pending),
    })
  }
  return accounts
})
const usage = ref<Record<string, number>>({})
const splitHosts = ref<Record<number, string>>({})
const action = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const updating = computed(() =>
  data.value?.spam_policy?.state === 'pending' || data.value?.domains.some(({ state }) => state === 'pending'),
)

watch([updating, pending, error], ([updating, loading, failure], _previous, cleanup) => {
  if (!updating || loading || failure) return
  const timer = globalThis.setTimeout(() => void refresh(), 2000)
  cleanup(() => globalThis.clearTimeout(timer))
})

function authorize(domain: AdminSchema['MailView']) {
  confirmation.value = {
    title: t('authorizeMailForDomain', { domain: domain.domain }),
    message: t('whenThisSiteHasMailSettingsThisServerWill'),
    action: t('authorizeLocalMail'),
    run: () => void action.run(async (signal) => {
      await api.authorizeMail(domain.site_id, domain.revision, signal)
      if (!signal.aborted) await refresh()
    }, t('couldNotAuthorizeMailHosting')),
  }
}

function clear(domain: AdminSchema['MailView']) {
  confirmation.value = {
    title: t('clearMailForDomain', { domain: domain.domain }),
    message: t('thisPermanentlyDeletesStoredMessagesMailingListMembersAnd'),
    action: t('clearMailAndDeleteMessages'),
    danger: true,
    verification: 'DELETE',
    run: () => void action.run(async (signal) => {
      await api.clearMail(domain.site_id, domain.revision, signal)
      if (!signal.aborted) await refresh()
    }, t('couldNotClearMailSettings')),
  }
}

function clearAccount(id: number, account: string) {
  confirmation.value = {
    title: t('clearMailForAccountAccount', { account }),
    message: t('thisPermanentlyDeletesStoredMessagesMailingListMembersAnd2'),
    action: t('clearAccountMailAndDeleteMessages'),
    danger: true,
    verification: 'DELETE',
    run: () => void action.run(async (signal) => {
      await api.clearAccountMail(id, signal)
      if (!signal.aborted) await refresh()
    }, t('couldNotClearAccountMail')),
  }
}

function saveRelay(domain: AdminSchema['MailView']) {
  void action.run(async (signal) => {
    const host = (splitHosts.value[domain.site_id] ?? domain.split_delivery)?.trim() || null
    await api.saveSplitDelivery(domain.site_id, { revision: domain.revision, host }, signal)
    if (!signal.aborted) {
      delete splitHosts.value[domain.site_id]
      await refresh()
    }
  }, t('couldNotSaveSplitDelivery'))
}

function checkUsage(site: number, local: string, address: string) {
  void action.run(async (signal) => {
    const result = await api.mailUsage(site, local, signal)
    if (!signal.aborted) usage.value[address] = result.used_kib
  }, t('couldNotLoadMailboxUsage'))
}
</script>

<template>
  <section aria-labelledby="mailboxes-title">
    <PageHeader :title="t('mailboxes')" :description="t('manageLocalMailAuthorizationAndReviewMailboxUsage')" heading-id="mailboxes-title">
      <button class="primary" type="button" :disabled="pending" @click="refresh">{{ t('refresh') }}</button>
      <template #secondary>
        <button type="button" :aria-expanded="showQueue" @click="showQueue = !showQueue">
          {{ showQueue ? t('hideMailQueue') : t('mailQueue') }}
        </button>
      </template>
    </PageHeader>
    <MailQueue v-if="showQueue" />
    <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
      <SpamPolicy v-if="data?.enabled && data.spam_policy" :key="data.spam_policy.revision"
        :settings="data.spam_policy" @saved="refresh" />
      <DataTable v-if="data?.domains.length" :label="t('mailDomains')" :rows="data.domains" :search-text="domain => domain.domain" :sort-text="domain => domain.domain" v-slot="{ rows: displayed }">
        <thead role="rowgroup"><tr role="row">
          <th role="columnheader" scope="col">{{ t('domain') }}</th>
          <th role="columnheader" scope="col">{{ t('authorization') }}</th>
          <th role="columnheader" scope="col">{{ t('settings') }}</th>
          <th role="columnheader" scope="col">{{ t('actions') }}</th>
        </tr></thead>
        <tbody role="rowgroup">
          <tr v-for="domain in displayed" :key="domain.site_id" role="row">
            <th role="rowheader" scope="row">{{ domain.domain }} <small>{{ t('siteSiteId', { site_id: domain.site_id }) }}</small></th>
            <td role="cell" :data-label="t('authorization')">{{ domain.authorized ? t('authorized') : t('awaitingAuthorization') }}</td>
            <td role="cell" :data-label="t('settings')">
              {{ adminStatus(domain.state) }}
              <form v-if="data.enabled && domain.authorized" @submit.prevent="saveRelay(domain)">
                <label class="field">{{ t('splitDeliveryRelayForDomain', { domain: domain.domain }) }}
                  <input :value="splitHosts[domain.site_id] ?? domain.split_delivery ?? ''"
                    maxlength="253" :placeholder="t('disabled')"
                    @input="splitHosts[domain.site_id] = ($event.target as HTMLInputElement).value">
                </label>
                <p v-if="domain.split_delivery">{{ t('unknownRecipientsAreRelayedToSplitDelivery', { split_delivery: domain.split_delivery }) }}</p>
                <button type="submit" :disabled="action.busy.value || domain.state === 'pending'">{{ t('saveSplitDelivery') }}</button>
              </form>
            </td>
            <td role="cell" :data-label="t('actions')">
              <button v-if="data.enabled && !domain.authorized" type="button"
                :disabled="action.busy.value || domain.state === 'pending'"
                @click="authorize(domain)">{{ t('authorizeMail') }}</button>
              <button v-if="domain.authorized || domain.can_clear" class="danger" type="button"
                :disabled="action.busy.value || domain.state === 'pending'"
                @click="clear(domain)">{{ t('clearMail') }}</button>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <DataTable v-if="mailAccounts.size" :label="t('accountsWithMail')">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('account') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th></tr></thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="[id, account] in mailAccounts" :key="id">
            <th role="rowheader" scope="row">{{ account.name }}</th>
            <td role="cell" :data-label="t('actions')"><button class="danger" type="button" :disabled="action.busy.value || account.pending"
              @click="clearAccount(id, account.name)">{{ t('clearAccountMail') }}</button></td>
          </tr>
        </tbody>
      </DataTable>
      <DataTable v-if="rows.length" :label="t('mailboxes')" :rows="rows" :search-text="row => row.address" :sort-text="row => row.address" v-slot="{ rows: displayed }">
        <thead role="rowgroup"><tr role="row">
          <th role="columnheader" scope="col">{{ t('address') }}</th><th role="columnheader" scope="col">{{ t('account') }}</th>
          <th role="columnheader" scope="col">{{ t('quota') }}</th><th role="columnheader" scope="col">{{ t('usage') }}</th>
          <th role="columnheader" scope="col">{{ t('settings') }}</th>
        </tr></thead>
        <tbody role="rowgroup">
          <tr v-for="{ domain, mailbox, address } in displayed" :key="address" role="row">
            <th role="rowheader" scope="row">{{ address }}</th>
            <td role="cell" :data-label="t('account')">{{ domain.account }}</td>
            <td role="cell" :data-label="t('quota')">{{ mailbox.quota_mb }} MiB</td>
            <td role="cell" :data-label="t('usage')">
              <span v-if="usage[address] !== undefined">{{ t('valueKibUsed', { value: usage[address] }) }} </span>
              <button type="button" :disabled="action.busy.value"
                @click="checkUsage(domain.site_id, mailbox.local, address)">{{ t('checkUsage') }}</button>
            </td>
            <td role="cell" :data-label="t('settings')">{{ adminStatus(domain.state) }}</td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else :title="data?.enabled ? t('noMailboxesYet') : t('mailHostingIsDisabledOnThisServer')" />
    </ResourceState>
    <ConfirmDialog
      v-if="confirmation"
      :title="confirmation.title"
      :message="confirmation.message"
      :action="confirmation.action"
      :danger="confirmation.danger"
      :verification="confirmation.verification"
      @close="closeConfirmation"
      @confirm="confirmAction"
    />
  </section>
</template>
