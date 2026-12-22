<script setup lang="ts">
import { t } from '../../shared/i18n'

import { computed, onMounted, onScopeDispose, shallowRef } from 'vue'

import AppDialog from '../../shared/components/AppDialog.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { formatDate, useAction, useResource } from '../resource'

const api = useAdminApi()
const toast = useToasts()
const { data: directory, pending, error, refresh } = useResource(
  api.servers, () => t('couldNotLoadServers'), { keepDataOnError: true },
)
const servers = computed(() => directory.value?.items)
const { busy, run } = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const enrollment = shallowRef<AdminSchema['NodeTokenView']>()

const typeLabel = { get app() { return t('nodeJsApp') }, get web() { return t('phpWeb') }, get lb() { return t('loadBalancer') } }
const health = {
  online: { get label() { return t('online') }, tone: 'success' },
  pending: { get label() { return t('pending') }, tone: 'info' },
  degraded: { get label() { return t('degraded') }, tone: 'warning' },
  offline: { get label() { return t('offline') }, tone: 'danger' },
} as const

let poll: ReturnType<typeof globalThis.setInterval> | undefined
onMounted(() => {
  poll = globalThis.setInterval(() => {
    if (!pending.value) void refresh()
  }, 15_000)
})
onScopeDispose(() => globalThis.clearInterval(poll))

function addServer() {
  return run(async (signal) => {
    const created = await api.createServerToken(signal)
    if (!signal.aborted) enrollment.value = created
  }, t('couldNotCreateAServerJoinToken'))
}

function dismissToken() {
  enrollment.value = undefined
  void refresh()
}

async function copy(text: string, label: string) {
  try {
    await globalThis.navigator.clipboard.writeText(text)
    toast.show(t('labelCopied', { label }))
  } catch {
    toast.show(t('couldNotCopyToTheClipboard'), 'error')
  }
}

function removeServer(server: AdminSchema['NodeView']) {
  confirmation.value = {
    title: t('removeName2', { name: server.name }),
    message: t('thePanelWillRevokeTrustInThisServerServices'),
    action: t('removeServer'),
    danger: true,
    run: () => run(async (signal) => {
      await api.removeServer(server.id, signal)
      if (signal.aborted) return
      if (directory.value) {
        directory.value = { ...directory.value, items: directory.value.items.filter(({ id }) => id !== server.id) }
      }
      await refresh()
      toast.show(t('nameRemoved', { name: server.name }))
    }, t('couldNotRemoveTheServer')),
  }
}
</script>

<template>
  <section>
    <PageHeader :title="t('servers')" :description="t('manageAdditionalAppServersPhpWebServersAndLoad')">
      <button class="primary" type="button" :disabled="busy" @click="addServer">{{ t('addServer') }}</button>
      <template #secondary>
        <a v-if="directory?.documentation_url" :href="directory.documentation_url">{{ t('serverSetupGuide') }}</a>
      </template>
    </PageHeader>
    <div class="admin-surface">
      <ResourceState :pending="pending && !servers" :error="servers ? '' : error" @retry="refresh">
        <p v-if="servers && error" class="error" role="status">{{ error }}</p>
        <DataTable v-if="servers?.length" :label="t('joinedServers')" :rows="servers" :search-text="item => [item.name, item.address, item.status].join(' ')" :sort-text="item => item.name" v-slot="{ rows: displayed }">
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">{{ t('name') }}</th>
              <th scope="col" role="columnheader">{{ t('types') }}</th>
              <th scope="col" role="columnheader">{{ t('address') }}</th>
              <th scope="col" role="columnheader">{{ t('version') }}</th>
              <th scope="col" role="columnheader">{{ t('health') }}</th>
              <th scope="col" role="columnheader">{{ t('lastSeen') }}</th>
              <th scope="col" role="columnheader">{{ t('actions') }}</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <tr v-for="server in displayed" :key="server.id" role="row">
              <th scope="row" role="rowheader">{{ server.name }}</th>
              <td :data-label="t('types')" role="cell">{{ server.types.map((type) => typeLabel[type]).join(', ') }}</td>
              <td :data-label="t('address')" role="cell">
                <code>{{ server.address }}:{{ server.port }}</code>
                <p>{{ server.network === 'private' ? t('privateNetwork') : t('publicNetwork') }}</p>
              </td>
              <td :data-label="t('version')" role="cell">{{ server.version }}</td>
              <td :data-label="t('health')" role="cell">
                <StatusPill :tone="health[server.status].tone">{{ health[server.status].label }}</StatusPill>
              </td>
              <td :data-label="t('lastSeen')" role="cell">{{ server.last_seen_at ? formatDate(server.last_seen_at) : t('never') }}</td>
              <td :data-label="t('actions')" role="cell">
                <button type="button" :disabled="busy" :aria-label="t('copyServerIdForName', { name: server.name })" @click="copy(server.id, t('serverId'))">{{ t('copyId') }}</button>
                <button class="danger" type="button" :disabled="busy" :aria-label="t('removeName', { name: server.name })" @click="removeServer(server)">{{ t('remove') }}</button>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p v-else-if="servers">{{ t('noServersHaveJoinedYet') }}</p>
      </ResourceState>
    </div>

    <AppDialog v-if="enrollment" :label="t('addServer')" close-button @close="dismissToken">
      <h2>{{ t('addServer') }}</h2>
      <p>{{ t('installCurlAndMinisignOnTheNewServerRun') }}</p>
      <label class="field">{{ t('installCommand') }}
        <textarea :value="enrollment.install_command" readonly rows="4" spellcheck="false" />
      </label>
      <button type="button" @click="copy(enrollment.install_command, t('installCommand'))">{{ t('copyCommand') }}</button>
      <label class="field">{{ t('oneTimeJoinToken') }}
        <textarea :value="enrollment.token" readonly rows="2" spellcheck="false" autocomplete="off" />
      </label>
      <button type="button" @click="copy(enrollment.token, t('joinToken'))">{{ t('copyToken') }}</button>
      <p>{{ t('expiresValueSaveTheTokenBeforeClosingThisDialog', { value: formatDate(enrollment.expires_at) }) }}</p>
      <button class="primary" type="button" @click="dismissToken">{{ t('done') }}</button>
    </AppDialog>

    <ConfirmDialog v-if="confirmation" v-bind="confirmation" @close="closeConfirmation" @confirm="confirmAction" />
  </section>
</template>
