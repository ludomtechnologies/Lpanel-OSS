<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref, watch } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PhpCliPicker from '../../shared/components/PhpCliPicker.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'

const api = useClientApi()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.sshAccounts, t('couldNotLoadSshKeys'))
const { busy, run } = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const accountId = ref('')
const label = ref('')
const publicKey = ref('')
const account = computed(() => data.value?.accounts?.find((entry) => entry.id === accountId.value))

watch(data, (inventory) => {
  if (!inventory?.accounts?.some(({ id }) => id === accountId.value)) {
    accountId.value = inventory?.accounts?.[0]?.id ?? ''
  }
})

watch(accountId, () => {
  label.value = ''
  publicKey.value = ''
})

function add() {
  const selected = account.value
  if (!selected?.enabled || !selected.available) return
  void run(async (signal) => {
    await api.addSshKey(selected.id, { label: label.value.trim(), public_key: publicKey.value }, signal)
    if (signal.aborted) return
    label.value = ''
    publicKey.value = ''
    toast.show(t('sshKeyAdded'))
    await refresh()
  }, t('couldNotAddTheSshKey'))
}

function revoke(key: ClientSchema['SshKeyView']) {
  const selected = account.value
  if (!selected) return
  confirmation.value = {
    title: t('revokeSshKey'),
    message: t('revokeLabelForUsernameExistingSshConnections', { label: key.label, username: selected.username }),
    action: t('revokeKey'),
    danger: true,
    run: () => run(async (signal) => {
      await api.revokeSshKey(selected.id, key.id, signal)
      if (signal.aborted) return
      toast.show(t('sshKeyRevoked'))
      await refresh()
    }, t('couldNotRevokeTheSshKey')),
  }
}
</script>

<template>
  <section>
    <PageHeader :title="t('sshKeys')" :description="t('manageSshKeysAndThePhpVersion')" />
    <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
      <EmptyState v-if="!data?.accounts?.length" :title="t('youHaveNoHostingAccounts')" />
      <div v-else class="surface ssh-keys">
        <label class="field">{{ t('hostingAccount') }}
          <select v-model="accountId" :disabled="busy">
            <option v-for="entry in data.accounts" :key="entry.id" :value="entry.id">{{ entry.username }}</option>
          </select>
        </label>
        <PhpCliPicker v-if="account?.available" :key="account.id"
          :load="signal => api.cliPhp(accountId, signal)"
          :save="(version, signal) => api.setCliPhp(accountId, version, signal)" />
        <template v-if="account">
          <p v-if="!account.available">{{ t('sshIsUnavailableForThisAccount') }}</p>
          <p v-else-if="!account.enabled">{{ t('yourHostingPlanDoesNotIncludeSsh') }}</p>
          <p v-else>{{ t('connectWith') }} <code>ssh -p {{ data.port }} {{ account.username }}@{{ data.host }}</code></p>
          <DataTable v-if="account.keys.length" :label="t('sshKeysForUsername', { username: account.username })" :rows="account.keys" :search-text="key => key.label" :sort-text="key => key.label" v-slot="{ rows }">
            <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('label') }}</th><th role="columnheader" scope="col">{{ t('fingerprint') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th></tr></thead>
            <tbody role="rowgroup">
              <tr role="row" v-for="key in rows" :key="key.id">
                <td role="cell" :data-label="t('label')">{{ key.label }}</td>
                <td role="cell" :data-label="t('fingerprint')"><code>{{ key.fingerprint }}</code></td>
                <td role="cell" :data-label="t('actions')"><button class="danger" type="button" :disabled="busy" @click="revoke(key)">{{ t('revoke') }}</button></td>
              </tr>
            </tbody>
          </DataTable>
          <p v-else>{{ t('noSshKeysRegistered') }}</p>
          <form v-if="account.enabled && account.available" class="ssh-key-form" @submit.prevent="add">
            <div class="form-scroll-area">
              <label class="field">{{ t('keyLabel') }}
                <input v-model="label" required maxlength="80" :disabled="busy">
              </label>
              <label class="field">{{ t('opensshEd25519PublicKey') }}
                <textarea v-model="publicKey" rows="3" maxlength="512" required spellcheck="false" :disabled="busy" />
              </label>
            </div>
            <div class="actions form-action-bar">
              <button class="primary" type="submit" :disabled="busy">{{ t('addKey') }}</button>
            </div>
          </form>
        </template>
      </div>
    </ResourceState>
    <ConfirmDialog
      v-if="confirmation"
      :title="confirmation.title"
      :message="confirmation.message"
      :action="confirmation.action"
      :danger="confirmation.danger"
      @close="closeConfirmation"
      @confirm="confirmAction"
    />
  </section>
</template>

<style scoped>
.ssh-keys, .ssh-key-form { display: grid; gap: 1rem; }
.ssh-key-form .form-scroll-area { gap: 1rem; }
.ssh-keys { padding: 1rem; }
.ssh-keys code { overflow-wrap: anywhere; }
.ssh-key-form button { justify-self: start; }
</style>
