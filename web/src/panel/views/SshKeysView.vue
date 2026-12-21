<script setup lang="ts">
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
const { data, pending, error, refresh } = useResource(api.sshAccounts, 'Could not load SSH keys.')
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
    toast.show('SSH key added.')
    await refresh()
  }, 'Could not add the SSH key.')
}

function revoke(key: ClientSchema['SshKeyView']) {
  const selected = account.value
  if (!selected) return
  confirmation.value = {
    title: 'Revoke SSH key',
    message: `Revoke “${key.label}” for ${selected.username}? Existing SSH connections can stay open.`,
    action: 'Revoke key',
    danger: true,
    run: () => run(async (signal) => {
      await api.revokeSshKey(selected.id, key.id, signal)
      if (signal.aborted) return
      toast.show('SSH key revoked.')
      await refresh()
    }, 'Could not revoke the SSH key.'),
  }
}
</script>

<template>
  <section>
    <PageHeader title="SSH keys" description="Manage SSH keys and the PHP version for your hosting account’s shell." />
    <ResourceState :pending="pending && !data" :error="error" @retry="refresh">
      <EmptyState v-if="!data?.accounts?.length" title="You have no hosting accounts." />
      <div v-else class="surface ssh-keys">
        <label class="field">Hosting account
          <select v-model="accountId" :disabled="busy">
            <option v-for="entry in data.accounts" :key="entry.id" :value="entry.id">{{ entry.username }}</option>
          </select>
        </label>
        <PhpCliPicker v-if="account?.available" :key="account.id"
          :load="signal => api.cliPhp(accountId, signal)"
          :save="(version, signal) => api.setCliPhp(accountId, version, signal)" />
        <template v-if="account">
          <p v-if="!account.available">SSH is unavailable for this account.</p>
          <p v-else-if="!account.enabled">Your hosting plan does not include SSH access.</p>
          <p v-else>Connect with <code>ssh -p {{ data.port }} {{ account.username }}@{{ data.host }}</code></p>
          <DataTable v-if="account.keys.length" :label="`SSH keys for ${account.username}`" :rows="account.keys" :search-text="key => key.label" :sort-text="key => key.label" v-slot="{ rows }">
            <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Label</th><th role="columnheader" scope="col">Fingerprint</th><th role="columnheader" scope="col">Actions</th></tr></thead>
            <tbody role="rowgroup">
              <tr role="row" v-for="key in rows" :key="key.id">
                <td role="cell" data-label="Label">{{ key.label }}</td>
                <td role="cell" data-label="Fingerprint"><code>{{ key.fingerprint }}</code></td>
                <td role="cell" data-label="Actions"><button class="danger" type="button" :disabled="busy" @click="revoke(key)">Revoke</button></td>
              </tr>
            </tbody>
          </DataTable>
          <p v-else>No SSH keys registered.</p>
          <form v-if="account.enabled && account.available" class="ssh-key-form" @submit.prevent="add">
            <div class="form-scroll-area">
              <label class="field">Key label
                <input v-model="label" required maxlength="80" :disabled="busy">
              </label>
              <label class="field">OpenSSH Ed25519 public key
                <textarea v-model="publicKey" rows="3" maxlength="512" required spellcheck="false" :disabled="busy" />
              </label>
            </div>
            <div class="actions form-action-bar">
              <button class="primary" type="submit" :disabled="busy">Add key</button>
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
