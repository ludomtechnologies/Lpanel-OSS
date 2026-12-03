<script setup lang="ts">
import PageHeader from '../../shared/components/PageHeader.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import { useConfirmation } from '../../shared/confirmation'
import Badge from '../../shared/components/StatusPill.vue'
import DataTable from '../../shared/components/DataTable.vue'
import RowActions from '../../shared/components/RowActions.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, ref } from 'vue'

import DatabaseCredential from '../../shared/components/DatabaseCredential.vue'
import { useDatabaseCredential } from '../../shared/databaseCredential'
import { usePhpMyAdmin } from '../../shared/phpmyadmin'
import { useSessionStore } from '../../shared/session'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { useAction, useResource } from '../resource'
import ResourceState from '../../shared/components/PanelResourceState.vue'

const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const api = useAdminApi()
const session = useSessionStore()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.databases, 'Could not load databases.')
const accounts = useResource(api.accounts, 'Could not load accounts.')
const { busy: generatingPassword, run: runWithPassword } = useAction()
const { busy: deleting, run: runDelete } = useAction()
const { busy: opening, open: openPhpMyAdmin } = usePhpMyAdmin(api.openPhpMyAdmin)
const creating = ref(false)
const accountId = ref<number | null>(null)
const databaseSuffix = ref('')
const userSuffix = ref('')
const account = computed(() => accounts.data.value?.find(({ id }) => id === accountId.value))
const { credential, passwordProtected, copyPassword } = useDatabaseCredential('databases', generatingPassword)
const busy = computed(() => generatingPassword.value || deleting.value || opening.value)
const locked = computed(() => passwordProtected.value || deleting.value || opening.value || session.signingOut)

function create() {
  const owner = account.value
  if (!owner || locked.value) return
  const body = {
    account_id: owner.id,
    name: `${owner.username}_${databaseSuffix.value}`,
    db_user: `${owner.username}_${userSuffix.value}`,
  }
  void runWithPassword(async (signal) => {
    const { password } = await api.createDatabase(body, signal)
    if (signal.aborted) return
    if (password) credential.value = { dbUser: body.db_user, password }
    else toast.show('Database created.')
    creating.value = false
    accountId.value = null
    databaseSuffix.value = ''
    userSuffix.value = ''
    void refresh()
  }, 'Could not create the database. Refresh the list before trying again.', false)
}

function requestReset(database: AdminSchema['DatabaseView']) {
  if (locked.value || database.pending_action === 'appinstall') return
  confirmation.value = {
    title: 'Reset password',
    message: `Reset the password for "${database.db_user}"? Update any applications using this database.`,
    action: 'Reset password',
    run: () => reset(database),
  }
}

function reset(database: AdminSchema['DatabaseView']) {
  if (locked.value || database.pending_action === 'appinstall') return
  void runWithPassword(async (signal) => {
    const { password } = await api.resetDatabasePassword(database.id, signal)
    if (signal.aborted) return
    if (password) credential.value = { dbUser: database.db_user, password }
    else toast.show('Database password reset.')
  }, 'Could not confirm the password reset.', false)
}

function requestRemove(database: AdminSchema['DatabaseView']) {
  if (locked.value || database.pending_action === 'appinstall') return
  confirmation.value = {
    title: 'Delete database',
    message: `Permanently delete the database "${database.name}" and its data?`,
    action: 'Delete database',
    danger: true,
    run: () => remove(database),
  }
}

function remove(database: AdminSchema['DatabaseView']) {
  if (locked.value || database.pending_action === 'appinstall') return
  void runDelete(async (signal) => {
    await api.deleteDatabase(database.id)
    if (signal.aborted) return
    toast.show('Database deleted.')
    await refresh()
  }, 'Could not delete the database.')
}
</script>

<template>
  <section>
    <PageHeader id="new-database" tabindex="-1" title="Databases" description="Store and manage databases for hosting accounts.">
      <button type="button" :disabled="busy || pending" @click="refresh">Refresh</button>
      <button class="primary" type="button" :disabled="locked || creating || !data" @click="creating = true">New database</button>
    </PageHeader>

    <DatabaseCredential v-if="credential" v-bind="credential" class="admin-surface admin-form"
      @copy="copyPassword" @done="credential = null" />

    <form v-if="creating" class="admin-surface admin-form" @submit.prevent="create">
      <h3>New database</h3>
      <ResourceState :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
        <fieldset v-if="accounts.data.value?.length" :disabled="locked">
          <label class="field">Account
            <select v-model="accountId" required>
              <option :value="null" disabled>Select an account</option>
              <option v-for="item in accounts.data.value" :key="item.id" :value="item.id">{{ item.username }}</option>
            </select>
          </label>
          <p v-if="account">Names start with <code>{{ account.username }}_</code>.</p>
          <div class="form-grid">
            <label class="field">Database suffix<input v-model.trim="databaseSuffix" required pattern="[a-z0-9]{1,16}" maxlength="16"></label>
            <label class="field">Database user suffix<input v-model.trim="userSuffix" required pattern="[a-z0-9]{1,16}" maxlength="16"></label>
          </div>
          <button class="primary" type="submit" :disabled="!account">Create database</button>
        </fieldset>
        <p v-else>No hosting accounts are available.</p>
      </ResourceState>
      <button type="button" class="form-actions" :disabled="busy" @click="creating = false">Cancel</button>
    </form>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.length" label="Databases">
        <thead role="rowgroup">
          <tr role="row"><th role="columnheader" scope="col">Database</th><th role="columnheader" scope="col">User</th><th role="columnheader" scope="col">Account ID</th><th role="columnheader" scope="col">Actions</th></tr>
        </thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="database in data" :key="database.id">
            <th role="rowheader" scope="row">
              {{ database.name }}
              <Badge v-if="database.pending_action === 'appinstall'" tone="warning">App installation pending</Badge>
            </th><td class="mono" role="cell" data-label="User">{{ database.db_user }}</td><td class="mono" role="cell" data-label="Account ID">{{ database.account_id }}</td>
            <td role="cell" data-label="Actions">
              <RowActions :label="`Actions for ${database.name}`">
                <button type="button" :disabled="locked || creating || !database.phpmyadmin_available"
                  :aria-label="`Open phpMyAdmin for ${database.name}`" @click="openPhpMyAdmin(database.id)">Open phpMyAdmin</button>
                <button type="button" :disabled="locked || creating || database.pending_action === 'appinstall'" @click="requestReset(database)">Reset password</button>
                <button type="button" :disabled="locked || creating || database.pending_action === 'appinstall'" @click="requestRemove(database)">Delete</button>
              </RowActions>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else title="No databases." />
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
