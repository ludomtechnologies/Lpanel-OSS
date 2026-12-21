<script setup lang="ts">
import PageHeader from '../../shared/components/PageHeader.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import { useConfirmation } from '../../shared/confirmation'
import Badge from '../../shared/components/StatusPill.vue'
import DataTable from '../../shared/components/DataTable.vue'
import RowActions from '../../shared/components/RowActions.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, ref, watchPostEffect } from 'vue'

import DatabaseCredential from '../../shared/components/DatabaseCredential.vue'
import RemoteMysqlAccess from '../components/RemoteMysqlAccess.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useDatabaseCredential } from '../../shared/databaseCredential'
import { usePhpMyAdmin } from '../../shared/phpmyadmin'
import { useAction, useResource } from '../../shared/resource'
import { useSessionStore } from '../../shared/session'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientDatabase as Database } from '../api'

const pendingLabels: Record<NonNullable<Database['pending_action']>, string> = {
  appinstall: 'App installation pending',
  create: 'Creation pending',
  delete: 'Deletion pending',
  set_password: 'Password reset pending',
}
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const api = useClientApi()
const session = useSessionStore()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.databases, 'Could not load your databases.')
const postgresql = useResource(api.postgresql, 'Could not load PostgreSQL status.')
const engine = ref<Database['engine']>('mariadb')
const accounts = useResource(api.accounts, 'Could not load your accounts.')
const available = computed(() => accounts.data.value?.filter(
  (item) => item.status === 'active' && item.database_count < item.plan.max_databases,
) ?? [])
const { busy: generating, run: runGenerate } = useAction()
const { busy: deleting, run: runDelete } = useAction()
const { busy: opening, open: openPhpMyAdmin } = usePhpMyAdmin(api.openPhpMyAdmin)
const { credential, passwordProtected, copyPassword } = useDatabaseCredential('databases', generating)
const locked = computed(() => passwordProtected.value || deleting.value || opening.value || session.signingOut)
const accountId = ref<number | ''>('')
const account = computed(() => available.value.find(({ id }) => id === accountId.value))
const suffix = ref('')
const userSuffix = ref('')
const remote = ref<Database>()

function create() {
  const owner = account.value
  if (pending.value || locked.value || !owner) return
  const body = {
    account_id: owner.id,
    ...(engine.value === 'postgresql' ? { engine: engine.value } : {}),
    name: `${owner.username}_${suffix.value}`,
    db_user: `${owner.username}_${userSuffix.value}`,
  }
  void runGenerate(async (signal) => {
    const { password } = await api.createDatabase(body, signal)
    if (signal.aborted) return
    credential.value = { dbUser: body.db_user, password }
    suffix.value = ''
    userSuffix.value = ''
    void accounts.refresh()
    void refresh()
  }, 'Could not create the database. Refresh the list before trying again.', false)
}

function canResetPassword(database: Database) {
  return (!database.pending_action || database.pending_action === 'set_password')
    && accounts.data.value?.some(({ id, status }) => id === database.account_id && status === 'active')
}

function requestResetPassword(database: Database) {
  if (pending.value || locked.value || !canResetPassword(database)) return
  confirmation.value = {
    title: 'Reset password',
    message: `Reset the password for ${database.db_user}? Applications using the current password will need the new one.`
      + (database.engine === 'mariadb' ? ' Resetting the password also removes any remote MySQL source rules.' : ''),
    action: 'Reset password',
    run: () => resetPassword(database),
  }
}

function resetPassword(database: Database) {
  if (pending.value || locked.value || !canResetPassword(database)) return
  void runGenerate(async (signal) => {
    const { password } = await api.resetDatabasePassword(database.id, signal)
    if (signal.aborted) return
    if (remote.value?.id === database.id) remote.value = undefined
    credential.value = { dbUser: database.db_user, password }
    void refresh()
  }, 'Could not reset the database password.', false)
}

function requestRemove(database: Database) {
  if (pending.value || locked.value || database.pending_action === 'appinstall') return
  confirmation.value = {
    title: 'Delete database',
    message: `Permanently delete ${database.name} and its data?`,
    action: 'Delete database',
    danger: true,
    verification: database.name,
    run: () => remove(database),
  }
}

function remove(database: Database) {
  if (pending.value || locked.value || database.pending_action === 'appinstall') return
  void runDelete(async (signal) => {
    await api.deleteDatabase(database.id, signal)
    if (signal.aborted) return
    if (remote.value?.id === database.id) remote.value = undefined
    toast.show('Database deleted.')
    void accounts.refresh()
    await refresh()
  }, 'Could not delete the database.')
}

function refreshDatabases() {
  void accounts.refresh()
  void postgresql.refresh()
  void refresh()
}
watchPostEffect(() => {
  if (globalThis.location?.hash !== '#add-database' || !available.value.length) return
  const form = globalThis.document?.getElementById('add-database')
  form?.focus()
  form?.scrollIntoView?.({ block: 'start' })
})
</script>

<template>
  <section aria-labelledby="databases-title">
    <PageHeader title="Databases" description="Create and manage databases for your hosting accounts." heading-id="databases-title">
      <button type="button" :disabled="pending || locked" @click="refreshDatabases">Refresh</button>
    </PageHeader>
    <p v-if="postgresql.data.value?.enabled">
      PostgreSQL uses Unix socket directory <code>{{ postgresql.data.value.socket }}</code>, port
      <code>{{ postgresql.data.value.port }}</code>.
    </p>
    <DatabaseCredential v-if="credential" v-bind="credential" class="client-surface client-form"
      @copy="copyPassword" @done="credential = null" />
    <ResourceState v-if="!credential" :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
      <form v-if="available.length" id="add-database" class="client-surface client-form" tabindex="-1" @submit.prevent="create">
        <h3>Add a database</h3>
        <fieldset :disabled="locked">
          <div class="form-scroll-area">
            <label class="field">Account
              <select v-model="accountId" required>
                <option value="" disabled>Select an account</option>
                <option v-for="item in available" :key="item.id" :value="item.id">{{ item.username }}</option>
              </select>
            </label>
            <label v-if="postgresql.data.value?.enabled" class="field">Engine
              <select v-model="engine">
                <option value="mariadb">MySQL / MariaDB</option>
                <option value="postgresql">PostgreSQL</option>
              </select>
            </label>
            <p v-if="account">Names start with <code>{{ account.username }}_</code>.</p>
            <div class="client-grid">
              <label class="field">Database suffix<input v-model.trim="suffix" required pattern="[a-z0-9]{1,16}" maxlength="16"></label>
              <label class="field">Database user suffix<input v-model.trim="userSuffix" required pattern="[a-z0-9]{1,16}" maxlength="16"></label>
            </div>
          </div>
          <div class="actions form-action-bar">
            <button class="primary" type="submit" :disabled="!account">Create database</button>
          </div>
        </fieldset>
      </form>
      <EmptyState v-else title="No active account has room for another database." />
    </ResourceState>

    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <RemoteMysqlAccess v-if="remote" :key="remote.id" :database="remote" @close="remote = undefined" />
      <DataTable v-if="data?.length" label="Databases" :rows="data" :search-text="database => `${database.name} ${database.db_user}`" :sort-text="database => database.name" v-slot="{ rows }">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Database</th><th role="columnheader" scope="col">User</th><th role="columnheader" scope="col">Account</th><th role="columnheader" scope="col">Actions</th></tr></thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="database in rows" :key="database.id">
            <th role="rowheader" scope="row">
              {{ database.name }} <span v-if="database.engine === 'postgresql'">(PostgreSQL)</span>
              <Badge v-if="database.pending_action" tone="warning">{{ pendingLabels[database.pending_action] }}</Badge>
              <Badge v-if="database.password_reset_required && !database.pending_action" tone="warning">Password reset required</Badge>
            </th><td class="mono" role="cell" data-label="User">{{ database.db_user }}</td>
            <td class="mono" role="cell" data-label="Account">{{ database.account_username }}</td>
            <td role="cell" data-label="Actions">
              <RowActions :label="`Actions for ${database.name}`">
                <button v-if="database.engine === 'mariadb'" type="button" :disabled="locked || !!database.pending_action"
                  :aria-label="`Remote access for ${database.name}`" @click="remote = database">Remote access</button>
                <button v-if="database.engine !== 'postgresql'" type="button" :disabled="locked || !database.phpmyadmin_available"
                  :aria-label="`Open phpMyAdmin for ${database.name}`" @click="openPhpMyAdmin(database.id)">Open phpMyAdmin</button>
                <button type="button" :disabled="locked || !canResetPassword(database)"
                  :aria-label="`Reset password for ${database.name}`" @click="requestResetPassword(database)">Reset password</button>
                <button class="danger" type="button" :disabled="locked || database.pending_action === 'appinstall'" :aria-label="`Delete ${database.name}`" @click="requestRemove(database)">Delete</button>
              </RowActions>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else title="You have no databases yet." />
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
