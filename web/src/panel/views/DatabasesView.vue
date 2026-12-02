<script setup lang="ts">
import { computed, ref } from 'vue'

import DatabaseCredential from '../../shared/components/DatabaseCredential.vue'
import ResourceState from '../../shared/components/ResourceState.vue'
import { useDatabaseCredential } from '../../shared/databaseCredential'
import { usePhpMyAdmin } from '../../shared/phpmyadmin'
import { useAction, useResource } from '../../shared/resource'
import { useSessionStore } from '../../shared/session'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'

type Database = ClientSchema['ClientDatabaseView']

const pendingLabels: Record<NonNullable<Database['pending_action']>, string> = {
  appinstall: 'App installation pending',
  create: 'Creation pending',
  delete: 'Deletion pending',
  set_password: 'Password reset pending',
}
const api = useClientApi()
const session = useSessionStore()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.databases, 'Could not load your databases.')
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

function create() {
  const owner = account.value
  if (pending.value || locked.value || !owner) return
  const body = {
    account_id: owner.id,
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

function resetPassword(database: Database) {
  if (pending.value || locked.value || !canResetPassword(database)
    || !globalThis.confirm(`Reset the password for ${database.db_user}? Applications using the current password will need the new one.`)) return
  void runGenerate(async (signal) => {
    const { password } = await api.resetDatabasePassword(database.id, signal)
    if (signal.aborted) return
    credential.value = { dbUser: database.db_user, password }
    void refresh()
  }, 'Could not reset the database password.', false)
}

function remove(database: Database) {
  if (pending.value || locked.value || database.pending_action === 'appinstall' || !globalThis.confirm(`Permanently delete ${database.name} and its data?`)) return
  void runDelete(async (signal) => {
    await api.deleteDatabase(database.id, signal)
    if (signal.aborted) return
    toast.show('Database deleted.')
    void accounts.refresh()
    await refresh()
  }, 'Could not delete the database.')
}

function refreshDatabases() {
  void accounts.refresh()
  void refresh()
}
</script>

<template>
  <section aria-labelledby="databases-title">
    <div class="client-heading">
      <h2 id="databases-title">Databases</h2>
      <button type="button" :disabled="pending || locked" @click="refreshDatabases">Refresh</button>
    </div>
    <DatabaseCredential v-if="credential" v-bind="credential" class="client-surface client-form"
      @copy="copyPassword" @done="credential = null" />
    <ResourceState v-if="!credential" :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
      <form v-if="available.length" class="client-surface client-form" @submit.prevent="create">
        <h3>Add a database</h3>
        <fieldset :disabled="locked">
          <label class="field">Account
            <select v-model="accountId" required>
              <option value="" disabled>Select an account</option>
              <option v-for="item in available" :key="item.id" :value="item.id">{{ item.username }}</option>
            </select>
          </label>
          <p v-if="account">Names start with <code>{{ account.username }}_</code>.</p>
          <div class="client-grid">
            <label class="field">Database suffix<input v-model.trim="suffix" required pattern="[a-z0-9]{1,16}" maxlength="16"></label>
            <label class="field">Database user suffix<input v-model.trim="userSuffix" required pattern="[a-z0-9]{1,16}" maxlength="16"></label>
          </div>
          <button class="primary" type="submit" :disabled="!account">Create database</button>
        </fieldset>
      </form>
      <p v-else class="client-surface">No active account has room for another database.</p>
    </ResourceState>

    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <div v-if="data?.length" class="client-table">
        <table aria-label="Databases">
          <thead><tr><th scope="col">Database</th><th scope="col">User</th><th scope="col">Account</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            <tr v-for="database in data" :key="database.id">
              <th scope="row">
                {{ database.name }}
                <small v-if="database.pending_action">{{ pendingLabels[database.pending_action] }}</small>
                <small v-if="database.password_reset_required && !database.pending_action">Password reset required</small>
              </th><td>{{ database.db_user }}</td>
              <td>{{ database.account_username }}</td>
              <td>
                <div class="actions">
                  <button type="button" :disabled="locked || !database.phpmyadmin_available"
                    :aria-label="`Open phpMyAdmin for ${database.name}`" @click="openPhpMyAdmin(database.id)">Open phpMyAdmin</button>
                  <button type="button" :disabled="locked || !canResetPassword(database)"
                    :aria-label="`Reset password for ${database.name}`" @click="resetPassword(database)">Reset password</button>
                  <button type="button" :disabled="locked || database.pending_action === 'appinstall'" :aria-label="`Delete ${database.name}`" @click="remove(database)">Delete</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="client-surface">You have no databases yet.</p>
    </ResourceState>
  </section>
</template>
