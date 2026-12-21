<script setup lang="ts">
import { t } from '../../shared/i18n'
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
  get appinstall() { return t('appInstallationPending') },
  get create() { return t('creationPending') },
  get delete() { return t('deletionPending') },
  get set_password() { return t('passwordResetPending') },
}
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const api = useClientApi()
const session = useSessionStore()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.databases, t('couldNotLoadYourDatabases'))
const postgresql = useResource(api.postgresql, t('couldNotLoadPostgresqlStatus'))
const engine = ref<Database['engine']>('mariadb')
const accounts = useResource(api.accounts, t('couldNotLoadYourAccounts'))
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
  }, t('couldNotCreateTheDatabaseRefreshThe'), false)
}

function canResetPassword(database: Database) {
  return (!database.pending_action || database.pending_action === 'set_password')
    && accounts.data.value?.some(({ id, status }) => id === database.account_id && status === 'active')
}

function requestResetPassword(database: Database) {
  if (pending.value || locked.value || !canResetPassword(database)) return
  confirmation.value = {
    title: t('resetPassword'),
    message: t('resetThePasswordForDbuserApplicationsUsing', { dbUser: database.db_user })
      + (database.engine === 'mariadb' ? t('resettingThePasswordAlsoRemovesAnyRemote') : ''),
    action: t('resetPassword'),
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
  }, t('couldNotResetTheDatabasePassword'), false)
}

function requestRemove(database: Database) {
  if (pending.value || locked.value || database.pending_action === 'appinstall') return
  confirmation.value = {
    title: t('deleteDatabase'),
    message: t('permanentlyDeleteNameAndItsData', { name: database.name }),
    action: t('deleteDatabase'),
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
    toast.show(t('databaseDeleted'))
    void accounts.refresh()
    await refresh()
  }, t('couldNotDeleteTheDatabase'))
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
    <PageHeader :title="t('databases')" :description="t('createAndManageDatabasesForYourHosting')" heading-id="databases-title">
      <button type="button" :disabled="pending || locked" @click="refreshDatabases">{{ t('refresh') }}</button>
    </PageHeader>
    <p v-if="postgresql.data.value?.enabled">
      {{ t('postgresqlUsesUnixSocketDirectory') }} <code>{{ postgresql.data.value.socket }}</code>{{ t('port') }}
      <code>{{ postgresql.data.value.port }}</code>.
    </p>
    <DatabaseCredential v-if="credential" v-bind="credential" class="client-surface client-form"
      @copy="copyPassword" @done="credential = null" />
    <ResourceState v-if="!credential" :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
      <form v-if="available.length" id="add-database" class="client-surface client-form" tabindex="-1" @submit.prevent="create">
        <h3>{{ t('addADatabase') }}</h3>
        <fieldset :disabled="locked">
          <div class="form-scroll-area">
            <label class="field">{{ t('account') }}
              <select v-model="accountId" required>
                <option value="" disabled>{{ t('selectAnAccount') }}</option>
                <option v-for="item in available" :key="item.id" :value="item.id">{{ item.username }}</option>
              </select>
            </label>
            <label v-if="postgresql.data.value?.enabled" class="field">{{ t('engine') }}
              <select v-model="engine">
                <option value="mariadb">{{ t('mysqlMariadb') }}</option>
                <option value="postgresql">PostgreSQL</option>
              </select>
            </label>
            <p v-if="account">{{ t('namesStartWith') }} <code>{{ account.username }}_</code>.</p>
            <div class="client-grid">
              <label class="field">{{ t('databaseSuffix') }}<input v-model.trim="suffix" required pattern="[a-z0-9]{1,16}" maxlength="16"></label>
              <label class="field">{{ t('databaseUserSuffix') }}<input v-model.trim="userSuffix" required pattern="[a-z0-9]{1,16}" maxlength="16"></label>
            </div>
          </div>
          <div class="actions form-action-bar">
            <button class="primary" type="submit" :disabled="!account">{{ t('createDatabase') }}</button>
          </div>
        </fieldset>
      </form>
      <EmptyState v-else :title="t('noActiveAccountHasRoomForAnother')" />
    </ResourceState>

    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <RemoteMysqlAccess v-if="remote" :key="remote.id" :database="remote" @close="remote = undefined" />
      <DataTable v-if="data?.length" :label="t('databases')" :rows="data" :search-text="database => `${database.name} ${database.db_user}`" :sort-text="database => database.name" v-slot="{ rows }">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('database2') }}</th><th role="columnheader" scope="col">{{ t('user') }}</th><th role="columnheader" scope="col">{{ t('account') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th></tr></thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="database in rows" :key="database.id">
            <th role="rowheader" scope="row">
              {{ database.name }} <span v-if="database.engine === 'postgresql'">{{ t('postgresql') }}</span>
              <Badge v-if="database.pending_action" tone="warning">{{ pendingLabels[database.pending_action] }}</Badge>
              <Badge v-if="database.password_reset_required && !database.pending_action" tone="warning">{{ t('passwordResetRequired') }}</Badge>
            </th><td class="mono" role="cell" :data-label="t('user')">{{ database.db_user }}</td>
            <td class="mono" role="cell" :data-label="t('account')">{{ database.account_username }}</td>
            <td role="cell" :data-label="t('actions')">
              <RowActions :label="t('actionsForName', { name: database.name })">
                <button v-if="database.engine === 'mariadb'" type="button" :disabled="locked || !!database.pending_action"
                  :aria-label="t('remoteAccessForName', { name: database.name })" @click="remote = database">{{ t('remoteAccess') }}</button>
                <button v-if="database.engine !== 'postgresql'" type="button" :disabled="locked || !database.phpmyadmin_available"
                  :aria-label="t('openPhpmyadminForName', { name: database.name })" @click="openPhpMyAdmin(database.id)">{{ t('openPhpmyadmin') }}</button>
                <button type="button" :disabled="locked || !canResetPassword(database)"
                  :aria-label="t('resetPasswordForName', { name: database.name })" @click="requestResetPassword(database)">{{ t('resetPassword') }}</button>
                <button class="danger" type="button" :disabled="locked || database.pending_action === 'appinstall'" :aria-label="t('deleteName', { name: database.name })" @click="requestRemove(database)">{{ t('delete') }}</button>
              </RowActions>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else :title="t('youHaveNoDatabasesYet')" />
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
