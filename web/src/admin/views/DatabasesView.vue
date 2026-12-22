<script setup lang="ts">
import { t } from '../../shared/i18n'

import PageHeader from '../../shared/components/PageHeader.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import { useConfirmation } from '../../shared/confirmation'
import Badge from '../../shared/components/StatusPill.vue'
import DataTable from '../../shared/components/DataTable.vue'
import RowActions from '../../shared/components/RowActions.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, ref } from 'vue'
import { useManagedTerminalJob } from '../../shared/terminal-jobs'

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
const { data, pending, error, refresh } = useResource(api.databases, () => t('couldNotLoadDatabases'))
const component = useResource(api.postgresql, () => t('couldNotLoadPostgresqlStatus'))
const remoteMysql = useResource(api.remoteMysqlStatus, () => t('couldNotLoadRemoteMysqlStatus'))
const { busy: enabling, run: runEnable } = useAction()
const { busy: changingRemote, run: runRemote } = useAction()
const engine = ref<AdminSchema['DatabaseView']['engine']>('mariadb')
const accounts = useResource(api.accounts, () => t('couldNotLoadAccounts'))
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

const { track, tracking } = useManagedTerminalJob(() => component.data.value?.pending_job_id, t('installingPostgresql'), '/databases', enableSettled)

function requestEnable() {
  confirmation.value = {
    title: t('enablePostgresql'),
    message: t('installPostgresqlFromTheDistributionAndStartTheLocal'),
    action: t('enablePostgresql'),
    run: () => runEnable(async (signal) => {
      const result = await api.enablePostgresql(signal)
      if (!signal.aborted) track(result.job_id)
    }, t('couldNotQueuePostgresqlInstallation')),
  }
}

function enableSettled() {
  void component.refresh()
}

function toggleRemoteMysql() {
  const enabled = !remoteMysql.data.value?.enabled
  confirmation.value = {
    title: enabled ? t('allowRemoteMysqlAccess') : t('disableRemoteMysqlAccess'),
    message: enabled
      ? t('mariadbRestartsToPrepareRemoteAccessClientsWithAn')
      : t('thisRemovesAllRemoteMysqlSourceRulesAndRestarts'),
    action: enabled ? t('allowRemoteMysqlAccess') : t('disableRemoteMysqlAccess'),
    danger: !enabled,
    run: () => runRemote(async (signal) => {
      const status = await api.setRemoteMysql(enabled, signal)
      if (!signal.aborted) remoteMysql.data.value = status
    }, t('couldNotChangeRemoteMysqlAccess')),
  }
}

function create() {
  const owner = account.value
  if (!owner || locked.value) return
  const body = {
    account_id: owner.id,
    ...(engine.value === 'postgresql' ? { engine: engine.value } : {}),
    name: `${owner.username}_${databaseSuffix.value}`,
    db_user: `${owner.username}_${userSuffix.value}`,
  }
  void runWithPassword(async (signal) => {
    const { password } = await api.createDatabase(body, signal)
    if (signal.aborted) return
    if (password) credential.value = { dbUser: body.db_user, password }
    else toast.show(t('databaseCreated'))
    creating.value = false
    accountId.value = null
    engine.value = 'mariadb'
    databaseSuffix.value = ''
    userSuffix.value = ''
    void refresh()
  }, t('couldNotCreateTheDatabaseRefreshThe'), false)
}

function requestReset(database: AdminSchema['DatabaseView']) {
  if (locked.value || database.pending_action === 'appinstall') return
  confirmation.value = {
    title: t('resetPassword'),
    message: t('resetThePasswordForDbUserUpdateAnyApplications', { db_user: database.db_user })
      + (database.engine === 'mariadb' ? t('resettingThePasswordAlsoRemovesAnyRemote') : ''),
    action: t('resetPassword'),
    run: () => reset(database),
  }
}

function reset(database: AdminSchema['DatabaseView']) {
  if (locked.value || database.pending_action === 'appinstall') return
  void runWithPassword(async (signal) => {
    const { password } = await api.resetDatabasePassword(database.id, signal)
    if (signal.aborted) return
    if (password) credential.value = { dbUser: database.db_user, password }
    else toast.show(t('databasePasswordReset'))
  }, t('couldNotConfirmThePasswordReset'), false)
}

function requestRemove(database: AdminSchema['DatabaseView']) {
  if (locked.value || database.pending_action === 'appinstall') return
  confirmation.value = {
    title: t('deleteDatabase'),
    message: t('permanentlyDeleteTheDatabaseNameAndItsData', { name: database.name }),
    action: t('deleteDatabase'),
    danger: true,
    verification: database.name,
    run: () => remove(database),
  }
}

function remove(database: AdminSchema['DatabaseView']) {
  if (locked.value || database.pending_action === 'appinstall') return
  void runDelete(async (signal) => {
    await api.deleteDatabase(database.id)
    if (signal.aborted) return
    toast.show(t('databaseDeleted'))
    await refresh()
  }, t('couldNotDeleteTheDatabase'))
}
</script>

<template>
  <section>
    <PageHeader id="new-database" tabindex="-1" :title="t('databases')" :description="t('storeAndManageDatabasesForHostingAccounts')">
      <button class="primary" type="button" :disabled="locked || creating || !data" @click="creating = true">{{ t('newDatabase') }}</button>
      <template #secondary>
        <button type="button" :disabled="busy || pending" @click="refresh">{{ t('refresh') }}</button>
      </template>
    </PageHeader>

    <section class="admin-surface" aria-labelledby="postgresql-heading">
      <h3 id="postgresql-heading">PostgreSQL</h3>
      <ResourceState :pending="component.pending.value" :error="component.error.value" @retry="component.refresh">
        <template v-if="component.data.value">
          <p v-if="component.data.value.enabled">
            {{ t('unixSocketDirectory') }} <code>{{ component.data.value.socket }}</code>{{ t('port') }} <code>{{ component.data.value.port }}</code>.
          </p>
          <button v-else type="button" :disabled="enabling || tracking || locked" @click="requestEnable">{{ t('enablePostgresql') }}</button>
        </template>
      </ResourceState>
    </section>

    <section class="admin-surface" aria-labelledby="remote-mysql-heading">
      <h3 id="remote-mysql-heading">{{ t('remoteMysqlAccess') }}</h3>
      <ResourceState :pending="remoteMysql.pending.value" :error="remoteMysql.error.value" @retry="remoteMysql.refresh">
        <template v-if="remoteMysql.data.value?.supported || remoteMysql.data.value?.enabled">
          <p>{{ remoteMysql.data.value.enabled ? t('allowedForPlansWithRemoteMysqlAccess') : t('disabledOnThisServer') }}</p>
          <button type="button" :disabled="changingRemote || locked" @click="toggleRemoteMysql">
            {{ remoteMysql.data.value.enabled ? t('disableRemoteAccess') : t('allowRemoteAccess') }}
          </button>
        </template>
        <p v-else-if="remoteMysql.data.value">{{ t('remoteAccessRequiresMariadbAndALocalListenerAddress') }}</p>
      </ResourceState>
    </section>

    <DatabaseCredential v-if="credential" v-bind="credential" class="admin-surface admin-form"
      @copy="copyPassword" @done="credential = null" />

    <form v-if="creating" class="admin-surface admin-form" @submit.prevent="create">
      <h3>{{ t('newDatabase') }}</h3>
      <ResourceState :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
        <fieldset v-if="accounts.data.value?.length" :disabled="locked">
          <label class="field">{{ t('account') }}
            <select v-model="accountId" required>
              <option :value="null" disabled>{{ t('selectAnAccount') }}</option>
              <option v-for="item in accounts.data.value" :key="item.id" :value="item.id">{{ item.username }}</option>
            </select>
          </label>
          <label v-if="component.data.value?.enabled" class="field">{{ t('engine') }}
            <select v-model="engine">
              <option value="mariadb">{{ t('mysqlMariadb') }}</option>
              <option value="postgresql">PostgreSQL</option>
            </select>
          </label>
          <p v-if="account">{{ t('namesStartWith') }} <code>{{ account.username }}_</code>.</p>
          <div class="form-grid">
            <label class="field">{{ t('databaseSuffix') }}<input v-model.trim="databaseSuffix" required pattern="[a-z0-9]{1,16}" maxlength="16"></label>
            <label class="field">{{ t('databaseUserSuffix') }}<input v-model.trim="userSuffix" required pattern="[a-z0-9]{1,16}" maxlength="16"></label>
          </div>
          <button class="primary" type="submit" :disabled="!account">{{ t('createDatabase') }}</button>
        </fieldset>
        <p v-else>{{ t('noHostingAccountsAreAvailable') }}</p>
      </ResourceState>
      <button type="button" class="form-actions" :disabled="busy" @click="creating = false">{{ t('cancel') }}</button>
    </form>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="data?.length" :label="t('databases')" :rows="data" :search-text="database => `${database.name} ${database.db_user}`" :sort-text="database => database.name" v-slot="{ rows }">
        <thead role="rowgroup">
          <tr role="row"><th role="columnheader" scope="col">{{ t('database2') }}</th><th role="columnheader" scope="col">{{ t('user') }}</th><th role="columnheader" scope="col">{{ t('accountId') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th></tr>
        </thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="database in rows" :key="database.id">
            <th role="rowheader" scope="row">
              {{ database.name }} <span v-if="database.engine === 'postgresql'">{{ t('postgresql') }}</span>
              <Badge v-if="database.pending_action === 'appinstall'" tone="warning">{{ t('appInstallationPending') }}</Badge>
            </th><td class="mono" role="cell" :data-label="t('user')">{{ database.db_user }}</td><td class="mono" role="cell" :data-label="t('accountId')">{{ database.account_id }}</td>
            <td role="cell" :data-label="t('actions')">
              <RowActions :label="t('actionsForName', { name: database.name })">
                <button v-if="database.engine !== 'postgresql'" type="button" :disabled="locked || creating || !database.phpmyadmin_available"
                  :aria-label="t('openPhpmyadminForName', { name: database.name })" @click="openPhpMyAdmin(database.id)">{{ t('openPhpmyadmin') }}</button>
                <button type="button" :disabled="locked || creating || database.pending_action === 'appinstall'" @click="requestReset(database)">{{ t('resetPassword') }}</button>
                <button class="danger" type="button" :disabled="locked || creating || database.pending_action === 'appinstall'" @click="requestRemove(database)">{{ t('delete') }}</button>
              </RowActions>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else :title="t('noDatabases')" />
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
