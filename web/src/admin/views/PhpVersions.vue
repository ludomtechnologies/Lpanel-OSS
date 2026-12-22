<script setup lang="ts">
import { t } from '../../shared/i18n'

import { computed, ref } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import { useAdminApi, type AdminSchema } from '../api'
import { useAction, useSettingsResource } from '../resource'

const api = useAdminApi()
const { data, pending, error, refresh } = useSettingsResource(
  api.phpVersions,
  () => t('couldNotLoadPhpVersionsRetryOrCheckThe'),
)
const { busy, run } = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const libraries = ref<{ name: string; architecture: string; installed: string | null; next: string }[]>([])
const { track, tracking, failure, dismiss } = useManagedTerminalJob(
  () => data.value?.pending_job_id, t('managingPhpVersions'), '/settings/php', (completed) => {
    if (completed?.status === 'ok' && completed.result?.status === 'needs_confirmation') {
      askAboutLibraries(completed.result)
    } else {
      refresh()
    }
  },
)
const disabled = computed(() => busy.value || pending.value || tracking.value)
const canCheckRepository = computed(() => data.value?.os?.startsWith('Ubuntu')
  && data.value.third_party_name === 'packages.sury.org')
const repositoryAction = computed(() => data.value?.third_party_needs_update
  ? t('updateThirdPartyRepository') : data.value?.third_party_enabled
    ? t('checkForPpaBuilds') : t('enableThirdPartyRepository'))

function apply(change: AdminSchema['PhpChangeRequest']['change']) {
  if (disabled.value) return
  const title = change.action === 'enable_source'
    ? (data.value?.third_party_enabled ? t('checkingThePhpPackageRepository') : t('enablingThePhpPackageRepository'))
    : t(({
      install: 'installingPhpVersion', remove: 'removingPhpVersion', set_default: 'settingDefaultPhpVersion',
    } as const)[change.action], { version: change.version })
  void run(async (signal) => {
    const result = await api.managePhpVersion({ change }, signal)
    if (!signal.aborted) track(result.job_id, title)
  }, t('couldNotQueueThePhpVersionChange'))
}

function askAboutLibraries(result: NonNullable<AdminSchema['JobView']['result']>) {
  const { version, packages, digest } = result
  if (typeof version !== 'string' || typeof digest !== 'string' || !Array.isArray(packages)) return
  const changes = packages.flatMap((entry) => {
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return []
    const { name, architecture, current_version, new_version } = entry
    if (typeof name !== 'string' || typeof architecture !== 'string' || typeof new_version !== 'string'
      || (current_version !== null && typeof current_version !== 'string')) return []
    return [{ name, architecture, installed: current_version, next: new_version }]
  })
  if (changes.length !== packages.length) return
  dismiss()
  libraries.value = changes
  confirmation.value = {
    title: t('installPhpVersion', { version }),
    message: changes.length
      ? t('installingPhpVersionAlsoChangesTheseSystemPackagesFrom', { version })
      : t('thePackagePlanChangedItNowRequiresNoSystem', { version }),
    action: changes.length ? t('upgradeAndInstall') : t('install'),
    run: () => apply({ action: 'install', version, confirmation_digest: digest }),
  }
}

function remove(version: string) {
  libraries.value = []
  confirmation.value = {
    title: t('removePhp') + version,
    message: t('removeThePhpVersionFpmServiceFromThisServer', { version }),
    action: t('remove'),
    danger: true,
    run: () => apply({ action: 'remove', version }),
  }
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="php-versions-heading">
    <h3 id="php-versions-heading">{{ t('phpVersions') }}</h3>
    <p v-if="failure" class="error" role="alert">{{ failure }}</p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p v-if="data.os">{{ data.os }}</p>
        <p v-if="data.third_party_enabled && data.third_party_name">{{ t('activePhpRepositoryThirdPartyName', { third_party_name: data.third_party_name }) }}</p>
        <p v-if="data.third_party_needs_update">
          {{ t('updateTheManagedPhpRepositoryBeforeInstallingAnotherVersion') }}
        </p>
        <p v-else-if="data.third_party_name && !data.third_party_enabled">
          {{ t('enableThirdPartyNameToSeeAdditionalPhpVersions', { third_party_name: data.third_party_name }) }}
        </p>
        <p v-else-if="data.third_party_name && !data.versions.some(version => version.third_party)">
          {{ t('theLocalAptIndexesListNoPhpFpmPackages', { third_party_name: data.third_party_name }) }}
        </p>
        <div id="php-repository" class="actions">
          <button v-if="data.os && (!data.third_party_enabled || data.third_party_needs_update || canCheckRepository)" type="button" :disabled="disabled" @click="apply({ action: 'enable_source' })">
            {{ repositoryAction }}
          </button>
          <button type="button" :disabled="disabled" @click="refresh">{{ t('refreshPhpVersions') }}</button>
        </div>
        <DataTable v-if="data.versions.length" id="php-version-list" :label="t('phpVersions')">
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">PHP</th>
              <th scope="col" role="columnheader">{{ t('status') }}</th>
              <th scope="col" role="columnheader">{{ t('distribution') }}</th>
              <th scope="col" role="columnheader">{{ t('thirdPartyRepository') }}</th>
              <th scope="col" role="columnheader">{{ t('actions') }}</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <tr v-for="entry in data.versions" :key="entry.version" role="row">
              <th scope="row" role="rowheader">{{ entry.version }}</th>
              <td role="cell" :data-label="t('status')">
                <StatusPill :tone="entry.installed ? 'success' : undefined">{{ entry.version === data.default_version ? t('default2') : entry.installed ? t('installed') : t('available') }}</StatusPill>
              </td>
              <td role="cell" :data-label="t('distribution')">{{ entry.distribution ? t('offered') : '—' }}</td>
              <td role="cell" :data-label="t('thirdPartyRepository')">{{ entry.third_party ? t('offered') : '—' }}</td>
              <td role="cell" :data-label="t('actions')">
                <div class="actions">
                  <button v-if="!entry.installed && !data.third_party_needs_update" type="button" :disabled="disabled" :aria-label="t('installPhpVersion', { version: entry.version })" @click="apply({ action: 'install', version: entry.version })">
                    {{ t('install') }}
                  </button>
                  <template v-else-if="entry.installed && entry.version !== data.default_version">
                    <button type="button" :disabled="disabled" :aria-label="t('setPhpVersionAsDefault', { version: entry.version })" @click="apply({ action: 'set_default', version: entry.version })">
                      {{ t('setDefault') }}
                    </button>
                    <button class="danger" v-if="data.os" type="button" :disabled="disabled" :aria-label="t('removePhpVersion', { version: entry.version })" @click="remove(entry.version)">
                      {{ t('remove') }}
                    </button>
                  </template>
                </div>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p v-else>{{ t('noInstalledPhpVersionsOrPackageOffersWereFound') }}</p>
      </template>
    </ResourceState>
    <ConfirmDialog v-if="confirmation" v-bind="confirmation" :class="{ 'php-upgrade-dialog': libraries.length }"
      @close="closeConfirmation" @confirm="confirmAction">
      <template v-if="libraries.length">
        <div class="php-upgrade-table-scroll" role="region" :aria-label="t('systemPackageChanges')" tabindex="0">
          <table class="php-upgrade-table" :aria-label="t('systemPackageChanges')">
            <thead>
              <tr>
                <th scope="col">{{ t('package') }}</th>
                <th scope="col" class="php-upgrade-version">{{ t('installed') }}</th>
                <th scope="col" class="php-upgrade-version">{{ t('new2') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="entry in libraries" :key="`${entry.name}:${entry.architecture}`">
                <th scope="row">{{ entry.name }}</th>
                <td class="php-upgrade-version">{{ entry.installed ?? t('notInstalled') }}</td>
                <td class="php-upgrade-version">{{ entry.next }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="php-upgrade-warning"><strong>{{ t('systemWideChange') }}</strong> {{ t('otherProgramsSuchAsNginxUseThesePackages') }}</p>
      </template>
    </ConfirmDialog>
  </section>
</template>


<style scoped>
.php-upgrade-dialog {
  width: min(720px, calc(100% - 2rem));
  inset: 0;
  margin: auto;
  max-block-size: calc(100dvh - 2rem);
}
.php-upgrade-table-scroll {
  overflow-x: auto;
  margin-block-end: var(--space-4);
}
.php-upgrade-table {
  width: max-content;
  min-width: 100%;
  border-collapse: collapse;
  font-size: var(--text-sm);
}
.php-upgrade-table :is(th, td) {
  padding: var(--space-2);
  text-align: left;
  vertical-align: top;
  border-block-end: 1px solid var(--border);
}
.php-upgrade-table .php-upgrade-version {
  text-align: right;
  white-space: nowrap;
}
.php-upgrade-table td { font-family: var(--mono); }
.php-upgrade-table thead { background: var(--surface); }
.php-upgrade-warning {
  padding: var(--space-3);
  border-inline-start: 3px solid var(--warning-text);
}
</style>
