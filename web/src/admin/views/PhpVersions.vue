<script setup lang="ts">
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
  'Could not load PHP versions. Retry or check the LUDOM PANEL agent log for details.',
)
const { busy, run } = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const libraries = ref<{ name: string; architecture: string; installed: string | null; next: string }[]>([])
const { track, tracking, failure, dismiss } = useManagedTerminalJob(
  () => data.value?.pending_job_id, 'Managing PHP versions', '/settings/php', (completed) => {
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
  ? 'Update third-party repository' : data.value?.third_party_enabled
    ? 'Check for PPA builds' : 'Enable third-party repository')

function apply(change: AdminSchema['PhpChangeRequest']['change']) {
  if (disabled.value) return
  const title = change.action === 'enable_source'
    ? (data.value?.third_party_enabled ? 'Checking the PHP package repository' : 'Enabling the PHP package repository')
    : `${{ install: 'Installing', remove: 'Removing', set_default: 'Setting default' }[change.action]} PHP ${change.version}`
  void run(async (signal) => {
    const result = await api.managePhpVersion({ change }, signal)
    if (!signal.aborted) track(result.job_id, title)
  }, 'Could not queue the PHP version change.')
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
    title: `Install PHP ${version}`,
    message: changes.length
      ? `Installing PHP ${version} also changes these system packages from the PHP repository.`
      : `The package plan changed. It now requires no system library changes. Install PHP ${version}?`,
    action: changes.length ? 'Upgrade and install' : 'Install',
    run: () => apply({ action: 'install', version, confirmation_digest: digest }),
  }
}

function remove(version: string) {
  libraries.value = []
  confirmation.value = {
    title: 'Remove PHP ' + version,
    message: `Remove the PHP ${version} FPM service from this server?`,
    action: 'Remove',
    danger: true,
    run: () => apply({ action: 'remove', version }),
  }
}
</script>

<template>
  <section class="admin-surface" aria-labelledby="php-versions-heading">
    <h3 id="php-versions-heading">PHP versions</h3>
    <p v-if="failure" class="error" role="alert">{{ failure }}</p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p v-if="data.os">{{ data.os }}</p>
        <p v-if="data.third_party_enabled && data.third_party_name">Active PHP repository · {{ data.third_party_name }}</p>
        <p v-if="data.third_party_needs_update">
          Update the managed PHP repository before installing another version.
        </p>
        <p v-else-if="data.third_party_name && !data.third_party_enabled">
          Enable {{ data.third_party_name }} to see additional PHP versions.
        </p>
        <p v-else-if="data.third_party_name && !data.versions.some(version => version.third_party)">
          The local APT indexes list no PHP-FPM packages from {{ data.third_party_name }} for this distribution.
        </p>
        <div id="php-repository" class="actions">
          <button v-if="data.os && (!data.third_party_enabled || data.third_party_needs_update || canCheckRepository)" type="button" :disabled="disabled" @click="apply({ action: 'enable_source' })">
            {{ repositoryAction }}
          </button>
          <button type="button" :disabled="disabled" @click="refresh">Refresh PHP versions</button>
        </div>
        <DataTable v-if="data.versions.length" id="php-version-list" label="PHP versions">
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" role="columnheader">PHP</th>
              <th scope="col" role="columnheader">Status</th>
              <th scope="col" role="columnheader">Distribution</th>
              <th scope="col" role="columnheader">Third-party repository</th>
              <th scope="col" role="columnheader">Actions</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <tr v-for="entry in data.versions" :key="entry.version" role="row">
              <th scope="row" role="rowheader">{{ entry.version }}</th>
              <td role="cell" data-label="Status">
                <StatusPill :tone="entry.installed ? 'success' : undefined">{{ entry.version === data.default_version ? 'Default' : entry.installed ? 'Installed' : 'Available' }}</StatusPill>
              </td>
              <td role="cell" data-label="Distribution">{{ entry.distribution ? 'Offered' : '—' }}</td>
              <td role="cell" data-label="Third-party repository">{{ entry.third_party ? 'Offered' : '—' }}</td>
              <td role="cell" data-label="Actions">
                <div class="actions">
                  <button v-if="!entry.installed && !data.third_party_needs_update" type="button" :disabled="disabled" :aria-label="`Install PHP ${entry.version}`" @click="apply({ action: 'install', version: entry.version })">
                    Install
                  </button>
                  <template v-else-if="entry.installed && entry.version !== data.default_version">
                    <button type="button" :disabled="disabled" :aria-label="`Set PHP ${entry.version} as default`" @click="apply({ action: 'set_default', version: entry.version })">
                      Set default
                    </button>
                    <button class="danger" v-if="data.os" type="button" :disabled="disabled" :aria-label="`Remove PHP ${entry.version}`" @click="remove(entry.version)">
                      Remove
                    </button>
                  </template>
                </div>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p v-else>No installed PHP versions or package offers were found.</p>
      </template>
    </ResourceState>
    <ConfirmDialog v-if="confirmation" v-bind="confirmation" :class="{ 'php-upgrade-dialog': libraries.length }"
      @close="closeConfirmation" @confirm="confirmAction">
      <template v-if="libraries.length">
        <div class="php-upgrade-table-scroll" role="region" aria-label="System package changes" tabindex="0">
          <table class="php-upgrade-table" aria-label="System package changes">
            <thead>
              <tr>
                <th scope="col">Package</th>
                <th scope="col" class="php-upgrade-version">Installed</th>
                <th scope="col" class="php-upgrade-version">New</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="entry in libraries" :key="`${entry.name}:${entry.architecture}`">
                <th scope="row">{{ entry.name }}</th>
                <td class="php-upgrade-version">{{ entry.installed ?? 'Not installed' }}</td>
                <td class="php-upgrade-version">{{ entry.next }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="php-upgrade-warning"><strong>System-wide change.</strong> Other programs such as nginx use these packages.</p>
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
