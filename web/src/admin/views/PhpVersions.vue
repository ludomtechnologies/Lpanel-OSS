<script setup lang="ts">
import { computed } from 'vue'

import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useAction, useResource } from '../../shared/resource'
import { useManagedTerminalJob } from '../../shared/terminal-jobs'
import { useAdminApi, type AdminSchema } from '../api'

const api = useAdminApi()
const { data, pending, error, refresh } = useResource(
  api.phpVersions,
  'Could not load PHP versions. Retry or check the LUDOM PANEL agent log for details.',
)
const { busy, run } = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const { track, tracking } = useManagedTerminalJob(() => data.value?.pending_job_id, 'Managing PHP versions', '/settings/php', refresh)
const disabled = computed(() => busy.value || pending.value || tracking.value)

function apply(change: AdminSchema['PhpChangeRequest']['change']) {
  if (disabled.value) return
  const title = change.action === 'enable_source' ? 'Enabling the PHP package repository'
    : `${{ install: 'Installing', remove: 'Removing', set_default: 'Setting default' }[change.action]} PHP ${change.version}`
  void run(async (signal) => {
    const result = await api.managePhpVersion({ change }, signal)
    if (!signal.aborted) track(result.job_id, title)
  }, 'Could not queue the PHP version change.')
}

function remove(version: string) {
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
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p v-if="data.os">{{ data.os }}</p>
        <p v-if="data.os && !data.third_party_enabled">
          Enable the signed packages.sury.org repository to see and install additional PHP versions.
        </p>
        <div class="actions">
          <button v-if="data.os && !data.third_party_enabled" type="button" :disabled="disabled" @click="apply({ action: 'enable_source' })">
            Enable third-party repository
          </button>
          <button type="button" :disabled="disabled" @click="refresh">Refresh PHP versions</button>
        </div>
        <DataTable v-if="data.versions.length" label="PHP versions">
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
                {{ entry.version === data.default_version ? 'Default' : entry.installed ? 'Installed' : 'Available' }}
              </td>
              <td role="cell" data-label="Distribution">{{ entry.distribution ? 'Available' : '—' }}</td>
              <td role="cell" data-label="Third-party repository">{{ entry.third_party ? 'Available' : '—' }}</td>
              <td role="cell" data-label="Actions">
                <div class="actions">
                  <button v-if="!entry.installed" type="button" :disabled="disabled" :aria-label="`Install PHP ${entry.version}`" @click="apply({ action: 'install', version: entry.version })">
                    Install
                  </button>
                  <template v-else-if="entry.version !== data.default_version">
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
    <ConfirmDialog v-if="confirmation" v-bind="confirmation" @close="closeConfirmation" @confirm="confirmAction" />
  </section>
</template>
