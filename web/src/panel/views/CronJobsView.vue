<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import SchedulePicker from '../components/SchedulePicker.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{ accountId?: number }>()
const api = useClientApi()
const toast = useToasts()
const accounts = useResource(api.accounts, 'Could not load your hosting accounts.')
const chosenId = ref<number>()
const account = computed(() => props.accountId === undefined
  ? accounts.data.value?.find(({ id }) => id === chosenId.value) ?? accounts.data.value?.[0]
  : accounts.data.value?.find(({ id }) => id === props.accountId))
const { data, pending, error, refresh } = useResource(async (signal) => {
  return account.value ? api.cronJobs(account.value.id, signal) : null
}, 'Could not load cron jobs.')
const { busy, run } = useAction()
const form = ref<ClientSchema['CronSettings']>()
const limit = ref(0)
const phpVersions = ref<string[]>([])
const legacyJobs = ref(0)
const stats = ref<ClientSchema['CronSettingsView']['stats']>({})

function formatRun(timestamp: number | null | undefined) {
  return timestamp == null ? 'Never' : new Date(timestamp * 1000).toLocaleString()
}

function load(value: ClientSchema['CronSettingsView'] | null) {
  form.value = value ? {
    revision: value.revision,
    jobs: value.jobs.map((job) => ({ ...job, kind: { ...job.kind }, args: [...job.args] })),
  } : undefined
  limit.value = value?.limit ?? 0
  phpVersions.value = value?.php_versions ?? []
  legacyJobs.value = value?.legacy_jobs ?? 0
  stats.value = value?.stats ?? {}
}

watch(data, load)
watch(() => account.value?.id, () => {
  load(null)
  void refresh()
})

function addJob() {
  if (!form.value || form.value.jobs.length >= limit.value) return
  form.value.jobs.push({
    id: globalThis.crypto.randomUUID().replaceAll('-', ''),
    schedule: '0 9 * * *',
    kind: phpVersions.value.length ? { type: 'php', php_version: phpVersions.value[0], script: '' } : { type: 'script', path: '' },
    args: [],
    mail_output: false,
  })
}

function changeKind(job: ClientSchema['CronJob'], value: string) {
  job.kind = value === 'php'
    ? { type: 'php', php_version: phpVersions.value[0] ?? '', script: '' }
    : { type: 'script', path: '' }
}

function save() {
  const current = account.value
  if (!current || current.status !== 'active' || !form.value || busy.value) return
  const body = form.value
  void run(async (signal) => {
    const saved = await api.saveCronJobs(current.id, body, signal)
    if (signal.aborted) return
    load(saved)
    toast.show('Scheduled tasks saved.')
  }, 'Check the schedule and the file path, then try again.')
}
</script>

<template>
  <section aria-labelledby="cron-title">
    <PageHeader title="Scheduled tasks" description="Run a website task automatically on a schedule." heading-id="cron-title" />
    <ResourceState :pending="accounts.pending.value" :error="accounts.error.value" @retry="accounts.refresh">
      <EmptyState v-if="!account" title="You have no hosting accounts." />
      <template v-else>
        <label v-if="props.accountId === undefined" class="field">Hosting account
          <select :value="account.id" :disabled="busy" @change="chosenId = Number(($event.target as HTMLSelectElement).value)">
            <option v-for="row in accounts.data.value" :key="row.id" :value="row.id">{{ row.username }}</option>
          </select>
        </label>
        <ResourceState :pending="pending" :error="error" @retry="refresh">
          <form v-if="form" class="client-surface client-form" @submit.prevent="save">
            <p v-if="props.accountId !== undefined">These jobs apply to the entire {{ account.username }} account.</p>
            <p>{{ form.jobs.length }} of {{ limit }} scheduled tasks. Schedules use UTC and jobs run from your account’s home directory.</p>
            <details class="easy-advanced"><summary>Advanced scheduling details</summary><p>Accounts take turns and run one job at a time. Each job can keep one run waiting across minute boundaries. Additional occurrences are counted as missed. Editing a job cancels its queued run. Run history and queues reset when the agent restarts.</p></details>
            <p v-if="legacyJobs" role="status">{{ legacyJobs }} legacy job(s) are disabled. Recreate them as PHP jobs or native executables. Saving removes the legacy entries.</p>
            <p v-if="account.status !== 'active'">Changes require an active account.</p>
            <fieldset :disabled="busy || account.status !== 'active'">
              <div class="form-scroll-area">
                <fieldset v-for="(job, index) in form.jobs" :key="job.id" class="form-grid">
                  <legend>Job {{ index + 1 }}</legend>
                  <SchedulePicker v-model="job.schedule" />
                  <p>Last run: {{ formatRun(stats[job.id]?.last_run) }} · Missed runs: {{ stats[job.id]?.missed_runs ?? 0 }}</p>
                  <label class="field">Job type
                    <select :value="job.kind.type" @change="changeKind(job, ($event.target as HTMLSelectElement).value)">
                      <option value="php" :disabled="!phpVersions.length">PHP</option>
                      <option value="script">Native executable</option>
                    </select>
                  </label>
                  <template v-if="job.kind.type === 'php'">
                    <label class="field">PHP version
                      <select v-model="job.kind.php_version" required>
                        <option v-if="!phpVersions.includes(job.kind.php_version)" :value="job.kind.php_version">{{ job.kind.php_version }} (unavailable)</option>
                        <option v-for="version in phpVersions" :key="version" :value="version">{{ version }}</option>
                      </select>
                    </label>
                    <label class="field">PHP file relative to home
                      <input v-model="job.kind.script" required maxlength="512" placeholder="jobs/task.php">
                    </label>
                  </template>
                  <label v-else class="field">Executable file relative to home
                    <input v-model="job.kind.path" required maxlength="512" placeholder="bin/backup">
                  </label>
                  <label v-for="(_, argument) in job.args" :key="argument" class="field">Argument {{ argument + 1 }}
                    <input v-model="job.args[argument]" maxlength="512">
                    <button type="button" @click="job.args.splice(argument, 1)">Remove argument {{ argument + 1 }}</button>
                  </label>
                  <label class="check-row"><input v-model="job.mail_output" type="checkbox"> Email output to my verified address</label>
                  <div class="actions">
                    <button type="button" :disabled="job.args.length >= 15" @click="job.args.push('')">Add argument</button>
                    <button type="button" @click="form.jobs.splice(index, 1)">Remove job {{ index + 1 }}</button>
                  </div>
                </fieldset>
              </div>
              <div class="actions form-action-bar">
                <button type="button" :disabled="form.jobs.length >= limit" @click="addJob">Add scheduled task</button>
                <button class="primary" type="submit">Save scheduled tasks</button>
                <button type="button" @click="refresh">Reload</button>
              </div>
            </fieldset>
          </form>
        </ResourceState>
      </template>
    </ResourceState>
  </section>
</template>
