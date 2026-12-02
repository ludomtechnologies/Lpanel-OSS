<script setup lang="ts">
import { ref, watch } from 'vue'
import { onBeforeRouteUpdate } from 'vue-router'

import type { PanelApi } from '../../shared/api/panel'
import JobProgress from '../../shared/components/JobProgress.vue'
import { usePasswordCredential } from '../../shared/databaseCredential'
import { useAction } from '../../shared/resource'
import { useSessionStore } from '../../shared/session'
import { useClientApi } from '../api'

const props = defineProps<{ jobId: string; loadJob: PanelApi['job'] }>()
const { recoverAppPassword } = useClientApi()
const session = useSessionStore()
const { busy, run } = useAction()
const { credential, passwordProtected, copyPassword } = usePasswordCredential<{ password: string }>(
  'job', busy, 'app administrator',
)
const retrieved = ref(false)

onBeforeRouteUpdate((to, from) => to.params.id === from.params.id || !passwordProtected.value)
watch(() => props.jobId, () => { retrieved.value = false })

function retrieve() {
  if (passwordProtected.value || retrieved.value || session.signingOut) return
  void run(async (signal) => {
    const { password } = await recoverAppPassword(props.jobId, signal)
    if (signal.aborted) return
    credential.value = { password }
    retrieved.value = true
  }, 'Could not recover the app administrator password.', false)
}
</script>

<template>
  <JobProgress :job-id="jobId" :load-job="loadJob">
    <template #default="{ job }">
      <div v-if="credential">
        <label class="field">Generated administrator password
          <input :value="credential.password" readonly autocomplete="off" spellcheck="false">
        </label>
        <div class="actions">
          <button type="button" @click="copyPassword">Copy password</button>
          <button type="button" @click="credential = null">Done</button>
        </div>
      </div>
      <button v-else-if="'app_install_password_available' in job && job.app_install_password_available && !retrieved"
        type="button" :disabled="busy || session.signingOut" @click="retrieve">Recover administrator password</button>
    </template>
  </JobProgress>
</template>
