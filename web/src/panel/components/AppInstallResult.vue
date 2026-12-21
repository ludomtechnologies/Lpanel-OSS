<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed } from 'vue'

import CopyText from '../../shared/components/CopyText.vue'
import type { TerminalEntry } from '../../shared/terminal-jobs'
import { installTarget } from '../../shared/terminal-lines'
import { useAppInstallPassword } from '../app-install-password'

const props = defineProps<{ entry: TerminalEntry }>()
const { credential, passwordProtected, recover, recoveredId, recoveryErrorId } = useAppInstallPassword()
const job = computed(() => props.entry.snapshot?.job)
const target = computed(() => installTarget(job.value))
const receipt = computed(() => credential.value?.id === props.entry.id ? credential.value : null)
const canRecover = computed(() => job.value && 'app_install_password_available' in job.value
  && job.value.app_install_password_available && recoveredId.value !== props.entry.id)
const siteUrl = computed(() => {
  const value = target.value
  if (!value || !/^[a-z\d.-]+$/i.test(value.domain) || !/^\/(?:[\w-]+(?:\/[\w-]+)*)?$/.test(value.path)) return
  return `${value.ssl_enabled ? 'https:' : 'http:'}//${value.domain}${value.path === '/' ? '' : value.path}/`
})
const adminUrl = computed(() => {
  const value = target.value
  if (!value?.ssl_enabled || !siteUrl.value) return
  if (value.app === 'wordpress') return `${siteUrl.value}wp-login.php`
  if (value.app === 'joomla') return `${siteUrl.value}administrator/`
  return undefined
})
</script>

<template>
  <div v-if="job?.status === 'ok' && siteUrl" class="app-terminal-links">
    <a :href="siteUrl" target="_blank" rel="noopener noreferrer">{{ siteUrl }}</a>
    <a v-if="adminUrl" :href="adminUrl" target="_blank" rel="noopener noreferrer">{{ t('administratorLogin') }}</a>
  </div>
  <div v-if="receipt" class="app-terminal-password">
    <p v-if="receipt.username">{{ t('saveThePasswordFor') }} <strong>{{ receipt.username }}</strong> {{ t('beforeSelectingDone') }}</p>
    <label class="field">{{ receipt.websiteWizard ? t('saveYourWebsiteAdministratorPassword') : t('generatedAdministratorPassword') }}
      <input :value="receipt.password" readonly autocomplete="off" spellcheck="false">
    </label>
    <div class="actions">
      <CopyText :text="receipt.password" :label="t('copyPassword')" />
      <button type="button" @click="credential = null">{{ receipt.websiteWizard ? t('iSavedIt') : t('done') }}</button>
    </div>
  </div>
  <div v-else-if="canRecover" class="app-terminal-password">
    <button type="button" :disabled="passwordProtected" @click="recover(entry.id)">{{ t('recoverAdministratorPassword') }}</button>
    <p v-if="recoveryErrorId === entry.id" role="alert">{{ t('couldNotRecoverTheAppAdministratorPassword') }}</p>
  </div>
</template>

<style scoped>
.app-terminal-links { display: flex; flex-wrap: wrap; gap: .35rem 1rem; margin: .15rem 1.15rem .85rem; }
.app-terminal-password { padding: .4rem 1.15rem 1rem; }
.app-terminal-password input {
  width: 100%;
  color: #edf3fc;
  background: #0b121c;
  border: 1px solid #40516a;
}
</style>
