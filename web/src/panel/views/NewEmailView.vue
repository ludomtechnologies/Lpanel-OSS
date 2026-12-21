<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref, watch } from 'vue'

import CopyText from '../../shared/components/CopyText.vue'
import OpenWebmail from '../components/OpenWebmail.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import WizardCard from '../../shared/components/WizardCard.vue'
import { useAction, useResource } from '../../shared/resource'
import { generatedPassword, wizardError } from '../../shared/wizard'
import { useClientApi } from '../api'
import { mailboxChange, mailboxName, mailboxPasswordValid, mailboxStorage, mailAppSettings, passwordStrength } from '../email-flow'

const api = useClientApi()
const mail = useResource(api.mail, t('couldNotLoadYourEmailSettingsTry'), { keepDataOnError: true })
const domains = computed(() => mail.data.value?.domains.filter(({ site_id, authorized, state }) => Number.isSafeInteger(site_id) && authorized && state === 'applied') ?? [])
const id = ref<number>()
const domain = computed(() => domains.value.find(({ site_id }) => site_id === id.value))
watch(domains, (rows) => { if (!id.value) id.value = rows[0]?.site_id }, { immediate: true })
const step = ref(0)
const labels = computed(() => [t('emailAddress'), t('passwordAndReview'), t('mailAppSettings')])
const local = ref('')
const address = computed(() => `${mailboxName(local.value)}@${domain.value?.domain ?? ''}`)
const password = ref('')
const reveal = ref(false)
const message = ref('')
const ready = ref<{ address: string; id: number; local: string }>()
const status = computed(() => {
  const current = mail.data.value?.domains.find(({ site_id }) => site_id === ready.value?.id)
  if (current?.state === 'failed') return 'failed'
  return current?.state === 'applied' && current.mailboxes.some(({ local }) => local === ready.value?.local) ? 'applied' : 'pending'
})
const settings = computed(() => ready.value && mail.data.value ? mailAppSettings(ready.value.address, mail.data.value) : [])
const { busy, run } = useAction()

watch([status, mail.pending, mail.error], ([value, pending, error], _, cleanup) => {
  if (!ready.value || value !== 'pending' || pending || error) return
  const timer = globalThis.setTimeout(mail.refresh, 2_000)
  cleanup(() => globalThis.clearTimeout(timer))
})

function next() {
  const selected = domain.value
  const name = mailboxName(local.value)
  message.value = ''
  if (busy.value || !selected || ready.value) return
  if (!name) {
    message.value = t('enterANameSuchAsHelloOr')
    return
  }
  if (selected.mailboxes.some(({ local }) => local === name) || selected.forwarders.some(({ local }) => local === name) || selected.lists?.includes(name)) {
    message.value = t('thisAddressIsAlreadyInUseChoose')
    return
  }
  if (step.value === 0) {
    step.value = 1
    return
  }
  if (!mailboxPasswordValid(password.value)) {
    message.value = t('useAtLeast12CharactersOrSelect')
    return
  }
  const confirmedAddress = address.value
  void run(async (signal) => {
    try {
      await api.saveMail(selected.site_id, mailboxChange(selected, name, password.value), signal)
      if (signal.aborted) return
      password.value = ''
      ready.value = { address: confirmedAddress, id: selected.site_id, local: name }
      step.value = 2
      await mail.refresh()
    } catch (error) {
      if (signal.aborted) return
      message.value = wizardError(error, t('checkYourPasswordAndAvailableEmailStorage'))
      await mail.refresh()
    }
  }, t('couldNotCreateThisEmailAddressCheck'), false)
}
</script>

<template>
  <section class="easy-touch">
    <PageHeader :title="t('createAnEmailAddress')" :description="t('setUpAnInboxOnYourOwn')" />
    <ResourceState :pending="mail.pending.value && !mail.data.value" :error="ready ? '' : mail.error.value" @retry="mail.refresh">
      <p v-if="!domains.length && !ready">{{ t('yourHostingProviderNeedsToEnableEmail') }}
        <RouterLink :to="{ name: 'mail' }">{{ t('checkYourEmailHosting') }}</RouterLink>.</p>
      <WizardCard v-else :step="step" :steps="labels" :error="message">
        <form v-if="!ready" method="post" @submit.prevent="next">
          <fieldset :disabled="busy">
            <div class="form-scroll-area">
              <template v-if="step === 0">
                <label class="field">{{ t('nameBeforeTheSign') }}
                  <input v-model.trim="local" required maxlength="64" :placeholder="t('hello')" autocomplete="off" spellcheck="false">
                </label>
                <label class="field">{{ t('domain') }}
                  <select v-model="id" required><option v-for="row in domains" :key="row.site_id" :value="row.site_id">{{ row.domain }}</option></select>
                  <small>{{ t('chooseTheWebsiteNameThatGoesAfter') }}</small>
                </label>
              </template>
              <template v-else>
                <dl class="guided-summary">
                  <div><dt>{{ t('emailAddress') }}</dt><dd>{{ address }}</dd></div>
                  <div><dt>{{ t('inboxStorage') }}</dt><dd>{{ mailboxStorage }} MiB</dd></div>
                </dl>
                <label class="field">{{ t('mailAppPassword') }}
                  <input v-model="password" :type="reveal ? 'text' : 'password'" autocomplete="new-password" minlength="12" maxlength="128" required>
                  <small>{{ t('saveThisPasswordInYourPasswordManager') }}</small>
                </label>
                <div class="actions">
                  <button type="button" @click="password = generatedPassword(); reveal = true">{{ t('generatePassword') }}</button>
                  <button type="button" @click="reveal = !reveal">{{ reveal ? t('hidePassword') : t('showPassword') }}</button>
                  <CopyText v-if="password && reveal" :text="password" :label="t('copyPassword')" />
                </div>
                <span v-if="password" role="status">{{ t('passwordStrengthLabel', { label: passwordStrength(password).label }) }}
                  <meter min="0" max="3" :value="passwordStrength(password).value" :aria-label="t('passwordStrength')" />
                </span>
              </template>
            </div>
            <div class="actions form-action-bar">
              <button class="primary" type="submit">{{ busy ? t('creating') : step === 0 ? t('continue') : t('createEmailAddress') }}</button>
              <button v-if="step === 1" type="button" @click="step = 0; message = ''">{{ t('back') }}</button>
            </div>
          </fieldset>
        </form>
        <template v-else>
          <p class="notice" role="status">
            {{ status === 'applied' ? t('addressIsReadyUseTheseSettingsIn', { address: ready.address })
              : status === 'failed' || mail.error.value ? t('weCouldntVerifyThatTheInboxIs')
                : t('wereSettingUpYourInboxWaitFor') }}
          </p>
          <dl class="guided-summary"><div v-for="item in settings" :key="item.label"><dt>{{ item.label }}</dt><dd>{{ item.value }}</dd></div></dl>
          <p>{{ t('useThePasswordYouChoseInThe') }}</p>
          <div class="actions">
            <CopyText :text="settings.map(({ label, value }) => `${label}: ${value}`).join('\n')" :label="t('copySettingsToSend')" />
            <OpenWebmail v-if="status === 'applied'" :url="mail.data.value?.webmail_url" />
            <RouterLink class="button-link primary" :to="{ name: 'mail' }">{{ t('openEmail') }}</RouterLink>
          </div>
          <p><small><RouterLink :to="{ name: 'email-help' }">{{ t('mailAppSetupHelp') }}</RouterLink></small></p>
        </template>
      </WizardCard>
    </ResourceState>
  </section>
</template>
