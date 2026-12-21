<script setup lang="ts">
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
const mail = useResource(api.mail, 'Could not load your email settings. Try again in a moment.', { keepDataOnError: true })
const domains = computed(() => mail.data.value?.domains.filter(({ site_id, authorized, state }) => Number.isSafeInteger(site_id) && authorized && state === 'applied') ?? [])
const id = ref<number>()
const domain = computed(() => domains.value.find(({ site_id }) => site_id === id.value))
watch(domains, (rows) => { if (!id.value) id.value = rows[0]?.site_id }, { immediate: true })
const step = ref(0)
const labels = ['Email address', 'Password and review', 'Mail app settings']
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
    message.value = 'Enter a name such as hello or office, using letters, numbers, dots, dashes, or underscores.'
    return
  }
  if (selected.mailboxes.some(({ local }) => local === name) || selected.forwarders.some(({ local }) => local === name) || selected.lists?.includes(name)) {
    message.value = 'This address is already in use. Choose a different name.'
    return
  }
  if (step.value === 0) {
    step.value = 1
    return
  }
  if (!mailboxPasswordValid(password.value)) {
    message.value = 'Use at least 12 characters or select Generate password.'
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
      message.value = wizardError(error, 'Check your password and available email storage, then try again.')
      await mail.refresh()
    }
  }, 'Could not create this email address. Check your email list before trying again.', false)
}
</script>

<template>
  <section class="easy-touch">
    <PageHeader title="Create an email address" description="Set up an inbox on your own domain." />
    <ResourceState :pending="mail.pending.value && !mail.data.value" :error="ready ? '' : mail.error.value" @retry="mail.refresh">
      <p v-if="!domains.length && !ready">Your hosting provider needs to enable email for a website before you can add an address.
        <RouterLink :to="{ name: 'mail' }">Check your email hosting</RouterLink>.</p>
      <WizardCard v-else :step="step" :steps="labels" :error="message">
        <form v-if="!ready" method="post" @submit.prevent="next">
          <fieldset :disabled="busy">
            <div class="form-scroll-area">
              <template v-if="step === 0">
                <label class="field">Name before the @ sign
                  <input v-model.trim="local" required maxlength="64" placeholder="hello" autocomplete="off" spellcheck="false">
                </label>
                <label class="field">Domain
                  <select v-model="id" required><option v-for="row in domains" :key="row.site_id" :value="row.site_id">{{ row.domain }}</option></select>
                  <small>Choose the website name that goes after the @ sign.</small>
                </label>
              </template>
              <template v-else>
                <dl class="guided-summary">
                  <div><dt>Email address</dt><dd>{{ address }}</dd></div>
                  <div><dt>Inbox storage</dt><dd>{{ mailboxStorage }} MiB</dd></div>
                </dl>
                <label class="field">Mail app password
                  <input v-model="password" :type="reveal ? 'text' : 'password'" autocomplete="new-password" minlength="12" maxlength="128" required>
                  <small>Save this password in your password manager before creating the address.</small>
                </label>
                <div class="actions">
                  <button type="button" @click="password = generatedPassword(); reveal = true">Generate password</button>
                  <button type="button" @click="reveal = !reveal">{{ reveal ? 'Hide password' : 'Show password' }}</button>
                  <CopyText v-if="password && reveal" :text="password" label="Copy password" />
                </div>
                <span v-if="password" role="status">Password strength · {{ passwordStrength(password).label }}
                  <meter min="0" max="3" :value="passwordStrength(password).value" aria-label="Password strength" />
                </span>
              </template>
            </div>
            <div class="actions form-action-bar">
              <button class="primary" type="submit">{{ busy ? 'Creating…' : step === 0 ? 'Continue' : 'Create email address' }}</button>
              <button v-if="step === 1" type="button" @click="step = 0; message = ''">Back</button>
            </div>
          </fieldset>
        </form>
        <template v-else>
          <p class="notice" role="status">
            {{ status === 'applied' ? `${ready.address} is ready. Use these settings in your mail app.`
              : status === 'failed' || mail.error.value ? 'We couldn’t verify that the inbox is ready. Open Email to check the domain.'
                : 'We’re setting up your inbox. Wait for the address to be ready before signing in.' }}
          </p>
          <dl class="guided-summary"><div v-for="item in settings" :key="item.label"><dt>{{ item.label }}</dt><dd>{{ item.value }}</dd></div></dl>
          <p>Use the password you chose in the previous step. The copied settings omit it.</p>
          <div class="actions">
            <CopyText :text="settings.map(({ label, value }) => `${label}: ${value}`).join('\n')" label="Copy settings to send" />
            <OpenWebmail v-if="status === 'applied'" :url="mail.data.value?.webmail_url" />
            <RouterLink class="button-link primary" :to="{ name: 'mail' }">Open Email</RouterLink>
          </div>
          <p><small><RouterLink :to="{ name: 'email-help' }">Mail app setup help</RouterLink></small></p>
        </template>
      </WizardCard>
    </ResourceState>
  </section>
</template>
