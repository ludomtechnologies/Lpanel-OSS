<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref, watch } from 'vue'

import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{ siteId: number, domain: string, lists: string[] }>()
const selected = ref('')
const local = computed(() => props.lists.includes(selected.value) ? selected.value : '')
const email = ref('')
const preview = ref<{ id: string, text: string }>()
const refusedMembers = ref<string[]>([])
const api = useClientApi()
const toast = useToasts()
const action = useAction()
const previewAction = useAction()
const { data, pending, error, refresh } = useResource(
  (signal) => local.value ? api.mailList(props.siteId, local.value, signal) : Promise.resolve(undefined),
  t('couldNotLoadTheMailingList'),
)

watch(local, () => {
  email.value = ''
  preview.value = undefined
  refusedMembers.value = []
  void refresh()
})

function invite() {
  const list = local.value
  void action.run(async (signal) => {
    await api.inviteListMember(props.siteId, list, email.value, signal)
    if (!signal.aborted && local.value === list) {
      email.value = ''
      toast.show(t('invitationSentTheMemberMustConfirmBy'))
      await refresh()
    }
  }, t('couldNotSendTheInvitation'))
}

function remove(address: string) {
  const list = local.value
  void action.run(async (signal) => {
    await api.removeListMember(props.siteId, list, address, signal)
    if (!signal.aborted && local.value === list) await refresh()
  }, t('couldNotRemoveTheMember'))
}

function openPost(id: string) {
  const list = local.value
  void previewAction.run(async (signal) => {
    const result = await api.listPost(props.siteId, list, id, signal)
    if (!signal.aborted && local.value === list) preview.value = { id, text: result.text }
  }, t('couldNotLoadThePendingPost'))
}

function moderate(id: string, operation: ClientSchema['ModeratePost']['action']) {
  const list = local.value
  void action.run(async (signal) => {
    try {
      const result = await api.moderateListPost(props.siteId, list, id, operation, signal)
      if (!signal.aborted && local.value === list) {
        preview.value = undefined
        refusedMembers.value = result.refused_members
        toast.show(operation === 'approve' ? t('postSubmittedForDelivery') : t('postRejected'))
      }
    } finally {
      if (!signal.aborted && local.value === list) await refresh()
    }
  }, t('couldNotModerateThePost'))
}

function downloadUrl(id: string) {
  return `/api/client/mail/${props.siteId}/lists/${encodeURIComponent(local.value)}/posts/${encodeURIComponent(id)}/download`
}
</script>

<template>
  <section class="client-surface client-form" aria-labelledby="mail-list-title">
    <h3 id="mail-list-title">{{ t('mailingLists') }}</h3>
    <label class="field">{{ t('list') }}
      <select v-model="selected">
        <option value="">{{ t('selectAList') }}</option>
        <option v-for="name in lists" :key="name" :value="name">{{ name }}@{{ domain }}</option>
      </select>
    </label>
    <template v-if="local">
      <p v-if="refusedMembers.length" role="status">
        {{ t('postfixPermanentlyRefusedDeliveryToValueThe', { value: refusedMembers.join(', ') }) }}
      </p>
      <button type="button" :disabled="pending" @click="refresh">{{ t('refreshList') }}</button>
      <ResourceState :pending="pending" :error="error" @retry="refresh">
        <template v-if="data">
          <h4>{{ t('members') }}</h4>
          <form @submit.prevent="invite">
            <label class="field">{{ t('memberEmail') }}
              <input v-model.trim="email" type="email" maxlength="254" required>
            </label>
            <button type="submit" :disabled="action.busy.value">{{ t('sendInvitation') }}</button>
          </form>
          <ul v-if="data.members.length">
            <li v-for="member in data.members" :key="member.address">
              {{ member.address }} · {{ member.confirmed ? t('confirmed') : t('awaitingConfirmation') }}
              <button class="danger" type="button" :disabled="action.busy.value" @click="remove(member.address)">{{ t('removeMember') }}</button>
            </li>
          </ul>
          <p v-else>{{ t('noMembersYet') }}</p>
          <h4>{{ t('moderation') }}</h4>
          <p v-if="!data.posts.length">{{ t('noPostsAwaitingModeration') }}</p>
          <ul v-else>
            <li v-for="post in data.posts" :key="post.queue_id">
              <p>{{ post.subject }}</p>
              <template v-if="post.state === 'pending'">
                <button type="button" :disabled="previewAction.busy.value" @click="openPost(post.queue_id)">{{ t('reviewPost') }}</button>
                <template v-if="preview?.id === post.queue_id">
                  <pre v-if="preview.text" class="mail-post-preview">{{ preview.text }}</pre>
                  <p v-else>{{ t('thePostHasNoPlainTextPreview') }}</p>
                  <a :href="downloadUrl(post.queue_id)" download>{{ t('downloadOriginalMessage') }}</a>
                  <button type="button" :disabled="action.busy.value" @click="moderate(post.queue_id, 'approve')">{{ t('approveAndSend') }}</button>
                  <button type="button" :disabled="action.busy.value" @click="moderate(post.queue_id, 'reject')">{{ t('rejectPost') }}</button>
                </template>
              </template>
              <p v-else>{{ t('submissionUnconfirmedCheckTheDeliveryStatusBefore') }}</p>
            </li>
          </ul>
        </template>
      </ResourceState>
    </template>
  </section>
</template>

<style scoped>
.mail-post-preview {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
</style>
