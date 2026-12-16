<script setup lang="ts">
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
  'Could not load the mailing list.',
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
      toast.show('Invitation sent. The member must confirm by email.')
      await refresh()
    }
  }, 'Could not send the invitation.')
}

function remove(address: string) {
  const list = local.value
  void action.run(async (signal) => {
    await api.removeListMember(props.siteId, list, address, signal)
    if (!signal.aborted && local.value === list) await refresh()
  }, 'Could not remove the member.')
}

function openPost(id: string) {
  const list = local.value
  void previewAction.run(async (signal) => {
    const result = await api.listPost(props.siteId, list, id, signal)
    if (!signal.aborted && local.value === list) preview.value = { id, text: result.text }
  }, 'Could not load the pending post.')
}

function moderate(id: string, operation: ClientSchema['ModeratePost']['action']) {
  const list = local.value
  void action.run(async (signal) => {
    try {
      const result = await api.moderateListPost(props.siteId, list, id, operation, signal)
      if (!signal.aborted && local.value === list) {
        preview.value = undefined
        refusedMembers.value = result.refused_members
        toast.show(operation === 'approve' ? 'Post submitted for delivery.' : 'Post rejected.')
      }
    } finally {
      if (!signal.aborted && local.value === list) await refresh()
    }
  }, 'Could not moderate the post.')
}

function downloadUrl(id: string) {
  return `/api/client/mail/${props.siteId}/lists/${encodeURIComponent(local.value)}/posts/${encodeURIComponent(id)}/download`
}
</script>

<template>
  <section class="client-surface client-form" aria-labelledby="mail-list-title">
    <h3 id="mail-list-title">Mailing lists</h3>
    <label class="field">List
      <select v-model="selected">
        <option value="">Select a list</option>
        <option v-for="name in lists" :key="name" :value="name">{{ name }}@{{ domain }}</option>
      </select>
    </label>
    <template v-if="local">
      <p v-if="refusedMembers.length" role="status">
        Postfix permanently refused delivery to {{ refusedMembers.join(', ') }}. The post was submitted for the other members.
      </p>
      <button type="button" :disabled="pending" @click="refresh">Refresh list</button>
      <ResourceState :pending="pending" :error="error" @retry="refresh">
        <template v-if="data">
          <h4>Members</h4>
          <form @submit.prevent="invite">
            <label class="field">Member email
              <input v-model.trim="email" type="email" maxlength="254" required>
            </label>
            <button type="submit" :disabled="action.busy.value">Send invitation</button>
          </form>
          <ul v-if="data.members.length">
            <li v-for="member in data.members" :key="member.address">
              {{ member.address }} · {{ member.confirmed ? 'Confirmed' : 'Awaiting confirmation' }}
              <button class="danger" type="button" :disabled="action.busy.value" @click="remove(member.address)">Remove member</button>
            </li>
          </ul>
          <p v-else>No members yet.</p>
          <h4>Moderation</h4>
          <p v-if="!data.posts.length">No posts awaiting moderation.</p>
          <ul v-else>
            <li v-for="post in data.posts" :key="post.queue_id">
              <p>{{ post.subject }}</p>
              <template v-if="post.state === 'pending'">
                <button type="button" :disabled="previewAction.busy.value" @click="openPost(post.queue_id)">Review post</button>
                <template v-if="preview?.id === post.queue_id">
                  <pre v-if="preview.text" class="mail-post-preview">{{ preview.text }}</pre>
                  <p v-else>The post has no plain-text preview.</p>
                  <a :href="downloadUrl(post.queue_id)" download>Download original message</a>
                  <button type="button" :disabled="action.busy.value" @click="moderate(post.queue_id, 'approve')">Approve and send</button>
                  <button type="button" :disabled="action.busy.value" @click="moderate(post.queue_id, 'reject')">Reject post</button>
                </template>
              </template>
              <p v-else>Submission unconfirmed. Check the delivery status before reposting.</p>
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
