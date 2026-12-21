<script setup lang="ts">
import { t } from '../i18n'
import { ChevronDown, LogOut, UserRound } from '@lucide/vue'
import { onBeforeUnmount, onMounted, ref } from 'vue'


defineProps<{
  name: string
  role?: string
  collapsed?: boolean
  signingOut: boolean
  signOutBlocked: boolean
}>()
defineEmits<{ signOut: [] }>()

const menu = ref<globalThis.HTMLDetailsElement>()
const trigger = ref<globalThis.HTMLElement>()
const preferencesOpened = ref(false)

function closeOnEscape(event: globalThis.KeyboardEvent) {
  if (!menu.value?.open) return
  event.preventDefault()
  event.stopPropagation()
  menu.value.open = false
  trigger.value?.focus()
}

function closeOutside(event: globalThis.PointerEvent | globalThis.FocusEvent) {
  const target = event.type === 'focusout' ? event.relatedTarget : event.target
  if (menu.value?.open && target instanceof globalThis.Node && !menu.value.contains(target)) {
    menu.value.open = false
  }
}

onMounted(() => globalThis.addEventListener?.('pointerdown', closeOutside))
onBeforeUnmount(() => globalThis.removeEventListener?.('pointerdown', closeOutside))
</script>

<template>
  <details ref="menu" class="user-menu" :class="{ 'sidebar-user-menu': role }"
    @keydown.esc="closeOnEscape" @focusout="closeOutside" @toggle="preferencesOpened ||= menu?.open ?? false">
    <summary ref="trigger" class="user-trigger"
      :aria-label="role ? t('valueRoleAccountMenu', { value: name ? name + ', ' : '', role }) : t('userMenu')"
      :title="collapsed ? (name || role) : undefined">
      <span class="avatar" aria-hidden="true">
        <UserRound v-if="!name" :size="16" />
        <template v-else>{{ name.slice(0, 1).toUpperCase() }}</template>
      </span>
      <span v-if="role && !collapsed" class="user-copy">
        <strong>{{ name || role }}</strong>
        <small v-if="name">{{ role }}</small>
      </span>
      <ChevronDown v-if="!collapsed" :size="14" aria-hidden="true" />
    </summary>
    <div class="menu-popover">
      <slot v-if="preferencesOpened" name="preferences" />
      <p v-if="name && (!role || collapsed)" class="menu-account">{{ name }}</p>
      <button class="ghost" type="button" :disabled="signingOut || signOutBlocked" @click="$emit('signOut')">
        <LogOut :size="16" aria-hidden="true" />
        <span>{{ signingOut ? t('signingOut') : t('signOut') }}</span>
      </button>
    </div>
  </details>
</template>
