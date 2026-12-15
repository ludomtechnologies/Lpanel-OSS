<script setup lang="ts">
import { ChevronDown, ChevronRight, LogOut, Menu, Search, Settings, UserRound } from '@lucide/vue'
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'

import ThemeControl from './ThemeControl.vue'

defineProps<{
  title: string
  area: string
  parent?: { label: string; to: RouteLocationRaw }
  userName: string
  home: boolean
  showSettings?: boolean
  signingOut: boolean
  signOutBlocked: boolean
}>()
const theme = defineModel<'light' | 'dark' | 'system'>('theme', { required: true })
defineEmits<{ menu: []; search: []; signOut: [] }>()
const userMenu = ref<globalThis.HTMLDetailsElement>()
const menuTrigger = ref<globalThis.HTMLElement>()

function closeUserMenu() {
  if (!userMenu.value?.open) return
  userMenu.value.open = false
  menuTrigger.value?.focus()
}

function onOutsideClick(event: globalThis.PointerEvent) {
  const menu = userMenu.value
  if (menu?.open && event.target instanceof globalThis.Node && !menu.contains(event.target)) menu.open = false
}

onMounted(() => globalThis.addEventListener?.('pointerdown', onOutsideClick))
onBeforeUnmount(() => globalThis.removeEventListener?.('pointerdown', onOutsideClick))
</script>

<template>
  <header class="top-bar">
    <button class="icon-button ghost mobile-toggle" type="button" aria-label="Open navigation" @click="$emit('menu')">
      <Menu :size="21" aria-hidden="true" />
    </button>
    <nav class="breadcrumbs" aria-label="Breadcrumb">
      <span v-if="home" class="breadcrumb-home">{{ area }}</span>
      <RouterLink v-else class="breadcrumb-home" :to="{ name: 'home' }">{{ area }}</RouterLink>
      <ChevronRight class="breadcrumb-separator" :size="14" aria-hidden="true" />
      <template v-if="parent">
        <RouterLink class="breadcrumb-home" :to="parent.to">{{ parent.label }}</RouterLink>
        <ChevronRight class="breadcrumb-separator" :size="14" aria-hidden="true" />
      </template>
      <span class="breadcrumb-page" aria-current="page">{{ title }}</span>
    </nav>
    <div class="top-bar-actions">
      <button class="search-trigger" type="button" aria-keyshortcuts="Meta+K Control+K" @click="$emit('search')">
        <Search :size="16" aria-hidden="true" />
        <span class="search-label">Search commands</span><kbd aria-hidden="true">⌘K</kbd>
      </button>
      <RouterLink v-if="showSettings" class="button-link icon-button ghost" :to="{ name: 'settings-general' }" aria-label="Open settings" title="Settings">
        <Settings :size="17" aria-hidden="true" />
      </RouterLink>
      <ThemeControl v-model="theme" />
      <details ref="userMenu" class="user-menu" @keydown.esc.stop="closeUserMenu">
        <summary ref="menuTrigger" aria-label="User menu" class="user-trigger">
          <span class="avatar" aria-hidden="true">
            <UserRound v-if="!userName" :size="15" />
            <template v-else>{{ userName.slice(0, 1).toUpperCase() }}</template>
          </span>
          <ChevronDown :size="14" aria-hidden="true" />
        </summary>
        <div class="menu-popover">
          <p v-if="userName" class="menu-account">{{ userName }}</p>
          <button class="ghost" type="button" :disabled="signingOut || signOutBlocked" @click="$emit('signOut')">
            <LogOut :size="16" aria-hidden="true" />
            <span>{{ signingOut ? 'Signing out…' : 'Sign out' }}</span>
          </button>
        </div>
      </details>
    </div>
  </header>
</template>
