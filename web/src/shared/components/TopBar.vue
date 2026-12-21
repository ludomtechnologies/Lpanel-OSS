<script setup lang="ts">
import { ChevronRight, Menu, Search, Settings } from '@lucide/vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'

import ThemeControl from './ThemeControl.vue'
import UserMenu from './UserMenu.vue'

defineProps<{
  title: string
  area: string
  parent?: { label: string; to: RouteLocationRaw }
  userName: string
  home: boolean
  showSettings?: boolean
  showSearch: boolean
  signingOut: boolean
  signOutBlocked: boolean
}>()
const theme = defineModel<'light' | 'dark' | 'system'>('theme', { required: true })
defineEmits<{ menu: []; search: []; signOut: [] }>()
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
      <button v-if="showSearch" class="search-trigger" type="button" aria-keyshortcuts="Meta+K Control+K" @click="$emit('search')">
        <Search :size="16" aria-hidden="true" />
        <span class="search-label">Search commands</span><kbd aria-hidden="true">⌘K</kbd>
      </button>
      <RouterLink v-if="showSettings" class="button-link icon-button ghost" :to="{ name: 'settings-general' }" aria-label="Open settings" title="Settings">
        <Settings :size="17" aria-hidden="true" />
      </RouterLink>
      <ThemeControl v-model="theme" />
      <UserMenu :name="userName" :signing-out="signingOut" :sign-out-blocked="signOutBlocked" @sign-out="$emit('signOut')" />
    </div>
  </header>
</template>
