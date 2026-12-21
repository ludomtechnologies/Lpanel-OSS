<script setup lang="ts">
import { t } from '../i18n'
import { ChevronDown } from '@lucide/vue'
import { RouterLink } from 'vue-router'

import type { NavigationGroup } from '../navigation'

defineProps<{
  groups: NavigationGroup[]
  collapsed?: boolean
  activeName?: string
  activeGroup?: string
  expanded: (label: string) => boolean
}>()
defineEmits<{ navigate: []; toggle: [label: string]; expand: [label: string] }>()
</script>

<template>
  <nav class="sidebar-nav" :aria-label="t('panel')">
    <div v-for="group in groups" :key="group.label" class="nav-group" :aria-label="group.label" role="group">
      <button
        v-if="collapsed && group.items.length > 1"
        type="button"
        :class="['nav-link', { 'nav-current': activeGroup === group.label }]"
        :title="group.label"
        :aria-label="group.items.some(({ badge }) => badge) ? t('labelHasAlerts', { label: group.label }) : group.label"
        :aria-expanded="false"
        @click="$emit('expand', group.label)"
      >
        <span class="nav-icon"><component :is="group.items[0].icon" :size="20" aria-hidden="true" /></span>
        <span v-if="group.items.some(({ badge }) => badge)" class="nav-group-alert rail-alert" aria-hidden="true">!</span>
      </button>
      <button
        v-else-if="!collapsed && group.items.length > 1"
        class="nav-group-toggle"
        type="button"
        :aria-expanded="expanded(group.label)"
        @click="$emit('toggle', group.label)"
      >
        {{ group.label }}
        <span v-if="!expanded(group.label) && group.items.some(({ badge }) => badge)" class="nav-group-alert">
          {{ t('alerts') }}
        </span>
        <ChevronDown :size="15" aria-hidden="true" />
      </button>
      <template v-if="group.items.length === 1 || (!collapsed && expanded(group.label))">
        <RouterLink
          v-for="item in group.items"
          :key="item.name"
          :to="item.to"
          :class="['nav-link', { 'nav-current': activeName === item.name }]"
          :aria-current="activeName === item.name ? 'page' : undefined"
          :title="collapsed ? item.label : undefined"
          :aria-label="collapsed ? (item.badge ? `${item.label} (${item.badge})` : item.label) : undefined"
          @click="$emit('navigate')"
        >
          <span class="nav-icon"><component :is="item.icon" :size="20" aria-hidden="true" /></span>
          <span class="nav-link-label">{{ item.label }}</span>
          <span v-if="item.badge && !collapsed" class="nav-badge">{{ item.badge }}</span>
          <span v-else-if="item.badge" class="nav-indicator" aria-hidden="true" />
        </RouterLink>
      </template>
    </div>
  </nav>
</template>
