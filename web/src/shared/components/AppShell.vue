<script setup lang="ts">
import { PanelLeftClose, PanelLeftOpen } from '@lucide/vue'
import { computed, nextTick, onMounted, onScopeDispose, ref, watch } from 'vue'
import { RouterLink, RouterView, useRoute, useRouter } from 'vue-router'

import { apiErrorMessage, usePanelApi } from '../api/panel'
import type { Command, NavigationGroup } from '../navigation'
import { useSidebarPreference, useTheme } from '../preferences'
import { useSessionStore } from '../session'
import { useToasts } from '../toasts'
import AppDialog from './AppDialog.vue'
import BrandMark from './BrandMark.vue'
import CommandPalette from './CommandPalette.vue'
import SidebarNav from './SidebarNav.vue'
import SidebarWorkspace from './SidebarWorkspace.vue'
import ThemeControl from './ThemeControl.vue'
import ToastRegion from './ToastRegion.vue'
import TopBar from './TopBar.vue'

const props = withDefaults(defineProps<{ title: string; groups?: NavigationGroup[]; actions?: Command[] }>(), {
  groups: () => [],
  actions: () => [],
})

const api = usePanelApi()
const router = useRouter()
const route = useRoute()
const session = useSessionStore()
const toast = useToasts()
const theme = useTheme()
const loggedIn = computed(() => Boolean(session.user))
const authPage = computed(() => !loggedIn.value || route.name === 'login' || route.meta.public === true)
const title = computed(() => String(route.meta.label ?? (route.name === 'job' ? 'Job progress' : route.name === 'login' ? 'Sign in' : props.title)))
const area = computed(() => api.role === 'admin' ? 'Administration' : session.user?.role === 'reseller' ? 'Reseller panel' : 'Client panel')
const roleLabel = computed(() => api.role === 'admin' ? 'Administrator' : session.user?.role === 'reseller' ? 'Reseller' : 'Client')
const userName = computed(() => session.user?.name || session.user?.email || '')
const { collapsed, toggleSidebar } = useSidebarPreference(() => session.user ? `${session.user.role}.${session.user.id}` : null)
const commands = computed(() => [...props.groups.flatMap(({ items }) => items), ...props.actions])
const drawerOpen = ref(false)
const commandOpen = ref(false)
const main = ref<globalThis.HTMLElement>()
const desktop = globalThis.matchMedia?.('(min-width: 900px)')

watch(() => route.fullPath, () => {
  drawerOpen.value = false
  commandOpen.value = false
})
watch(loggedIn, (signedIn) => {
  if (signedIn) return
  drawerOpen.value = false
  commandOpen.value = false
})

function onDesktop(event: globalThis.MediaQueryListEvent) {
  if (event.matches) drawerOpen.value = false
}

function onShortcut(event: globalThis.KeyboardEvent) {
  if (!loggedIn.value || drawerOpen.value || event.defaultPrevented || event.altKey
    || !(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== 'k') return
  if (!commandOpen.value && globalThis.document?.querySelector('dialog[open]')) return
  event.preventDefault()
  commandOpen.value = true
}

onMounted(() => {
  globalThis.addEventListener?.('keydown', onShortcut)
  desktop?.addEventListener('change', onDesktop)
})
onScopeDispose(() => {
  globalThis.removeEventListener?.('keydown', onShortcut)
  desktop?.removeEventListener('change', onDesktop)
})

async function runCommand(command: Command) {
  commandOpen.value = false
  await router.push(command.to)
  await nextTick()
  const id = route.hash.slice(1)
  const target = id && globalThis.document?.getElementById(id)
  if (target) {
    target.focus()
    target.scrollIntoView({ block: 'start' })
  } else {
    main.value?.focus?.()
  }
}

async function signOut() {
  if (session.signingOut || session.signOutBlocked) return
  session.signingOut = true
  try {
    await session.signOut(api)
    await router.replace({ name: 'login' })
    toast.show('Signed out.')
  } catch (error) {
    toast.show(apiErrorMessage(error, 'Could not sign out. Please try again.'), 'error')
  } finally {
    session.signingOut = false
  }
}
</script>

<template>
  <div :class="{ 'app-shell': loggedIn, 'sidebar-collapsed': loggedIn && collapsed }">
    <a v-if="loggedIn" class="skip-link" href="#main-content" @click.prevent="main?.focus()">Skip to content</a>
    <aside v-if="loggedIn" class="sidebar" aria-label="Sidebar">
      <RouterLink class="brand" :to="{ name: 'home' }" :aria-label="props.title">
        <BrandMark /><span class="brand-copy"><strong>Lpanel</strong><small>{{ area }}</small></span>
      </RouterLink>
      <SidebarNav :groups="groups" :collapsed="collapsed" />
      <button
        class="collapse-trigger ghost"
        type="button"
        :aria-label="collapsed ? 'Expand sidebar' : 'Collapse sidebar'"
        :title="collapsed ? 'Expand sidebar' : 'Collapse sidebar'"
        :aria-expanded="!collapsed"
        @click="toggleSidebar"
      >
        <PanelLeftOpen v-if="collapsed" :size="18" aria-hidden="true" />
        <PanelLeftClose v-else :size="18" aria-hidden="true" />
        <span class="collapse-label">Collapse sidebar</span>
      </button>
      <SidebarWorkspace :name="userName" :role="roleLabel" />
    </aside>

    <TopBar
      v-if="loggedIn"
      v-model:theme="theme"
      :title="title"
      :area="area"
      :home="route.name === 'home'"
      :user-name="userName"
      :signing-out="session.signingOut"
      :sign-out-blocked="session.signOutBlocked"
      @menu="drawerOpen = true"
      @search="commandOpen = true"
      @sign-out="signOut"
    />
    <main id="main-content" ref="main" :class="authPage ? 'auth-page' : 'page'" tabindex="-1">
      <ThemeControl v-if="!loggedIn" v-model="theme" class="auth-theme" />
      <div :class="{ 'auth-stack': authPage }">
        <div v-if="authPage" class="brand auth-brand">
          <BrandMark /><span class="brand-copy"><strong>Lpanel</strong><small>{{ area }}</small></span>
        </div>
        <h1 class="sr-only">{{ props.title }}</h1>
        <slot name="banner" />
        <RouterView />
      </div>
    </main>

    <AppDialog v-if="drawerOpen" class="mobile-drawer" label="Panel navigation" close-button @close="drawerOpen = false">
      <RouterLink class="brand" :to="{ name: 'home' }" @click="drawerOpen = false">
        <BrandMark /><span class="brand-copy"><strong>Lpanel</strong><small>{{ area }}</small></span>
      </RouterLink>
      <SidebarNav :groups="groups" @navigate="drawerOpen = false" />
      <SidebarWorkspace :name="userName" :role="roleLabel" />
    </AppDialog>

    <CommandPalette v-if="commandOpen" :commands="commands" @select="runCommand" @close="commandOpen = false" />
  </div>
  <ToastRegion />
</template>
