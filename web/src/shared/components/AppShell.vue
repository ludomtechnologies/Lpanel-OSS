<script setup lang="ts">
import { ListChecks, PanelLeftClose, PanelLeftOpen, Terminal } from '@lucide/vue'
import { computed, inject, nextTick, onMounted, onScopeDispose, ref, watch, watchEffect } from 'vue'
import { isNavigationFailure, NavigationFailureType, RouterLink, RouterView, useRoute, useRouter } from 'vue-router'

import { apiErrorMessage, usePanelApi } from '../api/panel'
import { DEFAULT_BRAND_NAME, panelBrandingKey, sameOriginLogo } from '../branding'
import { panelCommands, provideContextCommands, type CommandSources } from '../command-search'
import { useCommandTarget } from '../command-target'
import type { Command, CommandFeature, NavigationGroup } from '../navigation'
import { useNavigationPreference, useSidebarPreference, useTheme } from '../preferences'
import { useSessionStore } from '../session'
import { useToasts } from '../toasts'
import { provideTerminalJobs, terminalPending, type UpdateLoader } from '../terminal-jobs'
import { terminalTitle } from '../terminal-lines'
import TerminalJobModal from './TerminalJobModal.vue'
import AppDialog from './AppDialog.vue'
import BrandMark from './BrandMark.vue'
import CommandPalette from './CommandPalette.vue'
import SidebarNav from './SidebarNav.vue'
import ThemeControl from './ThemeControl.vue'
import ToastRegion from './ToastRegion.vue'
import TopBar from './TopBar.vue'
import UserMenu from './UserMenu.vue'

const props = withDefaults(defineProps<{
  title: string
  pageLabel?: string
  groups?: NavigationGroup[]
  actions?: Command[]
  useCommandSources?: () => CommandSources
  loadUpdate?: UpdateLoader
  keepTerminalId?: string
}>(), {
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
const area = computed(() => api.role === 'admin' ? 'Administration' : session.user?.role === 'reseller' ? 'Reseller panel' : 'Client panel')
const branding = inject(panelBrandingKey, null)
const brandName = computed(() => branding?.data.value?.brand_name?.trim() || DEFAULT_BRAND_NAME)
const brandLogo = computed(() => sameOriginLogo(branding?.data.value?.logo_url, globalThis.location?.origin ?? ''))
const customBrandName = computed(() => brandName.value.toUpperCase() !== DEFAULT_BRAND_NAME ? brandName.value : undefined)
const shellTitle = computed(() => props.title.replace(DEFAULT_BRAND_NAME, () => brandName.value))
const title = computed(() => String(props.pageLabel ?? route.meta.label ?? (route.name === 'job' ? 'Job progress' : route.name === 'login' ? 'Sign in' : shellTitle.value)))
const roleLabel = computed(() => api.role === 'admin' ? 'Administrator' : session.user?.role === 'reseller' ? 'Reseller' : 'Client')
const userName = computed(() => session.user?.name || session.user?.email || '')
const userKey = () => session.user ? `${session.user.role}.${session.user.id}` : null
const terminal = provideTerminalJobs(userKey, api.job, props.loadUpdate)
const { active: activeTerminal, selected: selectedTerminal, entries: terminalEntries } = terminal

async function closeTerminal() {
  const key = activeTerminal.value
  terminal.close()
  await nextTick()
  const chips = globalThis.document?.querySelectorAll?.<globalThis.HTMLElement>('[data-terminal-chip]')
  Array.from(chips ?? []).find((chip) => chip.dataset.terminalChip === key)?.focus()
}

const { collapsed, toggleSidebar } = useSidebarPreference(userKey)
const groupsItems = computed(() => props.groups.flatMap(({ items }) => items))
const activeName = computed(() => {
  const name = String(route.name ?? '')
  return groupsItems.value.some((item) => item.name === name) ? name : typeof route.meta.nav === 'string' ? route.meta.nav : name
})
const activeGroup = computed(() => props.groups.find(({ items }) => items.some(({ name }) => name === activeName.value))?.label)
const { expanded, setExpanded } = useNavigationPreference(userKey, () => activeGroup.value, () => route.path, api.role === 'admin')
const contextualCommands = provideContextCommands(userKey)
const trackedJobs = computed(() => [...terminalEntries.values()].flatMap(({ snapshot, unavailable }) => {
  const job = snapshot?.job
  return !job || unavailable ? [] : [{
    label: `Job #${job.id}`, to: { name: 'job', params: { id: job.id } }, icon: ListChecks, keywords: 'job progress',
  }]
}))
function commands(loaded: Command[], features: readonly CommandFeature[]) {
  if (!session.user || authPage.value) return []
  return panelCommands(router, session.user.role, groupsItems.value,
    [...contextualCommands.value, ...trackedJobs.value, ...loaded], props.actions, features)
}

function expandFromRail(label: string) {
  setExpanded(label, true)
  toggleSidebar()
  void nextTick(() => {
    const group = [...globalThis.document.querySelectorAll<globalThis.HTMLElement>('.sidebar .nav-group')]
      .find((element) => element.getAttribute('aria-label') === label)
    group?.querySelector<globalThis.HTMLElement>('.nav-group-toggle')?.focus()
  })
}
const drawerOpen = ref(false)
const commandOpen = ref(false)
const main = ref<globalThis.HTMLElement>()
const focusCommand = useCommandTarget(main, route, computed(() => !authPage.value))
const desktop = globalThis.matchMedia?.('(min-width: 900px)')

watch(() => route.fullPath, () => {
  drawerOpen.value = false
  commandOpen.value = false
})
watch(authPage, (requiresSignIn) => {
  if (!requiresSignIn) return
  drawerOpen.value = false
  commandOpen.value = false
})

function onDesktop(event: globalThis.MediaQueryListEvent) {
  if (event.matches) drawerOpen.value = false
}

function onShortcut(event: globalThis.KeyboardEvent) {
  if (authPage.value || drawerOpen.value || event.defaultPrevented || event.altKey
    || !(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== 'k') return
  if (!commandOpen.value && globalThis.document?.querySelector('dialog[open]')) return
  event.preventDefault()
  commandOpen.value = true
}

onMounted(() => {
  const document = globalThis.document
  if (document) watchEffect(() => { document.title = `${brandName.value} · ${area.value}` })
  globalThis.addEventListener?.('keydown', onShortcut)
  desktop?.addEventListener('change', onDesktop)
})
onScopeDispose(() => {
  globalThis.removeEventListener?.('keydown', onShortcut)
  desktop?.removeEventListener('change', onDesktop)
})

async function runCommand(command: Command) {
  commandOpen.value = false
  const failure = await router.push(command.to)
  await nextTick()
  if (!authPage.value && ((!failure && !route.hash) || isNavigationFailure(failure, NavigationFailureType.duplicated))) focusCommand()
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
      <RouterLink class="brand sidebar-brand" :to="{ name: 'home' }" :aria-label="customBrandName">
        <BrandMark :logo="brandLogo" :name="brandName" :compact="collapsed" />
        <span v-if="!collapsed" class="brand-copy">
          <strong v-if="customBrandName">{{ customBrandName }}</strong><small class="sidebar-area">{{ area }}</small>
        </span>
      </RouterLink>
      <SidebarNav :groups="groups" :collapsed="collapsed" :active-name="activeName" :active-group="activeGroup"
        :expanded="expanded" @toggle="setExpanded($event, !expanded($event))" @expand="expandFromRail" />
      <div class="sidebar-footer">
        <UserMenu :name="userName" :role="roleLabel" :collapsed="collapsed"
          :signing-out="session.signingOut" :sign-out-blocked="session.signOutBlocked" @sign-out="signOut" />
        <button
          class="collapse-trigger icon-button"
          type="button"
          :aria-label="collapsed ? 'Expand sidebar' : 'Collapse sidebar'"
          :title="collapsed ? 'Expand sidebar' : 'Collapse sidebar'"
          :aria-expanded="!collapsed"
          @click="toggleSidebar"
        >
          <PanelLeftOpen v-if="collapsed" :size="20" aria-hidden="true" />
          <PanelLeftClose v-else :size="20" aria-hidden="true" />
        </button>
      </div>
    </aside>

    <TopBar
      v-if="loggedIn"
      v-model:theme="theme"
      :title="title"
      :area="area"
      :parent="route.meta.nav === 'settings' ? { label: 'Settings', to: { name: 'settings-general' } }
        : route.meta.nav === 'sites' ? { label: 'Sites', to: { name: 'sites' } } : undefined"
      :home="route.name === 'home'"
      :show-settings="router.hasRoute('settings-general')"
      :show-search="!authPage"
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
          <BrandMark :logo="brandLogo" :name="brandName" large />
          <span class="brand-copy"><strong v-if="customBrandName">{{ customBrandName }}</strong><small>{{ area }}</small></span>
        </div>
        <h1 class="sr-only">{{ shellTitle }}</h1>
        <slot name="banner" />
        <RouterView />
      </div>
    </main>

    <AppDialog v-if="drawerOpen" class="mobile-drawer" label="Panel navigation" close-button @close="drawerOpen = false">
      <RouterLink class="brand sidebar-brand" :to="{ name: 'home' }" :aria-label="customBrandName" @click="drawerOpen = false">
        <BrandMark :logo="brandLogo" :name="brandName" />
        <span class="brand-copy">
          <strong v-if="customBrandName">{{ customBrandName }}</strong><small class="sidebar-area">{{ area }}</small>
        </span>
      </RouterLink>
      <SidebarNav :groups="groups" :active-name="activeName" :active-group="activeGroup" :expanded="expanded"
        @toggle="setExpanded($event, !expanded($event))" @navigate="drawerOpen = false" />
      <div class="sidebar-footer">
        <UserMenu :name="userName" :role="roleLabel" :signing-out="session.signingOut"
          :sign-out-blocked="session.signOutBlocked" @sign-out="signOut" />
      </div>
    </AppDialog>

    <CommandPalette v-if="commandOpen && !authPage" :key="userKey() ?? undefined" :commands="commands" :use-command-sources="useCommandSources"
      @select="runCommand" @close="commandOpen = false" />
  </div>
  <template v-if="!authPage && terminalEntries.size">
    <aside v-if="!selectedTerminal" class="terminal-chips" aria-label="Tracked operations">
      <button v-for="[key, entry] in terminalEntries" :key="key" :data-terminal-chip="key"
        type="button" :aria-label="`Open terminal for ${terminalTitle(entry)}`" @click="activeTerminal = key">
        <Terminal :size="16" aria-hidden="true" />
        <span><strong>{{ entry.unavailable ? 'Unavailable' : terminalPending(entry.snapshot) ? 'Installing…' :
          entry.snapshot?.status === 'ok' ? 'Completed' : 'Failed' }}</strong> {{ terminalTitle(entry) }}</span>
      </button>
    </aside>
    <TerminalJobModal v-else :key="activeTerminal" :entry="selectedTerminal" :keep="selectedTerminal.id === keepTerminalId"
      @close="closeTerminal" @dismiss="terminal.dismiss(activeTerminal)">
      <template #default="{ job }"><slot name="terminal-details" :job="job" :entry="selectedTerminal" /></template>
      <template #actions><slot name="terminal-actions" :entry="selectedTerminal" /></template>
    </TerminalJobModal>
  </template>
  <ToastRegion />
</template>


<style scoped>
.terminal-chips {
  position: fixed;
  z-index: 20;
  right: 1rem;
  bottom: 1rem;
  display: grid;
  gap: .45rem;
  max-width: min(25rem, calc(100% - 2rem));
  max-height: 38dvh;
  overflow: auto;
  padding: .25rem;
}
.terminal-chips button {
  display: flex;
  gap: .6rem;
  align-items: center;
  justify-self: end;
  color: #edf3fc;
  background: #192536;
  border: 1px solid #465a75;
  text-align: start;
}
.terminal-chips svg { flex-shrink: 0; color: #8bdcc8; }
.terminal-chips strong { margin-inline-end: .25rem; }
</style>
