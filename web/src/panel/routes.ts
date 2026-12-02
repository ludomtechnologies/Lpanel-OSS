import type { RouteRecordRaw } from 'vue-router'

export const clientRoutes = [
  { path: '/', name: 'home', meta: { label: 'Overview' }, component: () => import('./views/OverviewView.vue') },
  { path: '/sites', name: 'sites', meta: { label: 'Sites' }, component: () => import('./views/SitesView.vue') },
  { path: '/apps', name: 'apps', meta: { label: 'Installed apps' }, component: () => import('./views/AppsView.vue') },
  { path: '/databases', name: 'databases', meta: { label: 'Databases' }, component: () => import('./views/DatabasesView.vue') },
  { path: '/ssl', name: 'ssl', meta: { label: 'SSL' }, component: () => import('./views/SslView.vue') },
  { path: '/profile', name: 'profile', meta: { label: 'Profile' }, component: () => import('./views/ProfileView.vue') },
  { path: '/upgrade', name: 'upgrade', meta: { label: 'Upgrade plan' }, component: () => import('./views/UpgradeView.vue') },
] satisfies RouteRecordRaw[]

export const verifyEmailRoute = {
  path: '/verify-email',
  name: 'verify-email',
  meta: { public: true },
  component: () => import('./views/VerifyEmailView.vue'),
} satisfies RouteRecordRaw

export const confirmOrderRoute = {
  ...verifyEmailRoute,
  path: '/confirm-order',
  name: 'confirm-order',
} satisfies RouteRecordRaw
