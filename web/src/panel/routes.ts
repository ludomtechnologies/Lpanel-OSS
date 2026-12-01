import type { RouteRecordRaw } from 'vue-router'

export const clientSections = [
  { path: '/', name: 'home', meta: { label: 'Overview' }, component: () => import('./views/OverviewView.vue') },
  { path: '/sites', name: 'sites', meta: { label: 'Sites' }, component: () => import('./views/SitesView.vue') },
  { path: '/databases', name: 'databases', meta: { label: 'Databases' }, component: () => import('./views/DatabasesView.vue') },
  { path: '/ssl', name: 'ssl', meta: { label: 'SSL' }, component: () => import('./views/SslView.vue') },
  { path: '/profile', name: 'profile', meta: { label: 'Profile' }, component: () => import('./views/ProfileView.vue') },
  { path: '/upgrade', name: 'upgrade', meta: { label: 'Upgrade plan' }, component: () => import('./views/UpgradeView.vue') },
] satisfies RouteRecordRaw[]

export const clientRoutes = [
  ...clientSections,
  {
    path: '/verify-email',
    name: 'verify-email',
    meta: { label: 'Verify your email', public: true },
    component: () => import('./views/VerifyEmailView.vue'),
  },
  {
    path: '/request-verification',
    name: 'request-verification',
    meta: { label: 'Request a new verification email', public: true },
    component: () => import('./views/RequestVerificationView.vue'),
  },
] satisfies RouteRecordRaw[]
