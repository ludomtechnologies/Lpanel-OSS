import type { RouteMeta } from 'vue-router'

import type { PanelUser } from './api/panel'

export function panelRouteAllowed(meta: RouteMeta, role: PanelUser['role'] | undefined) {
  return Boolean(role) && (role === 'reseller') === (meta.reseller === true)
}
