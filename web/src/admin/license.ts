import { inject, type InjectionKey } from 'vue'

import type { AdminSchema } from './api'
import type { useResource } from './resource'

export const licenseKey: InjectionKey<ReturnType<typeof useResource<AdminSchema['LicenseView'] | null>>> = Symbol('license')
export const licenseStateLabel = { active: 'Active', grace: 'Grace', restricted: 'Restricted' } as const

export function useLicense() {
  const license = inject(licenseKey)
  if (!license) throw new Error('License status is unavailable.')
  return license
}
