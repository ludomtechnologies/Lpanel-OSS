import { t } from '../shared/i18n'

import { inject, type InjectionKey } from 'vue'

import type { AdminSchema } from './api'
import type { useResource } from './resource'

export const licenseKey: InjectionKey<ReturnType<typeof useResource<AdminSchema['LicenseView'] | null>>> = Symbol('license')
export const licenseStateLabel = { get active() { return t('active') }, get grace() { return t('grace') }, get restricted() { return t('restricted') } } as const

export function useLicense() {
  const license = inject(licenseKey)
  if (!license) throw new Error(t('licenseStatusIsUnavailable'))
  return license
}
