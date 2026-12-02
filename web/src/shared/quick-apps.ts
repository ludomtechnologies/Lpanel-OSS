import type { components } from './api/schema'

export const appLabels: Record<components['schemas']['InstalledApp']['app'], string> = {
  wordpress: 'WordPress',
  joomla: 'Joomla',
  laravel: 'Laravel',
}
