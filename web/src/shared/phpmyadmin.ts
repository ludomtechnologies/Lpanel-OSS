import type { components } from './api/schema'
import { useAction } from './resource'

export function usePhpMyAdmin(
  launch: (id: number, signal: AbortSignal) => Promise<components['schemas']['PhpMyAdminLaunch']>,
) {
  const { busy, run } = useAction()

  function open(id: number) {
    void run(async (signal) => {
      const { token } = await launch(id, signal)
      if (!signal.aborted) {
        globalThis.location.assign(`/phpmyadmin/lpanel-signon.php?t=${encodeURIComponent(token)}`)
      }
    }, 'Could not open phpMyAdmin.')
  }

  return { busy, open }
}
