import type { Job } from './api/panel'
import { appLabels } from './quick-apps'
import { panelDate } from './resource'
import { terminalPending, type TerminalEntry } from './terminal-jobs'

type Tone = 'muted' | 'running' | 'ok' | 'failed'
export type TerminalLine = { at: string; text: string; tone: Tone; label?: string }

const jobTitles = new Map([
  ['appinstall.run', 'Application installation'],
  ['appinstall.update', 'Updating application'],
  ['runtime.install', 'Installing app runtimes'],
  ['dns.configure', 'Configuring authoritative DNS'],
  ['runtime.build', 'Preparing hosted app'],
  ['php.manage', 'Managing PHP versions'],
  ['tools.phpmyadmin.install', 'Installing phpMyAdmin'],
  ['postgresql.enable', 'Installing PostgreSQL'],
  ['ftp.configure', 'Configuring FTPS'],
  ['waf.enable', 'Installing ModSecurity'],
  ['ssh.enable', 'Installing jailed SSH'],
  ['cpanel.import', 'Importing cPanel backup'],
])
const runtimePhases = new Map([
  ['resolve', 'Finding the latest release in this LTS line'],
  ['signature', 'Verifying the Node.js release signature'],
  ['download', 'Downloading the Node.js archive'],
  ['checksum', 'Checking the archive against the signed checksum'],
  ['extract', 'Unpacking verified files'],
  ['publish', 'Publishing the Node.js runtime'],
  ['remove', 'Checking app usage and removing the runtime'],
  ['apt_plan', 'Checking the distribution package plan'],
  ['apt_install', 'Installing Redis with the default service disabled'],
  ['network_install', 'Installing the distribution slirp4netns package'],
  ['image_install', 'Installing the distribution image optimizer packages'],
  ['redis_verify', 'Checking Redis ACLs and systemd readiness'],
])
const dnsPhases = new Map([
  ['apt_plan', 'Checking the distribution package plan'],
  ['apt_install', 'Installing the PowerDNS distribution packages'],
  ['dns_configure', 'Configuring the BIND backend and zone storage'],
  ['dns_verify', 'Verifying PowerDNS and DNS replies over loopback'],
])
const appPhases = new Map([
  ['prepare', 'Preparing the installation'], ['tools', 'Preparing installation tools'],
  ['download', 'Downloading and verifying the release'], ['extract', 'Extracting the release'],
  ['composer_project', 'Creating the Laravel project'], ['create_database', 'Creating the database'],
  ['run', 'Running the application setup'], ['copy', 'Copying WordPress files and database'],
  ['write_file', 'Writing application settings'], ['set_docroot', 'Setting the document root'],
  ['cron', 'Setting up the scheduler'], ['queue_worker', 'Setting up the queue worker'],
  ['cleanup', 'Removing installation files'], ['publish', 'Publishing the application'],
  ['rollback', 'Rolling back installation changes'], ['rollback_complete', 'Rollback completed'],
  ['checking', 'Checking the installation outcome'], ['not_committed', 'No installation was published'],
])

export function installTarget(job?: Job) {
  return job && 'install_target' in job && job.install_target ? job.install_target : undefined
}

export function terminalTitle(entry: TerminalEntry) {
  const job = entry.snapshot?.job
  const target = installTarget(job)
  return entry.title || (target && `${target.is_copy ? 'Copying' : 'Installing'} ${appLabels[target.app]} on ${target.domain}`)
    || (job && jobTitles.get(job.kind)) || 'Job progress'
}

export function terminalLines(entry: TerminalEntry): TerminalLine[] {
  const { snapshot, source } = entry
  const { job, status, finishedAt } = snapshot ?? {}
  const at = snapshot?.startedAt || entry.startedAt
  const pending = terminalPending(snapshot)
  const lines: TerminalLine[] = [{ at, text: source === 'job' ? 'Job queued' : 'Request submitted', tone: 'muted' }]
  if (job?.kind === 'appinstall.run') {
    const events = ('install_steps' in job ? job.install_steps : undefined) ?? []
    const steps = events.slice(-200).flatMap(({ at, phase }) => {
      const text = appPhases.get(phase)
      return text ? [{ at, phase, text }] : []
    })
    // Older jobs only carry their last phase.
    const lastPhase = job.result?.phase
    if (!steps.length && typeof lastPhase === 'string') {
      const text = appPhases.get(lastPhase)
      if (text) steps.push({ at, phase: lastPhase, text })
    }
    for (const [index, step] of steps.entries()) {
      const next = steps[index + 1]?.phase
      const failed = next === 'rollback'
      const running = !next && pending && step.phase !== 'rollback_complete'
      const done = next === 'rollback_complete' || step.phase === 'rollback_complete'
        || (next && next !== 'rollback' && next !== 'checking' && next !== 'not_committed')
        || (!next && status === 'ok')
      lines.push({ at: step.at, text: step.text, tone: failed ? 'failed' : running ? 'running' : done ? 'ok' : 'muted',
        ...(failed || done ? { label: failed ? 'failed' : 'done' } : {}) })
    }
  }
  if (job?.kind === 'cpanel.import' && Array.isArray(job.result?.lines)) {
    for (const [index, line] of job.result.lines.entries()) {
      if (line && typeof line.at === 'string' && typeof line.text === 'string') {
        lines.push({ at: line.at, text: line.text, tone: pending && index === job.result.lines.length - 1 ? 'running' : 'muted' })
      }
    }
  }
  if (job?.kind === 'runtime.build' && status !== 'queued') {
    const phase = job.result?.phase
    if (phase === 'dependencies' || phase === 'build') {
      lines.push({ at, text: phase === 'dependencies' ? 'Installing project dependencies' : 'Running the project build',
        tone: pending ? 'running' : status === 'ok' ? 'ok' : 'muted' })
    }
    const output = job.result?.lines
    if (Array.isArray(output)) {
      for (const text of output.slice(-80)) {
        if (typeof text === 'string') lines.push({ at, text: text.slice(0, 768), tone: 'muted' })
      }
    }
  }
  if ((job?.kind === 'runtime.install' || job?.kind === 'dns.configure') && status !== 'queued') {
    const labels = job.kind === 'dns.configure' ? dnsPhases : runtimePhases
    const phases = Array.isArray(job.result?.phases) ? job.result.phases : []
    for (const [index, phase] of phases.entries()) {
      const text = typeof phase === 'string' ? labels.get(phase) : undefined
      if (text) lines.push({ at, text, tone: index === phases.length - 1 && pending ? 'running' : 'muted' })
    }
  }
  for (const event of entry.updatePhases ?? []) {
    const last = event === entry.updatePhases?.at(-1)
    lines.push({ at: event.at, text: event.phase === 'activate' ? 'Activating the release' : 'Downloading the release',
      tone: pending && last ? 'running' : status === 'failed' && last ? 'muted' : 'ok',
      ...(!last || status === 'ok' ? { label: 'done' } : {}) })
  }
  if ((pending && lines.length === 1) || (!pending && job?.kind !== 'appinstall.run' && lines.length === 1)) {
    lines.push({ at, text: status === 'queued' || !snapshot ? 'Waiting for a worker' :
      source === 'local' ? 'Creating the website' : 'Applying the change',
    tone: pending ? 'running' : status === 'ok' ? 'ok' : 'muted' })
  }
  if (!pending) {
    lines.push({ at: finishedAt || at, text: status === 'ok' ? 'Operation completed' : job?.result?.status === 'cancelled' ? 'Operation cancelled' : 'Operation failed',
      tone: status === 'ok' ? 'ok' : 'failed' })
  }
  return lines
}

export function lineTime(value: string) {
  const date = panelDate(value)
  return Number.isNaN(date.valueOf()) ? '—' : date.toLocaleTimeString('en-GB', { hour12: false })
}
