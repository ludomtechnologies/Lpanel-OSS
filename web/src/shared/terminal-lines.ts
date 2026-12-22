import { formatDate } from './format'
import { t, type MessageKey } from './i18n'

import type { Job } from './api/panel'
import { appLabels } from './quick-apps'
import { panelDate } from './resource'
import { terminalPending, type TerminalEntry } from './terminal-jobs'

type Tone = 'muted' | 'running' | 'ok' | 'failed'
export type TerminalLine = { at: string; text: string; tone: Tone; label?: string }

const jobTitles = new Map<string, MessageKey>([
  ['appinstall.run', 'applicationInstallation'],
  ['appinstall.update', 'updatingApplication'],
  ['app_store.change', 'appStoreChange'],
  ['runtime.install', 'installingAppRuntimes'],
  ['dns.configure', 'configuringAuthoritativeDns'],
  ['runtime.build', 'preparingHostedApp'],
  ['php.manage', 'managingPhpVersions'],
  ['tools.phpmyadmin.install', 'installingPhpmyadmin'],
  ['postgresql.enable', 'installingPostgresql'],
  ['ftp.configure', 'configuringFtps'],
  ['waf.enable', 'installingModsecurity'],
  ['ssh.enable', 'installingJailedSsh'],
  ['cpanel.import', 'importingCpanelBackup'],
])
const runtimePhases = new Map<string, MessageKey>([
  ['resolve', 'findingTheLatestReleaseInThisLts'],
  ['signature', 'verifyingTheNodeJsReleaseSignature'],
  ['download', 'downloadingTheNodeJsArchive'],
  ['checksum', 'checkingTheArchiveAgainstTheSignedChecksum'],
  ['extract', 'unpackingVerifiedFiles'],
  ['publish', 'publishingTheNodeJsRuntime'],
  ['remove', 'checkingAppUsageAndRemovingTheRuntime'],
  ['apt_plan', 'checkingTheDistributionPackagePlan'],
  ['apt_install', 'installingRedisWithTheDefaultServiceDisabled'],
  ['network_install', 'installingTheDistributionSlirp4netnsPackage'],
  ['image_install', 'installingTheDistributionImageOptimizerPackages'],
  ['redis_verify', 'checkingRedisAclsAndSystemdReadiness'],
])
const dnsPhases = new Map<string, MessageKey>([
  ['apt_plan', 'checkingTheDistributionPackagePlan'],
  ['apt_install', 'installingThePowerdnsDistributionPackages'],
  ['dns_configure', 'configuringTheBindBackendAndZoneStorage'],
  ['dns_verify', 'verifyingPowerdnsAndDnsRepliesOverLoopback'],
])
const appPhases = new Map<string, MessageKey>([
  ['prepare', 'preparingTheInstallation'], ['tools', 'preparingInstallationTools'],
  ['download', 'downloadingAndVerifyingTheRelease'], ['extract', 'extractingTheRelease'],
  ['composer_project', 'creatingTheLaravelProject'], ['create_database', 'creatingTheDatabase'],
  ['run', 'runningTheApplicationSetup'], ['copy', 'copyingWordpressFilesAndDatabase'],
  ['write_file', 'writingApplicationSettings'], ['set_docroot', 'settingTheDocumentRoot'],
  ['cron', 'settingUpTheScheduler'], ['queue_worker', 'settingUpTheQueueWorker'],
  ['cleanup', 'removingInstallationFiles'], ['publish', 'publishingTheApplication'],
  ['rollback', 'rollingBackInstallationChanges'], ['rollback_complete', 'rollbackCompleted'],
  ['checking', 'checkingTheInstallationOutcome'], ['not_committed', 'noInstallationWasPublished'],
])

export function installTarget(job?: Job) {
  return job && 'install_target' in job && job.install_target ? job.install_target : undefined
}

export function terminalTitle(entry: TerminalEntry) {
  if (typeof entry.title !== 'string') return t(entry.title.key, { name: entry.title.name })
  const job = entry.snapshot?.job
  const target = installTarget(job)
  const title = job && jobTitles.get(job.kind)
  return entry.title || (target && t(target.is_copy ? 'copyingAppOnDomain' : 'installingAppOnDomain', {
    name: appLabels[target.app], domain: target.domain,
  }))
    || (title && t(title)) || t('jobProgress')
}

export function terminalLines(entry: TerminalEntry): TerminalLine[] {
  const { snapshot, source } = entry
  const { job, status, finishedAt } = snapshot ?? {}
  const at = snapshot?.startedAt || entry.startedAt
  const pending = terminalPending(snapshot)
  const lines: TerminalLine[] = [{ at, text: source === 'job' ? t('jobQueued') : t('requestSubmitted'), tone: 'muted' }]
  if (job?.kind === 'appinstall.run') {
    const events = ('install_steps' in job ? job.install_steps : undefined) ?? []
    const steps = events.slice(-200).flatMap(({ at, phase }) => {
      const text = appPhases.get(phase)
      return text ? [{ at, phase, text: t(text) }] : []
    })
    // Older jobs only carry their last phase.
    const lastPhase = job.result?.phase
    if (!steps.length && typeof lastPhase === 'string') {
      const text = appPhases.get(lastPhase)
      if (text) steps.push({ at, phase: lastPhase, text: t(text) })
    }
    for (const [index, step] of steps.entries()) {
      const next = steps[index + 1]?.phase
      const failed = next === 'rollback'
      const running = !next && pending && step.phase !== 'rollback_complete'
      const done = next === 'rollback_complete' || step.phase === 'rollback_complete'
        || (next && next !== 'rollback' && next !== 'checking' && next !== 'not_committed')
        || (!next && status === 'ok')
      lines.push({ at: step.at, text: step.text, tone: failed ? 'failed' : running ? 'running' : done ? 'ok' : 'muted',
        ...(failed || done ? { label: failed ? t('stepFailed') : t('stepDone') } : {}) })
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
      lines.push({ at, text: phase === 'dependencies' ? t('installingProjectDependencies') : t('runningTheProjectBuild'),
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
      if (text) lines.push({ at, text: t(text), tone: index === phases.length - 1 && pending ? 'running' : 'muted' })
    }
  }
  for (const event of entry.updatePhases ?? []) {
    const last = event === entry.updatePhases?.at(-1)
    lines.push({ at: event.at, text: event.phase === 'activate' ? t('activatingTheRelease') : t('downloadingTheRelease'),
      tone: pending && last ? 'running' : status === 'failed' && last ? 'muted' : 'ok',
      ...(!last || status === 'ok' ? { label: t('stepDone') } : {}) })
  }
  if ((pending && lines.length === 1) || (!pending && job?.kind !== 'appinstall.run' && lines.length === 1)) {
    lines.push({ at, text: status === 'queued' || !snapshot ? t('waitingForAWorker') :
      source === 'local' ? t('creatingTheWebsite') : t('applyingTheChange'),
    tone: pending ? 'running' : status === 'ok' ? 'ok' : 'muted' })
  }
  if (!pending) {
    lines.push({ at: finishedAt || at, text: status === 'ok' ? t('operationCompleted') : job?.result?.status === 'cancelled' ? t('operationCancelled') : t('operationFailed'),
      tone: status === 'ok' ? 'ok' : 'failed' })
  }
  return lines
}

export function lineTime(value: string) {
  const date = panelDate(value)
  return formatDate(date, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' })
}
