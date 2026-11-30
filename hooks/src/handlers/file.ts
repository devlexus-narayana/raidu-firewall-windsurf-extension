/**
 * Handlers: pre_read_code, pre_write_code, post_write_code
 *
 * Files that are sensitive by nature (.env, keys, certificates, cloud
 * credentials) are blocked by NAME. Files whose name only suggests sensitivity
 * (`secrets*`, `credentials*`) are decided by their CONTENT (RAI-4807 #9).
 * Every other file is scanned for SECRETS only (RAI-5021): a full PII scan
 * misfires on source code (RAI-1893), secrets by shape do not.
 * Writes that carry a value the firewall blocked earlier are blocked (#7).
 */

import * as path from 'node:path';
import { classifySensitiveFile, isSensitiveFile, loadPolicy, createLogger, scanTextLocal, entitySummary, formatEntities, inspectFile, findBlockedValues, rememberBlockedValues, checkFileForSecrets, reportBlock, reportScanBlockIfUnrecorded, WINDSURF_EVENT } from '../lib';
import type { WindsurfHookEvent } from '../types';

const logger = createLogger();
const policy = loadPolicy(undefined, process.env.ROOT_WORKSPACE_PATH);

export function handlePreReadCode(event: WindsurfHookEvent): { block: boolean; message?: string } {
  const filePath = event.tool_info?.file_path || '';
  const match = classifySensitiveFile(filePath, policy);

  if (match?.mode === 'inspect') {
    logger.incStat('totalScans');
    const r = inspectFile(filePath, match.rule, undefined, event.tool_info?.root_workspace_path);
    if (r.block) {
      logger.incStat('commandsBlocked');
      logger.audit({ event: 'pre_read_code', action: 'blocked', filePath, reason: `content (${match.rule})`, entities: entitySummary(r.scan.entities), trajectoryId: event.trajectory_id });
      reportScanBlockIfUnrecorded(event, r.scan, { event: WINDSURF_EVENT.pre_read_code });
      return { block: true, message: `Raidu Firewall: Blocked reading ${r.fileName}: it contains ${formatEntities(r.scan.entities)}.` };
    }
    logger.audit({ event: 'pre_read_code', action: 'allowed', filePath, inspected: r.outcome, rule: match.rule, trajectoryId: event.trajectory_id });
    return { block: false };
  }

  const hit = match?.rule;
  if (hit) {
    logger.incStat('commandsBlocked');
    logger.audit({ event: 'pre_read_code', action: 'blocked', filePath, reason: hit, trajectoryId: event.trajectory_id });
    reportBlock(event, {
      event: WINDSURF_EVENT.pre_read_code,
      kind: 'sensitive_file',
      detector: 'local',
      rule: hit,
      fileName: path.basename(filePath),
    });
    return { block: true, message: `Raidu Firewall: Blocked reading ${filePath.split('/').pop()} (policy: ${hit}).` };
  }

  // A name that says nothing can still hold credentials (RAI-5021): look for
  // secrets only, locally, so source code does not trip the PII scanners.
  logger.incStat('totalScans');
  const absPath = path.resolve(event.tool_info?.root_workspace_path || process.env.ROOT_WORKSPACE_PATH || process.cwd(), filePath);
  const secrets = filePath ? checkFileForSecrets(absPath) : null;
  if (secrets?.block) {
    const fileName = path.basename(filePath);
    const types = [...secrets.entities.map((e) => e.type), ...secrets.reused];
    const rule = secrets.entities.length > 0 ? 'secrets_in_file' : 'previously_blocked_value';
    logger.incStat('commandsBlocked');
    rememberBlockedValues(secrets.entities);
    logger.audit({ event: 'pre_read_code', action: 'blocked', filePath, reason: rule, entities: secrets.entities.length > 0 ? entitySummary(secrets.entities) : types.map((type) => ({ type, score: 1 })), trajectoryId: event.trajectory_id });
    reportBlock(event, { event: WINDSURF_EVENT.pre_read_code, kind: 'sensitive_data', detector: 'local', entityTypes: types, rule, fileName });
    return {
      block: true,
      message: secrets.entities.length > 0
        ? `Raidu Firewall: Blocked reading ${fileName}: it contains ${formatEntities(secrets.entities)}. Keep secrets in .env or a secret manager, not in files the agent reads.`
        : `Raidu Firewall: Blocked reading ${fileName}: it contains a value Raidu Firewall blocked earlier (${secrets.reused.join(', ')}).`,
    };
  }

  logger.audit({ event: 'pre_read_code', action: 'allowed', filePath, inspected: secrets?.outcome, trajectoryId: event.trajectory_id });
  return { block: false };
}

export function handlePreWriteCode(event: WindsurfHookEvent): { block: boolean; message?: string } {
  const filePath = event.tool_info?.file_path || '';

  // The agent must not write a value the firewall blocked earlier.
  const written = (event.tool_info?.edits || []).map((e) => e.new_string || '').join('\n');
  const reused = findBlockedValues(written);
  if (reused.length > 0) {
    logger.incStat('commandsBlocked');
    logger.audit({ event: 'pre_write_code', action: 'blocked', filePath, reason: 'previously_blocked_value', entities: reused.map((type) => ({ type, score: 1 })), trajectoryId: event.trajectory_id });
    reportBlock(event, { event: WINDSURF_EVENT.pre_write_code, kind: 'sensitive_data', detector: 'local', tool: 'write', entityTypes: reused, rule: 'previously_blocked_value' });
    return { block: true, message: `Raidu Firewall: Blocked writing to ${filePath.split('/').pop()}: it uses a value Raidu Firewall blocked earlier (${reused.join(', ')}). Ask the user to provide it through an approved workflow instead.` };
  }

  // Writing to a file named after a topic (`secrets*`) is not a leak; only
  // files sensitive by nature are protected from writes.
  const hit = isSensitiveFile(filePath, policy);

  if (hit) {
    logger.incStat('commandsBlocked');
    logger.audit({ event: 'pre_write_code', action: 'blocked', filePath, reason: hit, trajectoryId: event.trajectory_id });
    reportBlock(event, {
      event: WINDSURF_EVENT.pre_write_code,
      kind: 'sensitive_file',
      detector: 'local',
      tool: 'write',
      rule: hit,
      fileName: path.basename(filePath),
    });
    return { block: true, message: `Raidu Firewall: Blocked writing to ${filePath.split('/').pop()} (policy: ${hit}).` };
  }

  return { block: false };
}

export function handlePostWriteCode(event: WindsurfHookEvent): { block: false } {
  const edits = event.tool_info?.edits || [];
  const leaked: Array<{ type: string; score: number }> = [];

  for (const edit of edits) {
    if (edit.new_string) {
      leaked.push(...entitySummary(scanTextLocal(edit.new_string).entities));
    }
  }

  if (leaked.length > 0) {
    logger.incStat('secretsFound', leaked.length);
    logger.audit({ event: 'post_write_code', action: 'secret_written', filePath: event.tool_info?.file_path, entities: leaked, trajectoryId: event.trajectory_id });
  }

  return { block: false };
}
