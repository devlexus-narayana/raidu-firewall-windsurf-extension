/**
 * Handler: pre_user_prompt
 * Scans prompt for PII via API + local fallback. A file the prompt names in
 * plain text is looked up and decided on before the agent can read it (RAI-5021).
 */

import * as path from 'node:path';
import { scanText, scanTextLocal, formatEntities, redactText, copyToClipboard, entitySummary, createLogger, reportBlock, reportScanBlockIfUnrecorded, findBlockedValues, rememberBlockedValues, blockedConversation, markConversationBlocked, WINDSURF_EVENT, loadPolicy, classifySensitiveFile, findMentionedFiles, isDataFile, readTextForScan, scanFileContent, scanSecrets, checkFileForSecrets } from '../lib';
import type { EntityMatch } from '../lib';

const NEW_CHAT_HINT = 'Start a new conversation: this one now holds the blocked message, and further prompts here are blocked.';
import type { WindsurfHookEvent } from '../types';

const logger = createLogger();

export function handlePreUserPrompt(event: WindsurfHookEvent): { block: boolean; message?: string } {
  const prompt = event.tool_info?.user_prompt || '';
  if (!prompt) return { block: false };

  // Windsurf keeps a blocked prompt in the trajectory and sends it as history
  // with every later prompt, so the model still sees the blocked data. A hook
  // cannot edit that history: block the conversation until a new one.
  const heldTypes = blockedConversation(event.trajectory_id);
  if (heldTypes) {
    logger.incStat('promptsBlocked');
    // Not sent anywhere, but remember what it carries so the values stay blocked.
    rememberBlockedValues(scanTextLocal(prompt).entities);
    logger.audit({ event: 'pre_user_prompt', action: 'blocked', reason: 'conversation_holds_blocked_prompt', trajectoryId: event.trajectory_id });
    reportBlock(event, { event: WINDSURF_EVENT.pre_user_prompt, kind: 'sensitive_data', detector: 'local', entityTypes: heldTypes, rule: 'conversation_holds_blocked_prompt' });
    return { block: true, message: 'Raidu Firewall: This conversation still contains a message Raidu Firewall blocked, and it would be sent to the model again with this prompt. Start a new conversation to continue.' };
  }

  logger.incStat('totalScans');
  const result = scanText(prompt, undefined, logger.debug);

  if (result.entities.length > 0) {
    logger.incStat('piiFound', result.entities.length);
    logger.incStat('promptsBlocked');
    // Remembered so the agent cannot reuse them later in the trajectory (RAI-4807 #7).
    rememberBlockedValues(result.entities);
    markConversationBlocked(event.trajectory_id, result.entities.map((e) => e.type));

    const safeVersion = result.sanitizedInput || redactText(prompt, result.entities);
    if (safeVersion !== prompt) copyToClipboard(safeVersion, logger.debug);

    logger.audit({
      event: 'pre_user_prompt',
      action: 'blocked',
      source: result.source,
      entities: entitySummary(result.entities),
      scanTimeMs: result.scanTimeMs,
      trajectoryId: event.trajectory_id,
    });
    reportScanBlockIfUnrecorded(event, result, { event: WINDSURF_EVENT.pre_user_prompt });

    return {
      block: true,
      message: `Raidu Firewall: Detected ${formatEntities(result.entities)} in your prompt. A compliant version is in your clipboard. ${NEW_CHAT_HINT}`,
    };
  }

  // A value blocked earlier must not come back in a later prompt either.
  const reused = findBlockedValues(prompt);
  if (reused.length > 0) {
    logger.incStat('promptsBlocked');
    markConversationBlocked(event.trajectory_id, reused);
    logger.audit({ event: 'pre_user_prompt', action: 'blocked', reason: 'previously_blocked_value', entities: reused.map((type) => ({ type, score: 1 })), trajectoryId: event.trajectory_id });
    reportBlock(event, { event: WINDSURF_EVENT.pre_user_prompt, kind: 'sensitive_data', detector: 'local', entityTypes: reused, rule: 'previously_blocked_value' });
    return { block: true, message: `Raidu Firewall: This prompt contains a value Raidu Firewall blocked earlier (${reused.join(', ')}). ${NEW_CHAT_HINT}` };
  }

  // A file the prompt names ("read customer_data.txt"): the agent would read
  // it next. Decide on its content now (RAI-5021).
  const named = blockNamedFile(event, prompt);
  if (named) return named;

  logger.audit({ event: 'pre_user_prompt', action: 'allowed', scanTimeMs: result.scanTimeMs, trajectoryId: event.trajectory_id });
  return { block: false };
}

/** Bytes read from a file the prompt names. */
const MAX_NAMED_FILE_BYTES = 500_000;

/**
 * Block the prompt when a file it names holds sensitive data. The values are
 * remembered so a later read of the file is blocked too (secret-scan.ts).
 *
 * The conversation is blocked as well, although only the name was typed.
 * Windsurf keeps the blocked prompt and sends it as history with the next
 * one, so a plain "hello" afterwards had the agent carry out the blocked
 * request: it read the file and showed the secrets in it.
 *
 * - Files protected by name are left to pre_read_code.
 * - Data and documents (.txt, .csv, .json, ...) and files whose name suggests
 *   secrets get the full scan.
 * - Anything else, source code above all, gets the secrets-only scan: PII
 *   detection misfires on code (RAI-1893).
 */
function blockNamedFile(event: WindsurfHookEvent, prompt: string): { block: boolean; message?: string } | null {
  const root = event.tool_info?.root_workspace_path || process.env.ROOT_WORKSPACE_PATH || process.cwd();
  const policy = loadPolicy(undefined, root);
  for (const filePath of findMentionedFiles(prompt, [root])) {
    const hit = classifySensitiveFile(filePath, policy);
    if (hit?.mode === 'block') continue;
    const fileName = path.basename(filePath);
    const fullScan = hit?.mode === 'inspect' || isDataFile(filePath);

    let entities: EntityMatch[] = [];
    let report: () => void;
    if (fullScan) {
      const read = readTextForScan(filePath, MAX_NAMED_FILE_BYTES);
      if (!read.ok || !read.text.trim()) continue;
      const scan = scanFileContent(fileName, read.text, logger.debug);
      // The PII scan has no rule for some secrets (an AWS secret key): add them.
      const known = scan.entities.map((e) => e.value).filter(Boolean);
      const extra = scanSecrets(read.text, filePath).filter((s) => !known.some((k) => k.includes(s.value)));
      entities = [...scan.entities, ...extra];
      report = () => scan.entities.length > 0
        ? reportScanBlockIfUnrecorded(event, scan, { event: WINDSURF_EVENT.pre_user_prompt })
        : reportBlock(event, { event: WINDSURF_EVENT.pre_user_prompt, kind: 'sensitive_data', detector: 'local', entityTypes: extra.map((e) => e.type), rule: 'secrets_in_named_file', fileName });
    } else {
      const r = checkFileForSecrets(filePath);
      if (!r.block || r.entities.length === 0) continue;
      entities = r.entities;
      report = () => reportBlock(event, { event: WINDSURF_EVENT.pre_user_prompt, kind: 'sensitive_data', detector: 'local', entityTypes: entities.map((e) => e.type), rule: 'secrets_in_named_file', fileName });
    }
    if (entities.length === 0) continue;

    logger.incStat('piiFound', entities.length);
    logger.incStat('promptsBlocked');
    rememberBlockedValues(entities);
    markConversationBlocked(event.trajectory_id, entities.map((e) => e.type));
    logger.audit({ event: 'pre_user_prompt', action: 'blocked', reason: 'sensitive_data_in_named_file', filePath, entities: entitySummary(entities), trajectoryId: event.trajectory_id });
    report();
    return {
      block: true,
      message: `Raidu Firewall: ${fileName}, named in your prompt, contains ${formatEntities(entities)}, and the agent is not allowed to read it. Remove the sensitive data from the file, or ask without needing its contents. ${NEW_CHAT_HINT}`,
    };
  }
  return null;
}
