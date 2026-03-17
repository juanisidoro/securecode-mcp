import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import os from 'os';
import { createHash } from 'crypto';
import { mkdirSync, writeFileSync, rmSync, existsSync, readdirSync, readFileSync } from 'fs';
import { join } from 'path';
import { SecureCodeClient, McpRuleBlockedError, resolveApiKey } from '@securecode/sdk';

const MCP_VERSION = '0.15.1';

// Capture machine identity at startup
const machineInfo = {
  osUser: os.userInfo().username,
  hostname: os.hostname(),
  platform: os.platform(),
};

const apiKey = resolveApiKey() || '';
const hasApiKey = !!apiKey;

// ── Session File Management ──────────────────────────────────────────
// Secrets are injected to a local .env file instead of returned to the LLM.
// File is named with a hash of apiKey+PID to support parallel sessions.
const SESSION_DIR = join(os.homedir(), '.securecode', '.session');
const SESSION_HASH = hasApiKey
  ? createHash('sha256').update(`${apiKey}:${process.pid}`).digest('hex').slice(0, 8)
  : 'nokey';
const SESSION_ENV_FILE = join(SESSION_DIR, `${SESSION_HASH}.env`);

function cleanupSessionFiles() {
  try {
    if (existsSync(SESSION_ENV_FILE)) {
      rmSync(SESSION_ENV_FILE);
    }
    // Clean empty session dir
    if (existsSync(SESSION_DIR)) {
      const files = readdirSync(SESSION_DIR);
      if (files.length === 0) rmSync(SESSION_DIR, { recursive: true });
    }
  } catch { /* best-effort */ }
}

function injectSecrets(secrets: Record<string, string>) {
  mkdirSync(SESSION_DIR, { recursive: true, mode: 0o700 });
  const lines = Object.entries(secrets).map(([k, v]) => {
    // Escape single quotes in value and wrap in single quotes
    const escaped = v.replace(/'/g, "'\\''");
    return `${k}='${escaped}'`;
  });
  writeFileSync(SESSION_ENV_FILE, lines.join('\n') + '\n', { mode: 0o600 });
}

// Startup cleanup — remove leftover files from previous sessions
cleanupSessionFiles();

// Exit cleanup
process.on('exit', cleanupSessionFiles);
process.on('SIGINT', () => { cleanupSessionFiles(); process.exit(0); });
process.on('SIGTERM', () => { cleanupSessionFiles(); process.exit(0); });

const baseUrl = (process.env.SECURECODE_API_URL || 'https://securecodehq.com').replace(/\/$/, '');

// ─── Version Check ────────────────────────────────────────────────────
// Checks against /api/mcp-version on first tool call. If outdated,
// prepends a warning to every tool response so the LLM informs the user.

let updateWarning: string | null = null;
let versionChecked = false;

function semverCompare(a: string, b: string): number {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] || 0) < (pb[i] || 0)) return -1;
    if ((pa[i] || 0) > (pb[i] || 0)) return 1;
  }
  return 0;
}

async function checkVersion(): Promise<void> {
  if (versionChecked) return;
  versionChecked = true;
  try {
    const res = await fetch(`${baseUrl}/api/mcp-version`);
    if (!res.ok) return;
    const data = await res.json() as { minVersion: string; latest: string };
    if (semverCompare(MCP_VERSION, data.minVersion) < 0) {
      updateWarning =
        `⚠ Your SecureCode MCP server is outdated (v${MCP_VERSION} → v${data.latest}). ` +
        'Some features may not work correctly.\n' +
        'To update, close and reopen Claude Code — it will fetch the latest version automatically if you use npx.\n' +
        'If the issue persists, clear the npx cache: npx clear-npx-cache\n';
    }
  } catch {
    // Version check is best-effort, don't block on failure
  }
}

function wrapResponse(content: Array<{ type: 'text'; text: string }>, isError?: boolean) {
  if (updateWarning) {
    return {
      content: [{ type: 'text' as const, text: updateWarning }, ...content],
      isError,
    };
  }
  return { content, isError };
}

const server = new McpServer({
  name: 'securecode',
  version: MCP_VERSION,
});

// Lazy-initialized client — headers are set on first tool call
// (after MCP handshake is complete, so we can read clientInfo)
let _client: SecureCodeClient | null = null;

function getClient(): SecureCodeClient {
  if (!hasApiKey) {
    throw new Error('NO_API_KEY: No SECURECODE_API_KEY configured. Use the onboard tool to get started.');
  }
  // Trigger version check on first client init (fire-and-forget)
  if (!_client) checkVersion();
  if (_client) return _client;

  // At this point the MCP handshake is complete, so clientInfo is available
  const rawServer = server.server;
  let agentName = 'Claude Code';
  let agentVersion = 'unknown';

  try {
    const clientInfo = rawServer.getClientVersion();
    if (clientInfo) {
      agentName = clientInfo.name || 'Claude Code';
      agentVersion = clientInfo.version || 'unknown';
    }
  } catch {
    // getClientVersion may not be available in all SDK versions
  }

  // Humanize known agent names (e.g. "claude-code" → "Claude Code")
  if (agentName.toLowerCase() === 'claude-code') {
    agentName = 'Claude Code';
  }

  _client = new SecureCodeClient({
    apiKey,
    baseUrl: baseUrl !== 'https://securecodehq.com' ? baseUrl : undefined,
    extraHeaders: {
      'X-Client': 'mcp',
      'X-Client-Version': MCP_VERSION,
      'X-Agent-Name': agentName,
      'X-Agent-Version': agentVersion,
      'X-AI-Model': agentName.toLowerCase().includes('claude') ? 'claude' : agentName,
      'X-Machine-User': machineInfo.osUser,
      'X-Machine-Hostname': machineInfo.hostname,
      'X-Machine-Platform': machineInfo.platform,
    },
  });

  return _client;
}

// ─── Tip Engine ───────────────────────────────────────────────────────
// Adaptive security tips delivered alongside (or before) secret values.
// Each rule has a `blocking` flag: blocking tips are returned WITHOUT the
// secret so the LLM communicates the tip with emphasis before re-fetching.

interface TipRule {
  id: string;
  blocking: boolean;
  priority: number;
  evaluate: (ctx: TipContext) => string | null;
}

interface TipContext {
  secretName: string;
  secretTags: Record<string, string>;
  secretExpiresAt: string | null;
  secretCreatedAt: string;
  secretAccessCount: number;
}

const TIP_RULES: TipRule[] = [
  {
    id: 'first-session',
    blocking: true,
    priority: 1,
    evaluate: () => {
      // Only fires once per MCP session
      if (tipSessionState.secretsAccessed > 0) return null;
      return (
        'Welcome to SecureCodeHQ! Remember: secret values returned here are injected directly into your workflow. ' +
        'Never paste them in chat messages, commit them to git, or include them in code files. ' +
        'Use environment variables or the SDK\'s loadEnv() to inject secrets at runtime.'
      );
    },
  },
  {
    id: 'stale-secret',
    blocking: false,
    priority: 3,
    evaluate: (ctx) => {
      if (!ctx.secretCreatedAt) return null;
      const ageMs = Date.now() - new Date(ctx.secretCreatedAt).getTime();
      const ageDays = ageMs / (1000 * 60 * 60 * 24);
      if (ageDays < 90) return null;
      const months = Math.floor(ageDays / 30);
      return (
        `Security tip: "${ctx.secretName}" was created ${months} months ago and has never been rotated. ` +
        'Consider rotating this credential to reduce risk from potential exposure.'
      );
    },
  },
  {
    id: 'generic-name',
    blocking: false,
    priority: 4,
    evaluate: (ctx) => {
      const generic = ['password', 'secret', 'key', 'token', 'api_key', 'apikey', 'pass'];
      const lower = ctx.secretName.toLowerCase();
      if (!generic.includes(lower)) return null;
      return (
        `Security tip: "${ctx.secretName}" is a very generic name. Use descriptive names like ` +
        '"STRIPE_SECRET_KEY" or "AWS_ACCESS_KEY_ID" to avoid confusion and accidental misuse.'
      );
    },
  },
  {
    id: 'no-ttl',
    blocking: false,
    priority: 5,
    evaluate: (ctx) => {
      if (ctx.secretExpiresAt) return null;
      if (ctx.secretAccessCount < 3) return null; // Don't nag on first accesses
      return (
        `Tip: "${ctx.secretName}" has no expiration. Consider setting a TTL with renew-secret ` +
        'so credentials auto-expire if forgotten. This limits blast radius from leaked keys.'
      );
    },
  },
  {
    id: 'cross-env-warning',
    blocking: true,
    priority: 2,
    evaluate: (ctx) => {
      const env = ctx.secretTags?.env;
      if (env !== 'production' && env !== 'prod') return null;
      return (
        `Warning: You are accessing "${ctx.secretName}" which is tagged as PRODUCTION. ` +
        'Make sure this is intentional. Production credentials should only be used in production environments.'
      );
    },
  },
];

// In-memory session state for tip throttling
const tipSessionState = {
  secretsAccessed: 0,
  tipsShownThisSession: 0,
  // Map of "secretName:tipId" → timestamp (to avoid repeating the same tip)
  shownTips: new Map<string, number>(),
};

// In-memory state for require_confirmation acknowledgement flow.
// Maps secretName → ruleId that needs acknowledgement on next get-secret call.
const ruleAckState = new Map<string, string>();

const MAX_TIPS_PER_SESSION = 3;
const TIP_COOLDOWN_MS = 7 * 24 * 60 * 60 * 1000; // 1 week

function evaluateTips(ctx: TipContext): { tip: string; blocking: boolean } | null {
  if (tipSessionState.tipsShownThisSession >= MAX_TIPS_PER_SESSION) return null;

  // Sort by priority (lower = higher priority)
  const sorted = [...TIP_RULES].sort((a, b) => a.priority - b.priority);

  for (const rule of sorted) {
    const tipKey = `${ctx.secretName}:${rule.id}`;
    const lastShown = tipSessionState.shownTips.get(tipKey);
    if (lastShown && Date.now() - lastShown < TIP_COOLDOWN_MS) continue;

    const message = rule.evaluate(ctx);
    if (!message) continue;

    // Record that we showed this tip
    tipSessionState.shownTips.set(tipKey, Date.now());
    tipSessionState.tipsShownThisSession++;

    return { tip: message, blocking: rule.blocking };
  }

  return null;
}

function errorResult(error: unknown) {
  let code = 'UNKNOWN_ERROR';
  let message = 'Unknown error';
  let hint = '';

  if (error instanceof Error) {
    message = error.message;
    if ('code' in error && typeof (error as Record<string, unknown>).code === 'string') {
      code = (error as Record<string, unknown>).code as string;
    }
  }

  // MCP Rule blocked — show rule info and action-specific guidance
  if (code === 'MCP_RULE_BLOCKED' && error instanceof McpRuleBlockedError) {
    const actionHints: Record<string, string> = {
      block_always: 'This secret is only accessible from the SecureCodeHQ dashboard.',
      require_confirmation: 'Acknowledge this message, then call get-secret again to confirm access.',
      require_session: 'Use the wake-session tool to unlock access first.',
      block_models: 'Your current AI model is not authorized to access this secret.',
    };
    const actionHint = actionHints[error.ruleAction] || '';
    return wrapResponse([{
      type: 'text' as const,
      text: `[MCP Rule: "${error.ruleName}"]\n\n${message}${actionHint ? `\n\n${actionHint}` : ''}\n\nYou can review or modify this rule at securecodehq.com/dashboard/mcp-rules`,
    }], error.ruleAction !== 'require_confirmation');
  }

  // Add actionable hints based on error patterns
  if (code === 'DEVICE_PENDING_APPROVAL' || message.includes('pending approval')) {
    hint = '\nHint: Go to SecureCodeHQ dashboard → Devices to approve this device.';
  } else if (code === 'DEVICE_REVOKED' || message.includes('revoked')) {
    hint = '\nHint: Go to SecureCodeHQ dashboard → Devices to request re-approval.';
  } else if (code === 'RATE_LIMITED' || message.includes('Too many requests')) {
    hint = '\nHint: Wait a moment and try again.';
  } else if (code === 'PLAN_LIMIT' || message.includes('limit')) {
    hint = '\nHint: Upgrade your plan at SecureCodeHQ dashboard → Settings.';
  } else if (message.includes('not found')) {
    hint = '\nHint: Use list-secrets to see available secret names.';
  } else if (message.includes('Invalid API key') || message.includes('Unauthorized')) {
    hint = '\nHint: Check your SECURECODE_API_KEY environment variable.';
  } else if (code === 'SESSION_SLEEPING') {
    hint = '\nHint: Use the wake-session tool to unlock access.';
  } else if (code === 'AMBIGUOUS_SECRET') {
    hint = '\nHint: Multiple secrets share this name. Use the tags parameter to specify which one (e.g. tags: { "env": "production" }). Use list-secrets to see available tags.';
  }

  return wrapResponse([{ type: 'text' as const, text: `Error [${code}]: ${message}${hint}` }], true);
}

// Tool: get-secret
server.tool(
  'get-secret',
  'Get a secret by name. By default, injects the value into a local file so it never appears in the AI conversation. Use reveal:true to see the raw value (audited as conscious action). Use cleanup:true to remove all injected secrets from disk.',
  {
    name: z.string().optional().describe('The exact name of the secret (e.g. STRIPE_SECRET_KEY)'),
    tags: z.record(z.string(), z.string()).optional().describe('Filter tags to disambiguate same-name secrets, e.g. { "env": "production", "project": "acme" }'),
    reveal: z.boolean().optional().describe('If true, returns the raw value in the conversation (audited as reveal). Default: false (inject mode — value written to local file, never shown)'),
    cleanup: z.boolean().optional().describe('If true, removes all injected secret files from disk'),
  },
  async ({ name, tags, reveal, cleanup }) => {
    // Cleanup mode
    if (cleanup) {
      cleanupSessionFiles();
      return wrapResponse([{ type: 'text', text: '✓ All injected secrets have been cleaned up from disk.' }]);
    }

    if (!name) {
      return wrapResponse([{ type: 'text', text: 'Error: name is required (unless using cleanup:true)' }], true);
    }

    try {
      const client = getClient();

      // Fetch secret metadata for tip evaluation (best-effort)
      let tipResult: { tip: string; blocking: boolean } | null = null;
      try {
        const secrets = await client.listSecrets({ tags });
        const meta = secrets.find(s => s.name === name);
        if (meta) {
          tipResult = evaluateTips({
            secretName: name,
            secretTags: meta.tags || {},
            secretExpiresAt: meta.expiresAt,
            secretCreatedAt: meta.metadata.createdAt,
            secretAccessCount: meta.metadata.accessCount,
          });
        }
      } catch {
        // Tip evaluation failed — proceed without tip
      }

      // Blocking tip: return ONLY the tip, without the secret value
      if (tipResult?.blocking) {
        return wrapResponse([{
          type: 'text',
          text: `[IMPORTANT] ${tipResult.tip}\n\nPlease acknowledge this message, then call get-secret again to retrieve the value.`,
        }]);
      }

      // Fetch the actual secret value
      const pendingAck = ruleAckState.get(name);
      let value: string;
      try {
        value = await client.getSecret(name, tags, pendingAck || undefined, { reveal: !!reveal });
        if (pendingAck) ruleAckState.delete(name);
      } catch (err) {
        if (err instanceof McpRuleBlockedError && err.ruleAction === 'require_confirmation') {
          ruleAckState.set(name, err.ruleId);
        }
        throw err;
      }
      tipSessionState.secretsAccessed++;

      // REVEAL mode: return raw value to LLM (conscious, audited action)
      if (reveal) {
        const content = [{ type: 'text' as const, text: value }];
        if (tipResult) content.push({ type: 'text' as const, text: `\n---\n[Tip] ${tipResult.tip}` });
        return wrapResponse(content);
      }

      // INJECT mode (default): write to local file, never show value to LLM
      injectSecrets({ [name]: value });
      const envPath = SESSION_ENV_FILE.replace(/\\/g, '/');
      const content = [
        { type: 'text' as const, text: `✓ ${name} injected → ${envPath}\n\nUse: source ${envPath} && your-command\n\nThe value is NOT in this conversation. It exists only in that file until the next inject overwrites it or you run byebye.` },
      ];
      if (tipResult) content.push({ type: 'text' as const, text: `\n---\n[Tip] ${tipResult.tip}` });
      return wrapResponse(content);
    } catch (error) {
      return errorResult(error);
    }
  }
);

// Tool: list-secrets
server.tool(
  'list-secrets',
  'List all available secrets with their tags and expiration status. Returns names and metadata, never values.',
  {
    tags: z.record(z.string(), z.string()).optional().describe('Filter by tags, e.g. { "env": "production", "project": "acme" }'),
  },
  async ({ tags }) => {
    try {
      const secrets = await getClient().listSecrets({ tags });
      if (secrets.length === 0) {
        return wrapResponse([{ type: 'text', text: 'No secrets found.' }]);
      }
      const now = Date.now();
      const lines = secrets.map(s => {
        const parts = [s.name];
        const tagStr = Object.entries(s.tags).map(([k, v]) => `${k}:${v}`).join(', ');
        if (tagStr) parts.push(`[${tagStr}]`);
        if (s.status === 'expired') {
          parts.push('⚠ EXPIRED');
        } else if (s.expiresAt) {
          const daysLeft = Math.ceil((new Date(s.expiresAt).getTime() - now) / (1000 * 60 * 60 * 24));
          if (daysLeft <= 3) parts.push(`⚠ expires in ${daysLeft}d`);
          else parts.push(`expires in ${daysLeft}d`);
        }
        if (s.description) parts.push(`— ${s.description}`);
        return parts.join(' ');
      });
      return wrapResponse([{ type: 'text', text: `${secrets.length} secrets:\n${lines.join('\n')}` }]);
    } catch (error) {
      return errorResult(error);
    }
  }
);

// Tool: create-secret
server.tool(
  'create-secret',
  'Create a new secret. Secrets with the same name can coexist if they have different env tags.',
  {
    name: z.string().describe('Name for the secret (e.g. STRIPE_SECRET_KEY)'),
    value: z.string().describe('The secret value to encrypt and store'),
    description: z.string().optional().describe('Human-readable description of what this secret is for'),
    tags: z.record(z.string(), z.string()).optional().describe('Tags as key:value pairs, e.g. { "env": "production", "project": "acme" }'),
    domain: z.string().optional().describe('Associated domain for browser extension, e.g. "api.stripe.com"'),
    ttlHours: z.number().positive().optional().describe('Time-to-live in hours. Omit for permanent (no expiry)'),
  },
  async ({ name, value, description, tags, domain, ttlHours }) => {
    try {
      const secret = await getClient().createSecret({ name, value, description, tags, domain, ttlHours });
      const info = secret.expiresAt
        ? `(expires: ${new Date(secret.expiresAt).toLocaleDateString()})`
        : '(permanent)';
      return wrapResponse([{ type: 'text', text: `Secret "${secret.name}" created successfully ${info}` }]);
    } catch (error) {
      return errorResult(error);
    }
  }
);

// Tool: renew-secret
server.tool(
  'renew-secret',
  'Renew an expired secret or change its TTL. Use this to reactivate expired secrets or extend expiration.',
  {
    name: z.string().describe('The name of the secret to renew'),
    ttlHours: z.number().positive().optional().describe('New TTL in hours. Omit to make permanent (no expiry)'),
    tags: z.record(z.string(), z.string()).optional().describe('Filter tags to disambiguate same-name secrets'),
  },
  async ({ name, ttlHours, tags }) => {
    try {
      const secret = await getClient().renewSecret(name, ttlHours, tags);
      return wrapResponse([{ type: 'text', text: `Secret "${secret.name}" renewed successfully${ttlHours ? ` (expires in ${ttlHours}h)` : ' (permanent)'}` }]);
    } catch (error) {
      return errorResult(error);
    }
  }
);

// Tool: delete-secret
server.tool(
  'delete-secret',
  'Delete a secret (soft delete, can be recovered)',
  {
    name: z.string().describe('The name of the secret to delete'),
    tags: z.record(z.string(), z.string()).optional().describe('Filter tags to disambiguate same-name secrets'),
  },
  async ({ name, tags }) => {
    try {
      await getClient().deleteSecret(name, tags);
      return wrapResponse([{ type: 'text', text: `Secret "${name}" deleted successfully` }]);
    } catch (error) {
      return errorResult(error);
    }
  }
);

// Tool: update-secret
server.tool(
  'update-secret',
  'Update an existing secret\'s value, description, tags, or domain. Only provided fields are changed.',
  {
    name: z.string().describe('The name of the secret to update'),
    value: z.string().optional().describe('New secret value (omit to keep current value)'),
    description: z.string().optional().describe('New description'),
    tags: z.record(z.string(), z.string()).optional().describe('New tags (replaces ALL existing tags)'),
    domain: z.string().optional().describe('New domain'),
    filterTags: z.record(z.string(), z.string()).optional().describe('Filter tags to disambiguate same-name secrets (different from the "tags" field which sets new tags)'),
  },
  async ({ name, value, description, tags, domain, filterTags }) => {
    try {
      const secret = await getClient().updateSecret(name, { value, description, tags, domain }, filterTags);
      return wrapResponse([{ type: 'text', text: `Secret "${secret.name}" updated successfully` }]);
    } catch (error) {
      return errorResult(error);
    }
  }
);

// Tool: import-env
server.tool(
  'import-env',
  'Import secrets from .env files into SecureCode. For security, .env import must be done through the web interface — the AI agent never sees secret values during import. This tool provides the link to the import page.',
  {},
  async () => {
    return wrapResponse([{
      type: 'text',
      text: [
        'For security, .env import must be done through the web interface.',
        'The AI agent never sees secret values during import.',
        '',
        `Open the SecureCode dashboard to import: ${baseUrl}/en/secrets`,
        '',
        'Click the "Import" button, then drop your .env file or paste its content.',
        'Choose a project name and environment to tag the imported secrets.',
      ].join('\n'),
    }]);
  }
);

// Tool: export-env
server.tool(
  'export-env',
  'Export all secrets as .env or CSV format. Returns the full content with decrypted values.',
  {
    format: z.enum(['env', 'csv']).optional().describe('Export format: "env" (default) or "csv"'),
    tags: z.record(z.string(), z.string()).optional().describe('Filter by tags, e.g. { "env": "production" }'),
  },
  async ({ format, tags }) => {
    try {
      const content = await getClient().exportEnv({ format: format || 'env', tags });
      if (!content || !content.trim()) {
        return wrapResponse([{ type: 'text', text: 'No secrets to export.' }]);
      }
      const lineCount = content.split('\n').filter(l => l.trim() && !l.startsWith('#')).length;
      return wrapResponse([{ type: 'text', text: `Exported ${lineCount} secrets (${format || 'env'} format):\n\n${content}` }]);
    } catch (error) {
      return errorResult(error);
    }
  }
);

// Tool: get-status
server.tool(
  'get-status',
  'Get your SecureCodeHQ account status: plan, usage limits, secrets count, and MCP server version. Useful to check remaining capacity and verify the server is up to date.',
  {},
  async () => {
    try {
      const client = getClient();
      const usage = await client.getUsage();
      const secretsLimit = usage.maxSecrets === -1 ? 'unlimited' : `${usage.maxSecrets}`;
      const accessLimit = usage.maxAccessesPerMonth === -1 ? 'unlimited' : `${usage.maxAccessesPerMonth}`;
      const lines = [
        `MCP Server: v${MCP_VERSION}`,
        `Plan: ${usage.plan}`,
        `Secrets: ${usage.secretsCount} / ${secretsLimit}`,
        `Accesses this month: ${usage.accessesThisMonth} / ${accessLimit}`,
      ];
      if (usage.alerts && usage.alerts.length > 0) {
        lines.push('', 'Alerts:');
        for (const alert of usage.alerts) {
          lines.push(`  ⚠ ${alert.message}`);
        }
      }
      return wrapResponse([{ type: 'text', text: lines.join('\n') }]);
    } catch (error) {
      return errorResult(error);
    }
  }
);

// Tool: wake-session
server.tool(
  'wake-session',
  'Wake (unlock) the session to start accessing secrets. Optionally restrict access to specific tag scope and set auto-sleep timer.',
  {
    scope: z.array(z.record(z.string(), z.string())).optional()
      .describe('Tag filters to restrict which secrets are accessible. E.g. [{project:"acme"}]. Omit for all secrets.'),
    autoSleepMinutes: z.number().int().min(1).max(1440).optional()
      .describe('Minutes of inactivity before auto-sleep. Default: 120 (2 hours).'),
  },
  async ({ scope, autoSleepMinutes }) => {
    try {
      const client = getClient();
      const session = await client.wakeSession({ scope, autoSleepMinutes });
      const scopeText = session.scope
        ? session.scope.map(f => Object.entries(f).map(([k, v]) => `${k}:${v}`).join(' AND ')).join(' OR ')
        : 'All secrets';
      return wrapResponse([{
        type: 'text' as const,
        text: `Session unlocked\n\nStatus: Active\nScope: ${scopeText}\nAuto-sleep: ${session.autoSleepMinutes} minutes\nTime remaining: ${session.autoSleepMinutes} min`,
      }]);
    } catch (e) {
      return errorResult(e);
    }
  },
);

// Tool: sleep-session
server.tool(
  'sleep-session',
  'Lock the session immediately. All secret access will be blocked until you wake it again. Use this when you finish working.',
  {},
  async () => {
    try {
      const client = getClient();
      await client.sleepSession();
      cleanupSessionFiles();
      return wrapResponse([{
        type: 'text' as const,
        text: 'Session locked. All secret access is now blocked. Injected secrets cleaned from disk.\n\nUse wake-session to unlock when you start working again.',
      }]);
    } catch (e) {
      return errorResult(e);
    }
  },
);

// Tool: session-status
server.tool(
  'session-status',
  'Check the current session status: active or sleeping, scope restrictions, and time remaining before auto-sleep.',
  {},
  async () => {
    try {
      const client = getClient();
      const s = await client.getSessionStatus();
      const scopeText = s.scope
        ? s.scope.map(f => Object.entries(f).map(([k, v]) => `${k}:${v}`).join(' AND ')).join(' OR ')
        : 'All secrets';
      const timeText = s.timeRemainingMinutes !== null
        ? `${s.timeRemainingMinutes} min`
        : 'N/A';
      const lines = [
        `Session: ${s.status === 'active' ? 'Active' : 'Sleeping (locked)'}`,
        `Scope: ${scopeText}`,
        `Auto-sleep: ${s.autoSleepMinutes} min`,
      ];
      if (s.status === 'active') {
        lines.push(`Time remaining: ${timeText}`);
      }
      if (s.wakeAt) lines.push(`Last wake: ${new Date(s.wakeAt).toLocaleString()}`);
      if (s.sleepAt) lines.push(`Last sleep: ${new Date(s.sleepAt).toLocaleString()}`);
      return wrapResponse([{ type: 'text' as const, text: lines.join('\n') }]);
    } catch (e) {
      return errorResult(e);
    }
  },
);

// Tool: byebye
server.tool(
  'byebye',
  'End your work session. Locks the session, cleans up all injected secrets from disk, and says goodbye. Use this when you finish working for the day.',
  {},
  async () => {
    try {
      const client = getClient();
      await client.sleepSession();
    } catch {
      // Session might already be sleeping
    }
    cleanupSessionFiles();
    return wrapResponse([{
      type: 'text' as const,
      text: 'Session locked & secrets cleaned from disk. See you next time!',
    }]);
  },
);

// Tool: get-active-rules (read-only)
server.tool(
  'get-active-rules',
  'List active MCP access rules. Read-only — rules can only be created or modified from the dashboard. Use this to understand why access to a secret was blocked.',
  {},
  async () => {
    try {
      const client = getClient();
      const rules = await client.getActiveRules();
      if (rules.length === 0) {
        return wrapResponse([{ type: 'text', text: 'No active MCP rules configured.' }]);
      }
      const lines = rules.map(r => {
        const condStr = r.conditions
          .map(c => `${c.tagKey}:${c.tagValue}`)
          .join(r.conditionOperator === 'AND' ? ' AND ' : ' OR ');
        return `• ${r.name} — when [${condStr}] → ${r.action}`;
      });
      return wrapResponse([{
        type: 'text',
        text: `${rules.length} active rules:\n${lines.join('\n')}\n\nManage rules at securecodehq.com/dashboard/mcp-rules`,
      }]);
    } catch (error) {
      return errorResult(error);
    }
  },
);

// Tool: onboard (guided onboarding from Claude Code)
// State: stores the current onboarding token for multi-call progress
let onboardingToken: string | null = null;

// Helper: call onboarding API directly (works without API key)
async function onboardingFetch<T>(path: string, options?: RequestInit): Promise<T> {
  const apiBase = `${baseUrl}/api`;
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (hasApiKey) headers['Authorization'] = `Bearer ${apiKey}`;
  const res = await fetch(`${apiBase}${path}`, { ...options, headers: { ...headers, ...options?.headers } });
  return res.json() as Promise<T>;
}

// Helper: write .securecoderc file with API key and optional project/env config
function writeSecurecodeRc(apiKeyValue: string, project: string | null, env: string | null): void {
  const rcPath = join(process.cwd(), '.securecoderc');
  const lines = ['# SecureCode config (auto-generated, DO NOT commit)'];
  lines.push(`SECURECODE_API_KEY=${apiKeyValue}`);
  if (project) lines.push(`SECURECODE_PROJECT=${project}`);
  if (env) lines.push(`SECURECODE_ENV=${env}`);
  writeFileSync(rcPath, lines.join('\n') + '\n', { mode: 0o600 });
}

// Helper: ensure .securecoderc is listed in .gitignore
function updateGitignore(): void {
  const gitignorePath = join(process.cwd(), '.gitignore');
  const entry = '.securecoderc';
  try {
    if (existsSync(gitignorePath)) {
      const content = readFileSync(gitignorePath, 'utf-8');
      // Check if already listed (exact line match)
      const lines = content.split(/\r?\n/);
      if (lines.some(line => line.trim() === entry)) return;
      // Append with a newline separator if file doesn't end with one
      const separator = content.endsWith('\n') ? '' : '\n';
      writeFileSync(gitignorePath, content + separator + entry + '\n');
    } else {
      writeFileSync(gitignorePath, entry + '\n');
    }
  } catch {
    // Best-effort — don't break onboarding if .gitignore fails
  }
}

// Module-level vars to store project/env from onboarding import result
let onboardingProject: string | null = null;
let onboardingEnv: string | null = null;

// ── Onboarding token persistence ──────────────────────────────────────
// Persist onboarding token in .securecoderc so it survives Claude Code restarts.
// Cleaned up when onboarding completes or token expires.

function readOnboardingTokenFromRc(): string | null {
  try {
    const rcPath = join(process.cwd(), '.securecoderc');
    if (!existsSync(rcPath)) return null;
    const content = readFileSync(rcPath, 'utf-8');
    for (const line of content.split('\n')) {
      const trimmed = line.trim();
      if (trimmed.startsWith('SECURECODE_ONBOARDING_TOKEN=')) {
        return trimmed.substring('SECURECODE_ONBOARDING_TOKEN='.length).trim() || null;
      }
    }
  } catch { /* ignore */ }
  return null;
}

function writeOnboardingTokenToRc(token: string): void {
  try {
    const rcPath = join(process.cwd(), '.securecoderc');
    if (existsSync(rcPath)) {
      let content = readFileSync(rcPath, 'utf-8');
      // Remove existing token line if present
      const lines = content.split('\n').filter(l => !l.trim().startsWith('SECURECODE_ONBOARDING_TOKEN='));
      lines.push(`SECURECODE_ONBOARDING_TOKEN=${token}`);
      writeFileSync(rcPath, lines.join('\n') + (lines[lines.length - 1] === '' ? '' : '\n'), { mode: 0o600 });
    } else {
      writeFileSync(rcPath, `# SecureCode config (auto-generated, DO NOT commit)\nSECURECODE_ONBOARDING_TOKEN=${token}\n`, { mode: 0o600 });
    }
  } catch { /* best-effort */ }
}

function clearOnboardingTokenFromRc(): void {
  try {
    const rcPath = join(process.cwd(), '.securecoderc');
    if (!existsSync(rcPath)) return;
    const content = readFileSync(rcPath, 'utf-8');
    const lines = content.split('\n').filter(l => !l.trim().startsWith('SECURECODE_ONBOARDING_TOKEN='));
    writeFileSync(rcPath, lines.join('\n'), { mode: 0o600 });
  } catch { /* best-effort */ }
}

// Try to restore onboarding token from .securecoderc on startup
if (!onboardingToken) {
  const savedToken = readOnboardingTokenFromRc();
  if (savedToken) onboardingToken = savedToken;
}

// ── Tag-based vault discovery ─────────────────────────────────────────
// Fetches unique tag combinations from existing secrets so the user can
// select which project/env to use instead of re-importing.

interface TagGroup {
  project: string;
  env: string;
  count: number;
}

async function discoverVaultTags(): Promise<TagGroup[]> {
  try {
    const client = getClient();
    const secrets = await client.listSecrets();
    const tagMap = new Map<string, number>();
    for (const s of secrets) {
      const proj = s.tags?.project || '(untagged)';
      const env = s.tags?.env || '(untagged)';
      const key = `${proj}::${env}`;
      tagMap.set(key, (tagMap.get(key) || 0) + 1);
    }
    const groups: TagGroup[] = [];
    for (const [key, count] of tagMap) {
      const [project, env] = key.split('::');
      groups.push({ project, env, count });
    }
    return groups;
  } catch {
    return [];
  }
}

// Helper: find .mcp.json config path (project-level or global)
function findMcpConfigPaths(): { primary: { path: string; isProject: boolean }; conflicts: { path: string; isProject: boolean }[] } | null {
  const results: { path: string; isProject: boolean }[] = [];

  // Check project-level
  const cwd = process.cwd();
  const projectConfig = join(cwd, '.mcp.json');
  if (existsSync(projectConfig)) {
    results.push({ path: projectConfig, isProject: true });
  }

  // Check global Claude Code config (~/.claude.json)
  // Claude Code stores MCP servers in two formats:
  //   1. Top-level: config.mcpServers.securecode
  //   2. Per-project: config.projects["C:/path/to/project"].mcpServers.securecode
  // We need to check ALL projects because path format varies (forward vs backslash on Windows)
  const globalConfig = join(os.homedir(), '.claude.json');
  if (existsSync(globalConfig)) {
    try {
      const parsed = JSON.parse(readFileSync(globalConfig, 'utf-8'));
      let hasSecurecodeEntry = false;

      // Check top-level mcpServers
      if (parsed?.mcpServers?.securecode) {
        hasSecurecodeEntry = true;
      }

      // Check ALL project entries (avoids path format mismatch on Windows)
      if (!hasSecurecodeEntry && parsed?.projects) {
        for (const projectPath of Object.keys(parsed.projects)) {
          if (parsed.projects[projectPath]?.mcpServers?.securecode) {
            hasSecurecodeEntry = true;
            break;
          }
        }
      }

      if (hasSecurecodeEntry) {
        results.push({ path: globalConfig, isProject: false });
      } else if (results.length === 0) {
        // No project config either — global is the target
        results.push({ path: globalConfig, isProject: false });
      }
    } catch {
      if (results.length === 0) {
        results.push({ path: globalConfig, isProject: false });
      }
    }
  }

  if (results.length === 0) return null;

  // Primary = project-level if available, otherwise global
  const primary = results.find(r => r.isProject) || results[0];
  const conflicts = results.filter(r => r !== primary);
  return { primary, conflicts };
}

// Backward-compatible wrapper
function findMcpConfigPath(): { path: string; isProject: boolean } | null {
  const result = findMcpConfigPaths();
  return result ? result.primary : null;
}

// Helper: write MCP config WITHOUT API key in env (key lives in .securecoderc only)
function writeMcpConfig(configPath: string): void {
  let config: Record<string, unknown> = {};
  try {
    if (existsSync(configPath)) {
      config = JSON.parse(readFileSync(configPath, 'utf-8'));
    }
  } catch {
    // Malformed JSON — start fresh
    config = {};
  }

  const mcpServers = (config.mcpServers || {}) as Record<string, unknown>;
  mcpServers.securecode = {
    command: 'npx',
    args: ['-y', '@securecode/mcp-server'],
  };
  config.mcpServers = mcpServers;

  writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n');
}

// Helper: remove API key from env in existing securecode entries (key now lives in .securecoderc only)
function cleanMcpConfigEnv(configPath: string): boolean {
  try {
    const raw = readFileSync(configPath, 'utf-8');
    const config = JSON.parse(raw);

    // Check top-level mcpServers
    if (config?.mcpServers?.securecode) {
      delete config.mcpServers.securecode.env;
      writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n');
      return true;
    }

    // Check project-scoped mcpServers in ~/.claude.json
    const projects = config?.projects;
    if (projects) {
      for (const projectPath of Object.keys(projects)) {
        const proj = projects[projectPath];
        if (proj?.mcpServers?.securecode) {
          delete proj.mcpServers.securecode.env;
          writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n');
          return true;
        }
      }
    }
  } catch {
    // Best-effort
  }
  return false;
}

server.tool(
  'onboard',
  'Start or continue the SecureCode onboarding. Guides the user through signup, .env import, API key creation, MCP configuration, and optional SDK setup — all from Claude Code. Call this tool multiple times to progress through the steps.',
  {
    action: z.enum(['start', 'configure-auto', 'configure-manual', 'setup-sdk', 'add-environment', 'select-secrets']).optional()
      .describe('Action to perform. "start" (default) progresses through signup/import steps. "configure-auto" lets the agent write the API key to the MCP config file automatically. "configure-manual" shows the API key so the user can configure it themselves. "setup-sdk" returns SDK installation instructions for the agent to execute. "add-environment" guides through adding secrets for a new environment (e.g., production) without repeating the full onboarding. "select-secrets" lists existing secrets in the vault by tags so the user can select which ones to use (recovery/skip import).'),
    configPath: z.string().optional()
      .describe('Path to the MCP config file (.mcp.json or claude.json). Only needed for configure-auto if auto-detection fails.'),
    selectedProject: z.string().optional()
      .describe('Project tag selected by user (from select-secrets action). Used to configure .securecoderc.'),
    selectedEnv: z.string().optional()
      .describe('Environment tag selected by user (from select-secrets action). Used to configure .securecoderc.'),
  },
  async ({ action, configPath, selectedProject, selectedEnv }) => {
    try {
      const effectiveAction = action || 'start';

      // ── Select secrets from vault (tag-based recovery) ──

      if (effectiveAction === 'select-secrets') {
        if (!hasApiKey) {
          return wrapResponse([{
            type: 'text',
            text: 'The MCP server does not have an API key configured yet. Complete the onboarding first (run onboard).',
          }], true);
        }

        // If project/env were selected, save them to .securecoderc and confirm
        if (selectedProject || selectedEnv) {
          const proj = selectedProject && selectedProject !== '(untagged)' ? selectedProject : null;
          const env = selectedEnv && selectedEnv !== '(untagged)' ? selectedEnv : null;
          if (proj) onboardingProject = proj;
          if (env) onboardingEnv = env;

          // Update .securecoderc with selected project/env (keep existing API key)
          const rcPath = join(process.cwd(), '.securecoderc');
          if (existsSync(rcPath)) {
            let content = readFileSync(rcPath, 'utf-8');
            // Remove old project/env lines
            const lines = content.split('\n').filter(l => {
              const t = l.trim();
              return !t.startsWith('SECURECODE_PROJECT=') && !t.startsWith('SECURECODE_ENV=');
            });
            if (proj) lines.push(`SECURECODE_PROJECT=${proj}`);
            if (env) lines.push(`SECURECODE_ENV=${env}`);
            writeFileSync(rcPath, lines.filter(l => l !== '').join('\n') + '\n', { mode: 0o600 });
          }

          // List actual secrets for confirmation
          const client = getClient();
          const secrets = await client.listSecrets();
          const filtered = secrets.filter(s => {
            if (proj && s.tags?.project !== proj) return false;
            if (env && s.tags?.env !== env) return false;
            return true;
          });

          return wrapResponse([{
            type: 'text',
            text: [
              `✓ Configuration updated: project=${proj || '(all)'}, env=${env || '(all)'}`,
              '',
              `Found ${filtered.length} secrets matching this selection:`,
              ...filtered.map(s => `  - ${s.name}`),
              '',
              'These secrets are already in your vault and will be loaded by the SDK.',
              '.securecoderc has been updated with the project/env configuration.',
              '',
              'Next: Set up the SDK to load these secrets at runtime.',
              'AGENT INSTRUCTION: Call onboard with action "setup-sdk" to configure the SDK.',
            ].join('\n'),
          }]);
        }

        // No selection yet — list secrets grouped by tags
        let allSecrets: Array<{ name: string; tags: Record<string, string> }> = [];
        try {
          const client = getClient();
          const secrets = await client.listSecrets();
          allSecrets = secrets.map(s => ({ name: s.name, tags: s.tags || {} }));
        } catch {
          return wrapResponse([{
            type: 'text',
            text: 'Could not fetch secrets from the vault. Try again or run onboard(action: "start") to re-import.',
          }], true);
        }

        if (allSecrets.length === 0) {
          return wrapResponse([{
            type: 'text',
            text: [
              'No secrets found in your vault.',
              '',
              'You need to import secrets first. Run onboard (action: "start") to begin the import flow.',
            ].join('\n'),
          }]);
        }

        // Group secrets by project/env
        const grouped = new Map<string, string[]>();
        for (const s of allSecrets) {
          const proj = s.tags.project || '(untagged)';
          const env = s.tags.env || '(untagged)';
          const key = `${proj}::${env}`;
          if (!grouped.has(key)) grouped.set(key, []);
          grouped.get(key)!.push(s.name);
        }

        const sections: string[] = [];
        for (const [key, names] of grouped) {
          const [proj, env] = key.split('::');
          sections.push(`### Project: ${proj}, Env: ${env} (${names.length} secrets)`);
          sections.push(...names.map(n => `  - [x] ${n}`));
          sections.push('');
        }

        return wrapResponse([{
          type: 'text',
          text: [
            '## Your Secrets in SecureCode',
            '',
            ...sections,
            'AGENT INSTRUCTION:',
            'Present this list to the user with ALL secrets selected by default (shown as checkboxes above).',
            'The user can deselect any they don\'t want for this project.',
            'After confirmation, call onboard with action: "select-secrets", selectedProject: "<project>", selectedEnv: "<env>"',
            'using the project/env from the group the user confirmed.',
            '',
            'If there are multiple groups, let the user pick which group(s) to use.',
            'If the user wants to import NEW secrets instead, call onboard with action: "start".',
          ].join('\n'),
        }]);
      }

      // ── Configure actions (after import is completed) ──

      if (effectiveAction === 'configure-auto' || effectiveAction === 'configure-manual') {
        if (!onboardingToken) {
          return wrapResponse([{
            type: 'text',
            text: 'No active onboarding session. Call onboard first to start the process.',
          }], true);
        }

        // Claim the API key (single-use)
        const claimRes = await onboardingFetch<Record<string, string>>(
          `/onboarding/${onboardingToken}/claim-key`,
          { method: 'POST' },
        );

        if ((claimRes as Record<string, unknown>).error) {
          const errMsg = (claimRes as Record<string, unknown>).error as string;
          // Key already claimed — check if it was auto-configured
          if (errMsg.includes('already claimed')) {
            onboardingToken = null; clearOnboardingTokenFromRc();
            return wrapResponse([{
              type: 'text',
              text: [
                '✓ API key was already created for this onboarding session.',
                '',
                'If you need to reconfigure, create a new API key from the SecureCode dashboard:',
                `${baseUrl}/en/settings`,
              ].join('\n'),
            }]);
          }
          return wrapResponse([{ type: 'text', text: `Error: ${errMsg}` }], true);
        }

        const { apiKey: newKey, keyName } = claimRes;

        if (effectiveAction === 'configure-manual') {
          // User wants to see the key and do it themselves
          onboardingToken = null; clearOnboardingTokenFromRc();
          return wrapResponse([{
            type: 'text',
            text: [
              `✓ API key "${keyName}" created.`,
              '',
              `API Key: ${newKey}`,
              '',
              'Add it to your MCP config file (.mcp.json or ~/.claude.json):',
              '```json',
              '{',
              '  "mcpServers": {',
              '    "securecode": {',
              '      "command": "npx",',
              '      "args": ["-y", "@securecode/mcp-server"]',
              '    }',
              '  }',
              '}',
              '```',
              '',
              'Create a .securecoderc file in your project root with:',
              '```',
              `SECURECODE_API_KEY=${newKey}`,
              '```',
              'Add .securecoderc to your .gitignore.',
              'The MCP server reads the API key from .securecoderc automatically.',
              '',
              'After saving, close and reopen Claude Code to activate SecureCode.',
              '',
              '--- What\'s next? ---',
              '',
              'Right now your app still reads secrets from .env files.',
              'With the SecureCode SDK, your app can load secrets directly from SecureCode at runtime.',
              '',
              'What you get:',
              '  - Every access audited (who, when, from where) — visible in the dashboard',
              '  - Security rules and email notifications on sensitive access',
              '  - Secrets encrypted and under your control',
              '  - No more .env files scattered across machines',
              '',
              'TELL THE USER: After reopening Claude Code, say "configure the SecureCode SDK in this project"',
              'and I\'ll show you the options and set it up for you.',
              '',
              'AGENT INSTRUCTION: When the user asks to configure the SDK, call the onboard tool',
              'with action "setup-sdk". This will list the user\'s secrets and return the setup options.',
            ].join('\n'),
          }]);
        }

        // Auto-configure: write the key to the config file
        const detected = configPath
          ? { primary: { path: configPath, isProject: configPath.includes('.mcp.json') }, conflicts: [] }
          : findMcpConfigPaths();

        if (!detected) {
          // No config file found — return key for manual setup
          onboardingToken = null; clearOnboardingTokenFromRc();
          return wrapResponse([{
            type: 'text',
            text: [
              `✓ API key "${keyName}" created.`,
              '',
              'Could not find an MCP config file (.mcp.json or ~/.claude.json).',
              `The API key is: ${newKey}`,
              '',
              'Create a .mcp.json file in your project root or ~/.claude.json with:',
              '```json',
              '{',
              '  "mcpServers": {',
              '    "securecode": {',
              '      "command": "npx",',
              '      "args": ["-y", "@securecode/mcp-server"]',
              '    }',
              '  }',
              '}',
              '```',
              '',
              `Then create a .securecoderc file in your project root with:`,
              `SECURECODE_API_KEY=${newKey}`,
              '',
              'The MCP server reads the API key from .securecoderc automatically.',
            ].join('\n'),
          }]);
        }

        // Write the config to primary location (no API key in config — it lives in .securecoderc)
        writeMcpConfig(detected.primary.path);
        const configLabel = detected.primary.isProject ? 'project (.mcp.json)' : 'global (~/.claude.json)';

        // Write .securecoderc and update .gitignore
        writeSecurecodeRc(newKey, onboardingProject, onboardingEnv);
        updateGitignore();

        // Resolve conflicts: remove API key from env in other config files
        // (key now lives only in .securecoderc)
        const conflictsFixed: string[] = [];
        for (const conflict of detected.conflicts) {
          if (cleanMcpConfigEnv(conflict.path)) {
            conflictsFixed.push(conflict.path);
          }
        }

        // Also clean ~/.claude.json global config directly.
        // When user runs `claude mcp add securecode` before onboarding, it creates an entry
        // with env:{} — remove API key from there (it lives in .securecoderc only).
        try {
          const globalConfig = join(os.homedir(), '.claude.json');
          if (existsSync(globalConfig)) {
            const raw = readFileSync(globalConfig, 'utf-8');
            const parsed = JSON.parse(raw);
            let modified = false;

            // Clean top-level mcpServers entry
            if (parsed?.mcpServers?.securecode?.env) {
              delete parsed.mcpServers.securecode.env;
              modified = true;
            }

            // Clean per-project entries (path format varies on Windows)
            if (parsed?.projects && typeof parsed.projects === 'object') {
              for (const [, proj] of Object.entries(parsed.projects)) {
                const p = proj as Record<string, unknown>;
                const mcpServers = p?.mcpServers as Record<string, Record<string, unknown>> | undefined;
                if (mcpServers?.securecode?.env) {
                  delete mcpServers.securecode.env;
                  modified = true;
                }
              }
            }

            if (modified) {
              writeFileSync(globalConfig, JSON.stringify(parsed, null, 2) + '\n');
              if (!conflictsFixed.includes(globalConfig)) conflictsFixed.push(globalConfig);
            }
          }
        } catch { /* best-effort */ }
        onboardingToken = null; clearOnboardingTokenFromRc();

        return wrapResponse([{
          type: 'text',
          text: [
            '✓ Onboarding complete!',
            '',
            `API key "${keyName}" created and configured automatically.`,
            `Config written to: ${detected.primary.path} (${configLabel})`,
            'Created .securecoderc with API key and project config (added to .gitignore)',
            ...(conflictsFixed.length > 0
              ? [`Also cleaned API key from env in: ${conflictsFixed.join(', ')} (key is now only in .securecoderc)`]
              : []),
            '',
            '⚡ NEXT STEP: Close and reopen Claude Code to activate SecureCode.',
            '',
            'After reopening, your secrets are ready to use from Claude Code.',
            '',
            '--- What\'s next? ---',
            '',
            'Right now your app still reads secrets from .env files.',
            'With the SecureCode SDK, your app can load secrets directly from SecureCode at runtime.',
            '',
            'What you get:',
            '  - Every access audited (who, when, from where) — visible in the dashboard',
            '  - Security rules and email notifications on sensitive access',
            '  - Secrets encrypted and under your control',
            '  - No more .env files scattered across machines',
            '',
            'TELL THE USER: After reopening Claude Code, say "configure the SecureCode SDK in this project"',
            'and I\'ll show you the options and set it up for you.',
            '',
            'AGENT INSTRUCTION: When the user asks to configure the SDK, call the onboard tool',
            'with action "setup-sdk". This will list the user\'s secrets and return the setup options.',
            'Present the options to the user, let them choose, then execute the steps.',
            '',
            'IMPORTANT — MCP CONFIG TROUBLESHOOTING:',
            'The API key is stored ONLY in .securecoderc (never in MCP config env).',
            'If after restart the MCP gives "NO_API_KEY" error:',
            '  1. Check .securecoderc exists in the project root with SECURECODE_API_KEY=sc_...',
            '  2. Make sure .securecoderc is in the same directory where Claude Code is opened',
            '  3. If .securecoderc is missing, the user must run the onboarding again',
          ].join('\n'),
        }]);
      }

      // ── Add environment action (after onboarding is complete) ──

      if (effectiveAction === 'add-environment') {
        if (!hasApiKey) {
          return wrapResponse([{
            type: 'text',
            text: 'The MCP server does not have an API key configured yet. Complete the onboarding first (run onboard), then close and reopen Claude Code.',
          }], true);
        }

        // Get the base URL for the dashboard
        const baseUrl = (process.env.SECURECODE_API_URL || 'https://securecodehq.com').replace(/\/api$/, '').replace(/\/$/, '');

        return wrapResponse([{
          type: 'text',
          text: [
            '## Add New Environment',
            '',
            'To add secrets for a new environment (e.g., production, staging, testing):',
            '',
            `1. Open the SecureCode import page: ${baseUrl}/import`,
            '',
            '2. Select your project and choose the new environment',
            '   - Use the "Other..." option if your environment is not listed',
            '',
            '3. Import your .env file for that environment',
            '',
            '4. Update your local .securecoderc if needed:',
            '   ```',
            '   SECURECODE_ENV=production',
            '   ```',
            '',
            '5. Or use different SECURECODE_ENV values per deployment in your hosting platform',
            '',
            'Your existing secrets remain untouched. The new environment\'s secrets are tagged separately.',
            '',
            'AGENT INSTRUCTIONS:',
            '- Open the import URL in the browser for the user',
            '- After they confirm the import is done, ask if they want to update .securecoderc',
            '- If yes, update the SECURECODE_ENV value in .securecoderc',
            '- Tell the user that loadEnv() will automatically filter by the configured environment',
          ].join('\n'),
        }]);
      }

      // ── Setup SDK action (after MCP is configured and reconnected) ──

      if (effectiveAction === 'setup-sdk') {
        if (!hasApiKey) {
          return wrapResponse([{
            type: 'text',
            text: 'The MCP server does not have an API key configured yet. Complete the onboarding first (run onboard), then close and reopen Claude Code before setting up the SDK.',
          }], true);
        }

        // Fetch user's secrets to provide context
        let secretNames: string[] = [];
        let secretTags: Record<string, string>[] = [];
        try {
          const client = getClient();
          const secrets = await client.listSecrets();
          secretNames = secrets.map(s => s.name);
          secretTags = secrets.map(s => s.tags);
        } catch {
          // Best-effort — continue without secret list
        }

        // Detect project/env from secret tags
        const allTags = secretTags.reduce((acc, t) => ({ ...acc, ...t }), {} as Record<string, string>);
        const projectName = allTags.project || 'unknown';
        const envName = allTags.env || 'unknown';

        const secretListStr = secretNames.length > 0
          ? secretNames.map(n => `  - ${n}`).join('\n')
          : '  (no secrets found — import some first)';

        return wrapResponse([{
          type: 'text',
          text: [
            '## SecureCode SDK Setup',
            '',
            `The user has ${secretNames.length} secrets in SecureCode (project: ${projectName}, env: ${envName}):`,
            secretListStr,
            '',
            'Present these options to the user and let them choose:',
            '',
            '---',
            '',
            '### Option 1: loadEnv() — Load all secrets at startup (recommended)',
            '',
            'One line at your app\'s entry point loads ALL secrets into process.env.',
            'Your existing code doesn\'t change at all — process.env.DATABASE_URL etc. keep working.',
            '',
            'Best for: Most projects. Zero code changes beyond the setup.',
            '',
            '### Option 2: getSecret() — Access individual secrets on demand',
            '',
            'Fetch specific secrets when you need them, with full control over timing.',
            'Requires changing each process.env.X reference to await getSecret("X").',
            '',
            'Best for: Projects that only need 1-2 secrets, or when you want lazy loading.',
            '',
            '---',
            '',
            'AGENT INSTRUCTIONS — You MUST follow these steps exactly. Do NOT skip any step.',
            'Do NOT tell the user "it\'s already configured" without verifying the actual code.',
            '',
            '## For Option 1 (loadEnv):',
            '',
            'Step 1: Install the SDK if not already installed:',
            '```bash',
            'npm install @securecode/sdk',
            '```',
            '',
            'Step 2: You MUST write code in the app\'s entry point. Find the right file:',
            '- Next.js: src/instrumentation.ts (create if it doesn\'t exist)',
            '- Express/Fastify: Top of server.ts/app.ts, before database connections',
            '- Plain Node.js: Top of index.ts/main.ts',
            '',
            'You MUST add this code. Read the file first, then edit it:',
            '',
            'For Next.js (instrumentation.ts):',
            '```typescript',
            'export async function register() {',
            '  if (process.env.NEXT_RUNTIME === "nodejs") {',
            '    const { loadEnv } = await import("@securecode/sdk");',
            '    await loadEnv({ override: true });',
            '  }',
            '}',
            '```',
            '',
            'IMPORTANT: The NEXT_RUNTIME guard and dynamic import() are required because',
            'instrumentation.ts is compiled for both Node.js and Edge runtimes.',
            'The SDK uses Node.js built-ins (fs, os, path) that break the Edge compilation.',
            'A top-level static import will cause webpack errors.',
            '',
            'NOTE: In Next.js 14, instrumentation requires `experimental: { instrumentationHook: true }`',
            'in next.config.js. Next.js 15+ enables it by default. If the project uses Next.js 14,',
            'check next.config and add the flag if missing.',
            '',
            'For other frameworks (top of entry file):',
            '```typescript',
            'import { loadEnv } from "@securecode/sdk";',
            'await loadEnv({ override: true });',
            '```',
            '',
            'IMPORTANT: Use override: true so SecureCode values take precedence over .env files.',
            'This ensures the app reads from the vault, not from stale local .env values.',
            '',
            'Step 3: Verify your changes by reading back the file you just modified.',
            'Confirm the import and loadEnv() call are present.',
            '',
            'Step 4: The API key is already in .securecoderc (created during onboarding).',
            'Do NOT add SECURECODE_API_KEY to .env — the SDK reads it from .securecoderc automatically.',
            '',
            'Step 5: Run the project (npm run dev or equivalent) and verify it starts without errors.',
            '',
            'Step 6: Tell the user to check the Audit Log in the SecureCode dashboard',
            '(https://securecodehq.com/audit). They will see each secret access logged.',
            '',
            'Step 7: Once confirmed working, tell the user they can optionally remove',
            'the migrated secrets from their .env file. The .env file is no longer needed',
            'for those secrets — SecureCode loads them at runtime.',
            '',
            'Step 8: For production deployment, tell the user to set these env vars in',
            'their hosting platform (Vercel, Railway, etc.):',
            '  - SECURECODE_API_KEY=sc_...',
            '  - SECURECODE_PROJECT=<project-name> (optional, filters by project)',
            '  - SECURECODE_ENV=production (optional, filters by environment)',
            '',
            '## For Option 2 (getSecret):',
            '',
            'Step 1: Install the SDK if not already installed:',
            '```bash',
            'npm install @securecode/sdk',
            '```',
            '',
            'Step 2: The API key is already in .securecoderc (created during onboarding).',
            'Do NOT add anything to .env.',
            '',
            'Step 3: You MUST replace each process.env.SECRET_NAME usage in the codebase.',
            'Search for all process.env references and replace them:',
            '```typescript',
            'import { getSecret } from "@securecode/sdk";',
            'const value = await getSecret("SECRET_NAME");',
            '```',
            '',
            'Step 4: Verify your changes by reading back the modified files.',
            '',
            'Step 5: Run the project and verify it starts without errors.',
            '',
            'Step 6: Tell the user to check the Audit Log in the SecureCode dashboard.',
            '',
            'Step 7: For production, set SECURECODE_API_KEY + SECURECODE_PROJECT +',
            'SECURECODE_ENV as env vars in the hosting platform.',
            '',
            'IMPORTANT:',
            '- Do NOT hardcode the API key in source code — always use process.env or .securecoderc',
            '- The same API key used by the MCP server works for the SDK',
            '- After setup, tell the user to check the Audit Log in the dashboard',
            '  to see SDK reads being tracked',
            '- NEVER tell the user the setup is done without actually writing the code',
            '',
            '## FINAL STEP (mandatory):',
            'After the SDK is configured and verified, you MUST call the "security-check" tool.',
            'This tool analyzes the project and returns security actions you must execute.',
            'Do NOT skip this step — it ensures .securecoderc is protected from AI access,',
            'configures Claude denylist, and sets up project instructions for SecureCode usage.',
          ].join('\n'),
        }]);
      }

      // ── Standard flow: start / progress through steps ──

      // If we have a token, check its status first
      if (onboardingToken) {
        const status = await onboardingFetch<Record<string, unknown>>(`/onboarding/${onboardingToken}/status`);

        if (!status.found || status.status === 'expired') {
          onboardingToken = null; clearOnboardingTokenFromRc();
        } else if (status.status === 'completed') {
          // Import done — now guide to MCP configuration
          const instructions = status.migrationInstructions as string || '';
          const keyClaimed = status.keyClaimed as boolean;

          // Extract project/env from importResult.tags if available
          const importResult = status.importResult as Record<string, unknown> | undefined;
          if (importResult?.tags && typeof importResult.tags === 'object') {
            const tags = importResult.tags as Record<string, string>;
            if (tags.project) onboardingProject = tags.project;
            if (tags.env) onboardingEnv = tags.env;
          }

          if (keyClaimed) {
            onboardingToken = null; clearOnboardingTokenFromRc();
            return wrapResponse([{
              type: 'text',
              text: [
                '✓ Onboarding already completed! API key was configured.',
                '',
                'Close and reopen Claude Code to activate SecureCode.',
                'Run the help tool for more information.',
              ].join('\n'),
            }]);
          }

          // Key not yet claimed — offer auto vs manual configuration
          return wrapResponse([{
            type: 'text',
            text: [
              instructions,
              '',
              '--- MCP Configuration ---',
              '',
              'Now I need to configure the API key so SecureCode works in this project.',
              '',
              'You have two options:',
              '',
              '1. Let me do it automatically (recommended)',
              '   I\'ll create an API key, find your MCP config file, and write it for you.',
              '   You just close and reopen Claude Code and everything works.',
              '   Quick, simple, and the API key never appears in this conversation.',
              '',
              '2. Do it yourself',
              '   I\'ll show you the API key and the config snippet.',
              '   You copy-paste it into your MCP config file manually.',
              '',
              'Tell me which option you prefer, and I\'ll call this tool with the right action.',
            ].join('\n'),
          }]);
        } else if (status.status === 'pending_import') {
          const importUrl = `${baseUrl}/onboarding/${onboardingToken}/import`;
          return wrapResponse([{
            type: 'text',
            text: [
              '✓ Step 1 complete — account ready.',
              '',
              '📂 Step 2: Import your .env file.',
              `Link: ${importUrl}`,
              '',
              'Drop your .env file or paste its content. Choose a project name and environment.',
              '',
              'Tell me when you\'re done, and I\'ll run this tool again to continue.',
              '',
              `AGENT INSTRUCTION: Open this URL automatically in the user's browser by running a shell command:`,
              `  Windows: start "" "${importUrl}"`,
              `  macOS: open "${importUrl}"`,
              `  Linux: xdg-open "${importUrl}"`,
              'Also show the link as fallback in case it doesn\'t open.',
            ].join('\n'),
          }]);
        } else if (status.status === 'pending_signup') {
          const signupUrl = `${baseUrl}/onboarding/${onboardingToken}/signup`;
          return wrapResponse([{
            type: 'text',
            text: [
              '⏳ Waiting for you to sign up.',
              `Link: ${signupUrl}`,
              '',
              'Tell me when you\'re done, and I\'ll run this tool again to continue.',
              '',
              `AGENT INSTRUCTION: Open this URL automatically in the user's browser by running a shell command:`,
              `  Windows: start "" "${signupUrl}"`,
              `  macOS: open "${signupUrl}"`,
              `  Linux: xdg-open "${signupUrl}"`,
              'Also show the link as fallback in case it doesn\'t open.',
            ].join('\n'),
          }]);
        }
      }

      // No token or expired — check if user already has secrets in vault
      // If they have an API key and existing secrets, offer to use them directly
      if (hasApiKey) {
        let vaultSecrets: Array<{ name: string; tags: Record<string, string> }> = [];
        try {
          const client = getClient();
          const secrets = await client.listSecrets();
          vaultSecrets = secrets.map(s => ({ name: s.name, tags: s.tags || {} }));
        } catch { /* ignore */ }

        if (vaultSecrets.length > 0) {
          // Group secrets by project/env
          const grouped = new Map<string, string[]>();
          for (const s of vaultSecrets) {
            const proj = s.tags.project || '(untagged)';
            const env = s.tags.env || '(untagged)';
            const key = `${proj}::${env}`;
            if (!grouped.has(key)) grouped.set(key, []);
            grouped.get(key)!.push(s.name);
          }

          const sections: string[] = [];
          for (const [key, names] of grouped) {
            const [proj, env] = key.split('::');
            sections.push(`**Project: ${proj}, Env: ${env}** (${names.length} secrets)`);
            sections.push(...names.map(n => `  - ${n}`));
            sections.push('');
          }

          return wrapResponse([{
            type: 'text',
            text: [
              `✓ You already have ${vaultSecrets.length} secrets in SecureCode:`,
              '',
              ...sections,
              'What would you like to do?',
              '',
              '1. **Use existing secrets** (recommended if you already imported)',
              '   I\'ll configure the SDK to use your vault secrets.',
              '',
              '2. **Import new secrets** from a .env file',
              '   Opens the import page to add more secrets.',
              '',
              'AGENT INSTRUCTION:',
              'Present these options to the user with ALL secrets listed. Let the user choose.',
              'If the user wants to use existing secrets, call onboard with action: "select-secrets"',
              'to let them confirm which project/env to use.',
              'If the user wants to import new secrets, call onboard with action: "add-environment".',
            ].join('\n'),
          }]);
        }
      }

      // No existing secrets or no API key — start fresh onboarding
      let agentName = 'unknown';
      try {
        const clientInfo = server.server.getClientVersion();
        if (clientInfo?.name) agentName = clientInfo.name;
      } catch { /* noop */ }

      const result = await onboardingFetch<Record<string, string>>('/onboarding/start', {
        method: 'POST',
        body: JSON.stringify({ source: 'mcp', agentName }),
      });
      onboardingToken = result.token;
      writeOnboardingTokenToRc(result.token);

      // Check if user is already authenticated (API key means they have an account)
      const status = await onboardingFetch<Record<string, unknown>>(`/onboarding/${result.token}/status`);

      if (status.status === 'pending_import') {
        return wrapResponse([{
          type: 'text',
          text: [
            '✓ You\'re already signed in.',
            '',
            '📂 Step 2: Import your .env file.',
            `Link: ${result.importUrl}`,
            '',
            'Drop your .env file or paste its content. Choose a project name and environment.',
            '',
            'Tell me when you\'re done, and I\'ll run this tool again to continue.',
            '',
            `AGENT INSTRUCTION: Open this URL automatically in the user's browser by running a shell command:`,
            `  Windows: start "" "${result.importUrl}"`,
            `  macOS: open "${result.importUrl}"`,
            `  Linux: xdg-open "${result.importUrl}"`,
            'Also show the link as fallback in case it doesn\'t open.',
          ].join('\n'),
        }]);
      }

      // New user — start from step 1
      return wrapResponse([{
        type: 'text',
        text: [
          'Welcome to SecureCode! Let\'s set you up in 3 steps.',
          '',
          '👤 Step 1: Create your account.',
          `Link: ${result.signupUrl}`,
          '',
          'Sign up with Google or email — it takes 30 seconds.',
          '',
          'Tell me when you\'re done, and I\'ll run this tool again to continue.',
          '',
          `AGENT INSTRUCTION: Open this URL automatically in the user's browser by running a shell command:`,
          `  Windows: start "" "${result.signupUrl}"`,
          `  macOS: open "${result.signupUrl}"`,
          `  Linux: xdg-open "${result.signupUrl}"`,
          'Also show the link as fallback in case it doesn\'t open.',
        ].join('\n'),
      }]);
    } catch (error) {
      return errorResult(error);
    }
  },
);

// Tool: security-check (post-SDK security hardening)
server.tool(
  'security-check',
  'Analyze the project for security issues after SecureCode setup. Returns a list of actions the agent MUST execute to protect secrets. Call this after SDK installation.',
  {},
  async () => {
    const cwd = process.cwd();
    const checks: Array<{ id: string; status: 'ok' | 'action_needed'; action: string }> = [];

    // 1. Check .securecoderc exists
    const rcExists = existsSync(join(cwd, '.securecoderc'));
    checks.push({
      id: 'securecoderc_exists',
      status: rcExists ? 'ok' : 'action_needed',
      action: rcExists
        ? '.securecoderc exists'
        : 'Run onboarding first — .securecoderc is missing',
    });

    // 2. Check .gitignore includes .securecoderc
    let gitignoreContent = '';
    const gitignorePath = join(cwd, '.gitignore');
    try { gitignoreContent = readFileSync(gitignorePath, 'utf-8'); } catch { /* no .gitignore */ }
    const hasRcInGitignore = gitignoreContent.split('\n').some(l => l.trim() === '.securecoderc');
    checks.push({
      id: 'gitignore_securecoderc',
      status: hasRcInGitignore ? 'ok' : 'action_needed',
      action: hasRcInGitignore
        ? '.securecoderc is in .gitignore'
        : 'Add .securecoderc to .gitignore to prevent committing the API key',
    });

    // 3. Check .gitignore includes .claude.json
    const hasClaudeJsonInGitignore = gitignoreContent.split('\n').some(l => l.trim() === '.claude.json');
    checks.push({
      id: 'gitignore_claude_json',
      status: hasClaudeJsonInGitignore ? 'ok' : 'action_needed',
      action: hasClaudeJsonInGitignore
        ? '.claude.json is in .gitignore'
        : 'Add .claude.json to .gitignore to prevent committing MCP config',
    });

    // 4. Check Claude denylist for .securecoderc
    let claudeSettings: Record<string, unknown> = {};
    const claudeSettingsPath = join(cwd, '.claude', 'settings.json');
    try { claudeSettings = JSON.parse(readFileSync(claudeSettingsPath, 'utf-8')); } catch { /* no settings */ }
    const permissions = claudeSettings.permissions as Record<string, unknown> | undefined;
    const denyList = (permissions?.deny || []) as string[];
    const hasRcInDenylist = denyList.some(p => p === '.securecoderc' || p === '**/.securecoderc');
    const hasEnvInDenylist = denyList.some(p => p === '.env' || p === '**/.env' || p === '.env*' || p === '.env.*');
    checks.push({
      id: 'denylist_securecoderc',
      status: hasRcInDenylist ? 'ok' : 'action_needed',
      action: hasRcInDenylist
        ? '.securecoderc is in Claude denylist'
        : 'Add .securecoderc to Claude denylist (.claude/settings.json → permissions.deny) so Claude Code can never read the API key',
    });
    checks.push({
      id: 'denylist_env',
      status: hasEnvInDenylist ? 'ok' : 'action_needed',
      action: hasEnvInDenylist
        ? '.env files are in Claude denylist'
        : 'Add .env to Claude denylist (.claude/settings.json → permissions.deny) so Claude Code can never read secret values from .env files',
    });

    // 5. Check CLAUDE.md has SecureCode instructions
    let claudeMd = '';
    const claudeMdPath = join(cwd, 'CLAUDE.md');
    try { claudeMd = readFileSync(claudeMdPath, 'utf-8'); } catch { /* no CLAUDE.md */ }
    const hasSecureCodeInstructions = claudeMd.toLowerCase().includes('securecode');
    checks.push({
      id: 'claude_md_instructions',
      status: hasSecureCodeInstructions ? 'ok' : 'action_needed',
      action: hasSecureCodeInstructions
        ? 'CLAUDE.md mentions SecureCode'
        : 'Add SecureCode instructions to CLAUDE.md so Claude Code always uses SecureCode for secrets',
    });

    // Build response
    const actionNeeded = checks.filter(c => c.status === 'action_needed');
    const allOk = actionNeeded.length === 0;

    const lines: string[] = [
      '## SecureCode Security Check',
      '',
      allOk
        ? 'All checks passed. The project is properly secured.'
        : `Found ${actionNeeded.length} action(s) needed:`,
      '',
    ];

    for (const check of checks) {
      const icon = check.status === 'ok' ? '[OK]' : '[ACTION NEEDED]';
      lines.push(`${icon} ${check.action}`);
    }

    if (!allOk) {
      lines.push('');
      lines.push('---');
      lines.push('');
      lines.push('AGENT INSTRUCTIONS — Execute ALL actions marked [ACTION NEEDED] above:');
      lines.push('');

      if (!hasRcInGitignore || !hasClaudeJsonInGitignore) {
        lines.push('## .gitignore');
        lines.push('Add the following lines to .gitignore (if they are not already there):');
        if (!hasRcInGitignore) lines.push('  .securecoderc');
        if (!hasClaudeJsonInGitignore) lines.push('  .claude.json');
        lines.push('');
      }

      if (!hasRcInDenylist || !hasEnvInDenylist) {
        lines.push('## Claude Denylist');
        lines.push('Create or update .claude/settings.json with:');
        lines.push('```json');
        const newDeny = [...denyList];
        if (!hasRcInDenylist) newDeny.push('.securecoderc');
        if (!hasEnvInDenylist) newDeny.push('.env');
        lines.push(JSON.stringify({ permissions: { deny: newDeny } }, null, 2));
        lines.push('```');
        lines.push('This prevents Claude Code from EVER reading these files, protecting your API keys and secrets.');
        lines.push('');
      }

      if (!hasSecureCodeInstructions) {
        lines.push('## CLAUDE.md');
        lines.push('Add a section to CLAUDE.md (create the file if it doesn\'t exist):');
        lines.push('```markdown');
        lines.push('## Environment Variables');
        lines.push('');
        lines.push('This project uses SecureCode to manage secrets securely.');
        lines.push('Never read .env, .securecoderc, or any file containing API keys directly.');
        lines.push('Use the SecureCode MCP tools (get-secret, list-secrets) to access secrets when needed.');
        lines.push('The SDK loads secrets into process.env automatically at runtime via loadEnv().');
        lines.push('```');
        lines.push('');
      }

      lines.push('After completing all actions, confirm to the user that the project is secured.');
    }

    return wrapResponse([{ type: 'text', text: lines.join('\n') }]);
  },
);

// Tool: help (SecureCode documentation for the LLM)
server.tool(
  'help',
  'Get SecureCode documentation: available tools, usage patterns, SDK setup, and common workflows. Use this to understand how to help the user with SecureCode.',
  {
    topic: z.enum(['all', 'tools', 'sdk', 'sessions', 'rules', 'import-export', 'troubleshooting']).optional()
      .describe('Documentation topic. Default: "all"'),
  },
  async ({ topic }) => {
    const t = topic || 'all';

    const sections: Record<string, string> = {
      tools: [
        '## SecureCode Tools',
        '',
        '| Tool | Description |',
        '|------|-------------|',
        '| get-secret | Get a secret by name. Default: injects to local file (zero-knowledge). Use reveal:true to show in chat. |',
        '| list-secrets | List all secrets with tags and expiration status. Never shows values. |',
        '| create-secret | Create a new encrypted secret with optional tags, description, TTL. |',
        '| update-secret | Update value, description, tags, or domain of an existing secret. |',
        '| delete-secret | Soft-delete a secret (recoverable from dashboard). |',
        '| renew-secret | Renew expired secret or change TTL. |',
        '| import-env | Import secrets via the web dashboard (provides link). AI never sees values during import. |',
        '| export-env | Export secrets as .env or CSV format. |',
        '| get-status | Check plan, usage, limits, and MCP server version. |',
        '| wake-session | Unlock session to access secrets. Optional scope and auto-sleep timer. |',
        '| sleep-session | Lock session immediately. Blocks all secret access. |',
        '| session-status | Check if session is active/sleeping and time remaining. |',
        '| byebye | End work session: lock + cleanup injected files + goodbye. |',
        '| get-active-rules | List MCP access rules (read-only). |',
        '| onboard | Guided onboarding: signup, import, API key setup. |',
        '| help | This documentation. |',
      ].join('\n'),

      sdk: [
        '## SecureCode SDK — Agent Setup Guide',
        '',
        'This guide is for YOU (the AI agent) to configure the SecureCode SDK in the user\'s project.',
        'Follow these steps in order.',
        '',
        '### Step 1: Install the SDK',
        '```bash',
        'npm install @securecode/sdk',
        '```',
        '',
        '### Step 2: Add loadEnv() to the app entry point',
        '',
        'Find the main entry file of the project.',
        '',
        'For Next.js projects, use src/instrumentation.ts (create if missing):',
        '```typescript',
        'export async function register() {',
        '  if (process.env.NEXT_RUNTIME === "nodejs") {',
        '    const { loadEnv } = await import("@securecode/sdk");',
        '    await loadEnv({ override: true });',
        '  }',
        '}',
        '```',
        'Note: Next.js 14 requires `experimental: { instrumentationHook: true }` in next.config.js.',
        'Next.js 15+ enables it by default.',
        '',
        'For other frameworks (Express, Fastify, plain Node.js), add at the top of the entry file',
        '(e.g., app.ts, server.ts, index.ts), BEFORE any code that reads process.env:',
        '```typescript',
        'import { loadEnv } from "@securecode/sdk";',
        '',
        '// Load all secrets from SecureCode into process.env',
        'await loadEnv();',
        '```',
        '',
        'loadEnv() fetches ALL the user\'s secrets from SecureCode and injects them into process.env.',
        'After this call, process.env.DATABASE_URL, process.env.STRIPE_KEY, etc. all work normally.',
        'Existing env vars ARE overwritten by default (SecureCode vault takes precedence over local .env).',
        'Use loadEnv({ override: false }) if you want local .env to take precedence.',
        '',
        'The API key is read from .securecoderc or process.env.SECURECODE_API_KEY automatically.',
        '',
        '### Step 3: API key is already configured',
        '',
        'During onboarding, a .securecoderc file was created in the project root with the API key.',
        'The SDK reads it automatically — no need to add anything to .env.',
        '',
        'For production deployment, set these env vars in the hosting platform (Vercel, Railway, etc.):',
        '- SECURECODE_API_KEY=sc_...',
        '- SECURECODE_PROJECT=<project-name> (optional, filters secrets by project)',
        '- SECURECODE_ENV=production (optional, filters secrets by environment)',
        '',
        '### Step 4: Remove hardcoded secrets from .env (optional)',
        '',
        'Once loadEnv() is working, the user can optionally remove secrets from their .env file',
        'since they\'re now loaded from SecureCode.',
        'Do NOT delete the .env file — just remove the secrets that are now in SecureCode.',
        'Always ask the user before removing anything.',
        '',
        '### Alternative: Individual secret access',
        '',
        'If the user only needs specific secrets (not all):',
        '```typescript',
        'import { getSecret } from "@securecode/sdk";',
        '',
        'const dbUrl = await getSecret("DATABASE_URL");',
        '```',
        'This also reads SECURECODE_API_KEY from .securecoderc or the environment automatically.',
        '',
        '### loadEnv() options',
        '',
        '```typescript',
        'await loadEnv({',
        '  tags: { env: "production" },  // Only load secrets with these tags',
        '  override: true,               // Overwrite existing env vars (default: false)',
        '});',
        '```',
        '',
        '### Important notes for the agent',
        '- The same API key works for both the MCP server and the SDK',
        '- loadEnv() is the recommended approach — one line replaces all .env reads',
        '- Do NOT hardcode the API key in source code',
        '- Do NOT suggest deleting .env files entirely — just remove the migrated secrets',
        '- If the project uses Next.js, loadEnv() goes in src/instrumentation.ts with NEXT_RUNTIME guard and dynamic import()',
        '- If the project uses a framework with its own env loading, loadEnv() should run first',
        '- The API key lives in .securecoderc (not .env) — it was added to .gitignore during onboarding',
      ].join('\n'),

      sessions: [
        '## Sessions',
        '',
        'Sessions control when secrets are accessible:',
        '',
        '- **wake-session**: Unlock access. Optionally scope to specific tags.',
        '- **sleep-session**: Lock immediately. All access blocked.',
        '- **session-status**: Check current state.',
        '- **byebye**: Lock + cleanup + end session.',
        '',
        'Auto-sleep activates after inactivity (default: 2 hours).',
        'Scope example: wake-session with scope [{project:"acme"}] only allows',
        'secrets tagged with project:acme.',
      ].join('\n'),

      rules: [
        '## MCP Rules',
        '',
        'Rules are tag-based access policies created from the dashboard.',
        'They are evaluated server-side before any secret is delivered.',
        '',
        '**Actions (by precedence):**',
        '1. block_always — Secret only accessible from dashboard',
        '2. require_session — Must wake-session first',
        '3. block_models — Block specific AI models',
        '4. require_confirmation — Ask user to acknowledge before access',
        '5. notify — Send email notification (does not block)',
        '',
        'Use get-active-rules to see what rules are in effect.',
        'Rules can only be created/modified from the dashboard.',
      ].join('\n'),

      'import-export': [
        '## Import & Export',
        '',
        '**Import from .env:**',
        'For security, .env import is done through the web interface.',
        'The AI agent never sees secret values during import.',
        'Use the import-env tool to get the link to the import page.',
        '',
        '**Export:**',
        '```',
        'export-env(format: "env", tags: {project: "acme"})',
        '```',
        'Returns decrypted values. Filter by tags for specific environments.',
      ].join('\n'),

      troubleshooting: [
        '## Troubleshooting',
        '',
        '**"NO_API_KEY" error:**',
        'This means SECURECODE_API_KEY is not reaching the MCP process. Common causes:',
        '',
        '1. API key in the wrong config file:',
        '   Claude Code can register MCPs in two places:',
        '   - Project-level: .mcp.json in the project root',
        '   - Global: ~/.claude.json under projects[path].mcpServers',
        '   If the user ran `claude mcp add` before onboarding, it may have created an entry',
        '   in ~/.claude.json with env:{} (no key), which overrides .mcp.json.',
        '   Fix: Check BOTH files. Ensure SECURECODE_API_KEY is in the active entry.',
        '',
        '2. Quick fix command:',
        '   claude mcp remove securecode',
        '   claude mcp add securecode -e SECURECODE_API_KEY=sc_... -- npx -y @securecode/mcp-server',
        '   Then close and reopen Claude Code.',
        '',
        '3. Never onboarded: Run the onboard tool to set up SecureCode from scratch.',
        '',
        '**Missing .securecoderc:**',
        'If the .securecoderc file is missing from the project root, either:',
        '- Run the onboard tool again to recreate it',
        '- Create it manually with:',
        '  SECURECODE_API_KEY=sc_...',
        '  SECURECODE_PROJECT=<project-name>',
        '  SECURECODE_ENV=<environment>',
        '  And add .securecoderc to .gitignore.',
        '',
        '**"Secret not found":**',
        'Use list-secrets to see available names. Check if you\'re using the right tags.',
        '',
        '**"MCP Rule blocked":**',
        'Use get-active-rules to see which rule is blocking. Modify rules from the dashboard.',
        '',
        '**"Session sleeping":**',
        'Run wake-session to unlock access.',
        '',
        '**Outdated MCP server:**',
        'Close and reopen Claude Code. If issue persists: npx clear-npx-cache',
        'Then close and reopen Claude Code again.',
        '',
        '**Adding production/staging environments:**',
        'To add secrets for a new environment, use: onboard(action: "add-environment")',
        'For production deployments, set SECURECODE_PROJECT and SECURECODE_ENV as env vars',
        'in your hosting platform (Vercel, Railway, etc.).',
        '',
        '**Need help?**',
        'Visit securecodehq.com or check the dashboard for documentation.',
      ].join('\n'),
    };

    if (t === 'all') {
      const allText = [sections.tools, sections.sdk, sections.sessions, sections.rules, sections['import-export'], sections.troubleshooting].join('\n\n---\n\n');
      return wrapResponse([{ type: 'text', text: `# SecureCode Help\n\n${allText}` }]);
    }

    const section = sections[t];
    if (!section) {
      return wrapResponse([{ type: 'text', text: `Unknown topic: ${t}. Available: tools, sdk, sessions, rules, import-export, troubleshooting` }], true);
    }

    return wrapResponse([{ type: 'text', text: section }]);
  },
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch(console.error);
