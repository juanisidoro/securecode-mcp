import { describe, it, expect, beforeEach } from 'vitest';

// We test the tip rules logic in isolation by extracting the types and rules.
// Since the MCP server bundles everything in index.ts, we replicate the core
// logic here for unit testing.

interface TipContext {
  secretName: string;
  secretTags: Record<string, string>;
  secretExpiresAt: string | null;
  secretCreatedAt: string;
  secretAccessCount: number;
}

interface TipRule {
  id: string;
  blocking: boolean;
  priority: number;
  evaluate: (ctx: TipContext) => string | null;
}

// Replicate the session state and rules for isolated testing
function createTipEngine() {
  const state = {
    secretsAccessed: 0,
    tipsShownThisSession: 0,
    shownTips: new Map<string, number>(),
  };

  const rules: TipRule[] = [
    {
      id: 'first-session',
      blocking: true,
      priority: 1,
      evaluate: () => {
        if (state.secretsAccessed > 0) return null;
        return 'Welcome to SecureCodeHQ!';
      },
    },
    {
      id: 'stale-secret',
      blocking: false,
      priority: 3,
      evaluate: (ctx) => {
        const ageMs = Date.now() - new Date(ctx.secretCreatedAt).getTime();
        const ageDays = ageMs / (1000 * 60 * 60 * 24);
        if (ageDays < 90) return null;
        return `"${ctx.secretName}" is stale`;
      },
    },
    {
      id: 'generic-name',
      blocking: false,
      priority: 4,
      evaluate: (ctx) => {
        const generic = ['password', 'secret', 'key', 'token', 'api_key', 'apikey', 'pass'];
        if (!generic.includes(ctx.secretName.toLowerCase())) return null;
        return `"${ctx.secretName}" is generic`;
      },
    },
    {
      id: 'no-ttl',
      blocking: false,
      priority: 5,
      evaluate: (ctx) => {
        if (ctx.secretExpiresAt) return null;
        if (ctx.secretAccessCount < 3) return null;
        return `"${ctx.secretName}" has no TTL`;
      },
    },
    {
      id: 'cross-env-warning',
      blocking: true,
      priority: 2,
      evaluate: (ctx) => {
        const env = ctx.secretTags?.env;
        if (env !== 'production' && env !== 'prod') return null;
        return `"${ctx.secretName}" is PRODUCTION`;
      },
    },
  ];

  function evaluateTips(ctx: TipContext): { tip: string; blocking: boolean } | null {
    if (state.tipsShownThisSession >= 3) return null;

    const sorted = [...rules].sort((a, b) => a.priority - b.priority);
    for (const rule of sorted) {
      const tipKey = `${ctx.secretName}:${rule.id}`;
      const lastShown = state.shownTips.get(tipKey);
      if (lastShown && Date.now() - lastShown < 7 * 24 * 60 * 60 * 1000) continue;
      const message = rule.evaluate(ctx);
      if (!message) continue;
      state.shownTips.set(tipKey, Date.now());
      state.tipsShownThisSession++;
      return { tip: message, blocking: rule.blocking };
    }
    return null;
  }

  return { state, evaluateTips };
}

describe('Tip Engine', () => {
  let engine: ReturnType<typeof createTipEngine>;

  beforeEach(() => {
    engine = createTipEngine();
  });

  const baseCtx: TipContext = {
    secretName: 'STRIPE_SECRET_KEY',
    secretTags: { env: 'staging' },
    secretExpiresAt: null,
    secretCreatedAt: new Date().toISOString(),
    secretAccessCount: 0,
  };

  describe('first-session rule', () => {
    it('fires on first access (blocking)', () => {
      const result = engine.evaluateTips(baseCtx);
      expect(result).not.toBeNull();
      expect(result!.blocking).toBe(true);
      expect(result!.tip).toContain('Welcome');
    });

    it('does not fire after first access', () => {
      engine.state.secretsAccessed = 1;
      // With no other rules matching, should return null or a different tip
      const result = engine.evaluateTips(baseCtx);
      // first-session won't fire, and no other rules match for a fresh secret
      expect(result === null || result.tip !== 'Welcome to SecureCodeHQ!').toBeTruthy();
    });
  });

  describe('stale-secret rule', () => {
    it('fires for secrets older than 90 days (non-blocking)', () => {
      engine.state.secretsAccessed = 1; // skip first-session
      const oldDate = new Date();
      oldDate.setDate(oldDate.getDate() - 120);
      const ctx = { ...baseCtx, secretCreatedAt: oldDate.toISOString() };

      const result = engine.evaluateTips(ctx);
      expect(result).not.toBeNull();
      expect(result!.blocking).toBe(false);
      expect(result!.tip).toContain('stale');
    });

    it('does not fire for recent secrets', () => {
      engine.state.secretsAccessed = 1;
      const result = engine.evaluateTips(baseCtx);
      // No stale, no generic name, no TTL warning (accessCount < 3)
      expect(result).toBeNull();
    });
  });

  describe('generic-name rule', () => {
    it('fires for generic names like "password" (non-blocking)', () => {
      engine.state.secretsAccessed = 1;
      const ctx = { ...baseCtx, secretName: 'password' };

      const result = engine.evaluateTips(ctx);
      expect(result).not.toBeNull();
      expect(result!.blocking).toBe(false);
      expect(result!.tip).toContain('generic');
    });

    it('does not fire for descriptive names', () => {
      engine.state.secretsAccessed = 1;
      const result = engine.evaluateTips({ ...baseCtx, secretName: 'STRIPE_SECRET_KEY' });
      expect(result === null || !result.tip.includes('generic')).toBeTruthy();
    });
  });

  describe('cross-env-warning rule', () => {
    it('fires for production secrets (blocking)', () => {
      engine.state.secretsAccessed = 1;
      const ctx = { ...baseCtx, secretTags: { env: 'production' } };

      const result = engine.evaluateTips(ctx);
      expect(result).not.toBeNull();
      expect(result!.blocking).toBe(true);
      expect(result!.tip).toContain('PRODUCTION');
    });

    it('does not fire for non-production secrets', () => {
      engine.state.secretsAccessed = 1;
      const ctx = { ...baseCtx, secretTags: { env: 'staging' } };

      const result = engine.evaluateTips(ctx);
      expect(result).toBeNull();
    });
  });

  describe('no-ttl rule', () => {
    it('fires for secrets with no expiry and high access count (non-blocking)', () => {
      engine.state.secretsAccessed = 1;
      const ctx = { ...baseCtx, secretAccessCount: 10, secretExpiresAt: null };

      const result = engine.evaluateTips(ctx);
      expect(result).not.toBeNull();
      expect(result!.blocking).toBe(false);
      expect(result!.tip).toContain('no TTL');
    });

    it('does not fire if secret has expiry', () => {
      engine.state.secretsAccessed = 1;
      const ctx = { ...baseCtx, secretAccessCount: 10, secretExpiresAt: '2026-12-31T00:00:00Z' };

      const result = engine.evaluateTips(ctx);
      expect(result).toBeNull();
    });
  });

  describe('throttling', () => {
    it('stops showing tips after 3 per session', () => {
      // Trigger 3 tips
      engine.evaluateTips(baseCtx); // first-session
      engine.state.secretsAccessed = 1;
      engine.evaluateTips({ ...baseCtx, secretTags: { env: 'production' }, secretName: 'SECRET_A' }); // cross-env
      engine.evaluateTips({ ...baseCtx, secretName: 'password' }); // generic

      // 4th should be null
      const result = engine.evaluateTips({
        ...baseCtx,
        secretName: 'OLD_KEY',
        secretCreatedAt: new Date('2024-01-01').toISOString(),
      });
      expect(result).toBeNull();
    });

    it('does not repeat same tip for same secret within cooldown', () => {
      const ctx = { ...baseCtx, secretTags: { env: 'production' }, secretName: 'PROD_KEY' };
      engine.state.secretsAccessed = 1;

      const first = engine.evaluateTips(ctx);
      expect(first).not.toBeNull();

      const second = engine.evaluateTips(ctx);
      // cross-env already shown, should try next rules or return null
      expect(second === null || second.tip !== first!.tip).toBeTruthy();
    });
  });

  describe('priority ordering', () => {
    it('first-session (p1) fires before cross-env (p2)', () => {
      const ctx = { ...baseCtx, secretTags: { env: 'production' } };
      const result = engine.evaluateTips(ctx);
      expect(result!.tip).toContain('Welcome');
    });
  });
});
