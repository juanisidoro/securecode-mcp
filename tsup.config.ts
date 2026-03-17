import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['cjs'],
  dts: false,
  clean: true,
  sourcemap: true,
  target: 'node18',
  outDir: 'dist',
  banner: {
    js: '#!/usr/bin/env node',
  },
  // Bundle @securecode/sdk inline so we always use the local workspace version.
  // Without this, npm may resolve to a stale published version from the registry.
  noExternal: ['@securecode/sdk'],
});
