import { cpSync } from 'node:fs';
cpSync('src/sandbox', 'dist/sandbox', { recursive: true, filter: (s) => !s.endsWith('.ts') });
