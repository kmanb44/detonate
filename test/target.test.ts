import { describe, expect, it } from 'vitest';
import { normalizeTarget } from '../src/target';

describe('normalizeTarget', () => {
  it('turns pasted GitHub links into github: targets', () => {
    expect(normalizeTarget('https://github.com/foo/bar')).toBe('github:foo/bar');
    expect(normalizeTarget('  https://github.com/foo/bar.git ')).toBe('github:foo/bar');
    expect(normalizeTarget('github.com/foo/bar/')).toBe('github:foo/bar');
    expect(normalizeTarget('https://github.com/foo/bar/tree/main/skills/x?tab=1')).toBe('github:foo/bar/skills/x@main');
    expect(normalizeTarget('foo/bar')).toBe('github:foo/bar');
  });
  it('leaves other targets alone', () => {
    expect(normalizeTarget('github:a/b/c@v1')).toBe('github:a/b/c@v1');
    expect(normalizeTarget('./my-skill')).toBe('./my-skill');
    expect(normalizeTarget('https://github.com/a/b/blob/main/SKILL.md')).toBe('https://github.com/a/b/blob/main/SKILL.md');
    expect(normalizeTarget('https://example.com/SKILL.md')).toBe('https://example.com/SKILL.md');
  });
  it('rejects empty and unsupported links', () => {
    expect(() => normalizeTarget('  ')).toThrow();
    expect(() => normalizeTarget('https://github.com/a/b/issues/3')).toThrow(/Unsupported/);
  });
});
