/**
 * Fetches a repo's recent GitHub release assets into the staged folder so they are scanned like any other file. The November
 * TrojanPony lures ship the kit only as a release asset, so a scan of the git tree alone sees nothing. Assets are only downloaded
 * and read as bytes: nothing is run. Failures are returned as notes (the scan continues) rather than hidden.
 */
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { extractNative } from './archive';

export const RELEASE_DIR = '.release-assets';
const MAX_RELEASES = 5;
const MAX_ASSET = 100 * 1024 * 1024;
const MAX_TOTAL = 300 * 1024 * 1024;
const ARCHIVE = /\.(zip|tar|tgz|gz|whl|jar|skill)$/i;
const UNOPENABLE = /\.(7z|rar|cab|iso|xz|bz2|txz|tbz2?)$/i;
const safe = (s: string) => s.replace(/[^\w.-]/g, '_').replace(/^\.+/, '_').slice(0, 80) || '_';

interface ApiRelease { tag_name?: string; assets?: { name?: string; size?: number; browser_download_url?: string }[] }

export async function fetchReleaseAssets(owner: string, repo: string, dest: string, f: typeof fetch = fetch): Promise<string[]> {
  const notes: string[] = [];
  const headers: Record<string, string> = { Accept: 'application/vnd.github+json', 'User-Agent': 'trojanpony-detector' };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  let releases: ApiRelease[];
  try {
    const res = await f(`https://api.github.com/repos/${owner}/${repo}/releases?per_page=${MAX_RELEASES}`, { headers });
    if (!res.ok) { notes.push(`Release assets were NOT scanned (GitHub API ${res.status}${res.status === 403 ? ': rate limited, set GITHUB_TOKEN' : ''}).`); return notes; }
    releases = (await res.json()) as ApiRelease[];
  } catch (e) { notes.push(`Release assets were NOT scanned (${(e as Error).message}).`); return notes; }

  let total = 0, skipped = 0, unopened = 0;
  for (const rel of releases.slice(0, MAX_RELEASES)) {
    for (const a of rel.assets ?? []) {
      const url = a.browser_download_url ?? '';
      if (!a.name || !url.startsWith(`https://github.com/${owner}/${repo}/releases/download/`)) continue; // only this repo's own assets
      if ((a.size ?? 0) > MAX_ASSET || total + (a.size ?? 0) > MAX_TOTAL) { skipped++; continue; }
      try {
        const res = await f(url);
        if (!res.ok) { skipped++; continue; }
        const buf = Buffer.from(await res.arrayBuffer());
        if (buf.length > MAX_ASSET) { skipped++; continue; }
        total += buf.length;
        const dir = join(dest, RELEASE_DIR, safe(rel.tag_name ?? 'untagged'));
        mkdirSync(dir, { recursive: true });
        const file = join(dir, safe(a.name));
        writeFileSync(file, buf);
        // Archives are unpacked (native entries only, safe names) so the PE fingerprints apply inside them; the archive is then dropped.
        if (ARCHIVE.test(a.name) && extractNative(file, `${file}.extracted`) !== null) rmSync(file);
        else if (ARCHIVE.test(a.name) || UNOPENABLE.test(a.name)) { unopened++; rmSync(file); } // whatever was readable is already extracted and scanned
      } catch { skipped++; }
    }
  }
  if (unopened) notes.push(`${unopened} release archive(s) in formats this tool cannot fully open (7z, rar, xz, bz2, ...) were NOT fully inspected.`);
  if (skipped) notes.push(`${skipped} release asset(s) were NOT scanned (too large, or the download failed).`);
  return notes;
}
