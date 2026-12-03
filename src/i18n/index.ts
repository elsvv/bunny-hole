// src/i18n/index.ts — Lazy single-language loader
import type { Dict } from './types.ts';

export type Lang = 'ru' | 'en';

const LANG_KEY = 'bh_lang';

export function detectLang(): Lang {
  try {
    const saved = localStorage.getItem(LANG_KEY);
    if (saved === 'ru' || saved === 'en') return saved;
  } catch { /* ignore */ }
  const nav = (typeof navigator !== 'undefined' ? navigator.language : 'en').toLowerCase();
  return nav.startsWith('ru') ? 'ru' : 'en';
}

export function saveLang(lang: Lang): void {
  try {
    localStorage.setItem(LANG_KEY, lang);
  } catch { /* ignore */ }
}

const cache: Partial<Record<Lang, Dict>> = {};

export async function loadDict(lang: Lang): Promise<Dict> {
  if (cache[lang]) return cache[lang]!;
  const mod = lang === 'ru'
    ? await import('./ru.ts')
    : await import('./en.ts');
  cache[lang] = mod.dict;
  return mod.dict;
}
