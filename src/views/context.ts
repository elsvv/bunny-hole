// src/views/context.ts — Shared interface passed from micro-router to lazy views (0 bytes at runtime)
import type { Dict } from '../i18n/types.ts';
import type { TabName } from '../ui.ts';

export interface NavOpts {
  contactId?: string;
}

export interface AppContext {
  root: HTMLElement;
  t: Dict;
  navigate: (tab: TabName, opts?: NavOpts) => void;
  refreshNav: () => void;
  openFragment: (fragment: string) => void;
}
