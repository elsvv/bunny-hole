// src/main.ts — Ultra-lightweight micro-router shell + offline Service Worker registration
import { resolveView, type TabName } from './ui.ts';
import { detectLang, saveLang, loadDict, type Lang } from './i18n/index.ts';
import { getContactsCountFast } from './profile.ts';
import type { AppContext, NavOpts } from './views/context.ts';

let currentLang: Lang = detectLang();
let activeTab: TabName = 'compose';
let renderToken = 0;

function updateNav(t: Awaited<ReturnType<typeof loadDict>>, highlightTab: TabName | null): void {
  const sub = document.getElementById('sub');
  if (sub) sub.textContent = t.t_subtitle;

  const langBtn = document.getElementById('lt');
  if (langBtn) langBtn.textContent = currentLang === 'ru' ? 'EN' : 'RU';

  const count = getContactsCountFast();
  const labels: Record<TabName, string> = {
    compose: t.t_navCompose,
    decrypt: t.t_navDecrypt,
    contacts: count > 0 ? `${t.t_navContacts} (${count})` : t.t_navContacts,
    keys: t.t_navKey,
  };

  document.querySelectorAll<HTMLButtonElement>('#nav button[data-tab]').forEach(btn => {
    const tab = btn.dataset.tab as TabName;
    btn.textContent = labels[tab];
    btn.classList.toggle('a', tab === highlightTab);
  });
}

async function render(opts?: NavOpts): Promise<void> {
  const token = ++renderToken;
  const t = await loadDict(currentLang);
  if (token !== renderToken) return;

  const root = document.getElementById('app')!;
  const view = resolveView();

  let banner = document.getElementById('sw-warn');
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    const port = location.port ? `:${location.port}` : '';
    const localUrl = `http://localhost${port}${location.pathname}${location.hash}`;
    if (!banner) {
      banner = document.createElement('p');
      banner.id = 'sw-warn';
      banner.className = 'w';
      banner.style.marginBottom = '.8rem';
      root.parentElement!.insertBefore(banner, root);
    }
    banner.textContent = '';
    const [before, after] = t.t_insecureContextWarn('__U__').split('__U__');
    banner.append(document.createTextNode(before));
    const link = document.createElement('a');
    link.href = localUrl;
    link.textContent = `http://localhost${port}`;
    banner.append(link);
    if (after) banner.append(document.createTextNode(after));
  } else if (banner) {
    banner.remove();
  }

  const ctx: AppContext = {
    root,
    t,
    navigate(tab: TabName, navOpts?: NavOpts) {
      activeTab = tab;
      if (location.hash) history.replaceState(null, '', location.pathname + location.search);
      render(navOpts);
    },
    refreshNav() {
      updateNav(t, view.kind === 'tab' ? activeTab : null);
    },
    openFragment(fragment: string) {
      location.hash = fragment;
    },
  };

  if (view.kind === 'decrypt') {
    updateNav(t, 'decrypt');
    const { renderDecrypt } = await import('./views/decrypt.ts');
    if (token !== renderToken) return;
    await renderDecrypt(ctx, { mode: view.mode, fragment: view.fragment });
    return;
  }

  if (view.kind === 'add-contact') {
    updateNav(t, 'contacts');
    const { renderAddContactView } = await import('./views/contacts.ts');
    if (token !== renderToken) return;
    await renderAddContactView(ctx, view.pubkey, view.label);
    return;
  }

  if (view.kind === 'add-contact-v2') {
    updateNav(t, 'contacts');
    const { renderAddContactV2View } = await import('./views/contacts.ts');
    if (token !== renderToken) return;
    await renderAddContactV2View(ctx, view.fragment);
    return;
  }

  updateNav(t, activeTab);
  if (activeTab === 'compose') {
    const { renderCompose } = await import('./views/compose.ts');
    if (token === renderToken) await renderCompose(ctx, opts);
  } else if (activeTab === 'decrypt') {
    const { renderDecrypt } = await import('./views/decrypt.ts');
    if (token === renderToken) await renderDecrypt(ctx);
  } else if (activeTab === 'contacts') {
    const { renderContacts } = await import('./views/contacts.ts');
    if (token === renderToken) await renderContacts(ctx);
  } else {
    const { renderKeys } = await import('./views/keys.ts');
    if (token === renderToken) await renderKeys(ctx);
  }
}

document.querySelectorAll<HTMLButtonElement>('#nav button[data-tab]').forEach(btn => {
  btn.addEventListener('click', () => {
    activeTab = btn.dataset.tab as TabName;
    if (location.hash) history.replaceState(null, '', location.pathname + location.search);
    render();
  });
});

document.getElementById('lt')?.addEventListener('click', () => {
  currentLang = currentLang === 'ru' ? 'en' : 'ru';
  saveLang(currentLang);
  document.documentElement.lang = currentLang;
  render();
});

document.documentElement.lang = currentLang;
window.addEventListener('hashchange', () => render());
render();

// Cache-first Service Worker for instant offline / jammed-internet loading
if ('serviceWorker' in navigator && location.protocol !== 'file:') {
  navigator.serviceWorker.register('sw.js').catch(() => {});
}
