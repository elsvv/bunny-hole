// src/views/contacts.ts — Lazy Contacts view (multi-key, fingerprints, mutual handshake, PSK creator, QR scan, backup)
import type { AppContext } from './context.ts';
import { $, escapeHtml, computeFingerprint, copyWithFeedback, shareOrCopy, algTag } from '../dom.ts';
import { buildMyInviteUrl } from '../invite.ts';
import {
  ensureFingerprints,
  getPrimaryKey,
  getSortedKeys,
  parseContactInput,
  addContact,
  addOrMergeContact,
  renameContact,
  setContactVerified,
  removeContact,
  exportContactsEncrypted,
  importContactsEncrypted,
  type Contact,
} from '../contacts.ts';
import { fromBase64url, toBase64url } from '../encoding.ts';
import { getProfile } from '../profile.ts';

async function renderAfterAddActions(ctx: AppContext, resDiv: HTMLElement, contactId: string, statusText: string): Promise<void> {
  const { t } = ctx;
  const myInviteUrl = await buildMyInviteUrl('pqc');
  resDiv.innerHTML = `<p class=o>${escapeHtml(statusText)}</p><div class="r ts"><button id=mn class=p>${escapeHtml(t.t_writeBtn)}</button>${myInviteUrl ? `<button id=sb>${escapeHtml(t.t_sendMyKeyBackBtn)}</button>` : `<button id=ck>${escapeHtml(t.t_createMyKeyForRepliesBtn)}</button>`}</div>`;
  $('#mn', resDiv).addEventListener('click', () => ctx.navigate('compose', { contactId }));
  const sb = resDiv.querySelector('#sb') as HTMLButtonElement | null;
  if (sb && myInviteUrl) sb.addEventListener('click', () => shareOrCopy({ title: 'Bunny Hole', text: t.t_shareInviteText(getProfile().label.trim()), url: myInviteUrl }, sb, t.t_copied));
  resDiv.querySelector('#ck')?.addEventListener('click', () => ctx.navigate('keys'));
}

export async function renderAddContactView(ctx: AppContext, pubkey: string, label: string): Promise<void> {
  const { root, t } = ctx;
  let fp = pubkey.slice(0, 16);
  try { fp = await computeFingerprint(fromBase64url(pubkey)); } catch { /* ok */ }

  root.innerHTML = `<p><b>${escapeHtml(t.t_sharedKeyBanner)}</b> <span class=g>[P-256]</span></p><div class="r t"><input type=text id=cl value="${escapeHtml(label)}" placeholder="${escapeHtml(t.t_contactLabelPlaceholder)}"></div><p class="sm t"><b>${escapeHtml(t.t_fingerprintLabel)}:</b> <code class=fp>${escapeHtml(fp)}</code></p><p class="sm m">${escapeHtml(t.t_verifyHint)}</p><div class="r t"><button id=ab class=p>${escapeHtml(t.t_addToContactsBtn)}</button><button id=bb>${escapeHtml(t.t_back)}</button></div><div id=ar class=t></div>`;

  $('#ab', root).addEventListener('click', async () => {
    const finalLabel = ($('#cl', root) as HTMLInputElement).value.trim() || label;
    const resDiv = $('#ar', root);
    try {
      const added = await addContact(finalLabel, pubkey, 'p256');
      ctx.refreshNav();
      await renderAfterAddActions(ctx, resDiv, added.id, t.t_contactAdded);
    } catch (e: any) {
      resDiv.innerHTML = `<p class=e>${escapeHtml(String(e.message).includes('exists') ? t.t_contactExistsErr : t.t_invalidKeyErr)}</p>`;
    }
  });
  $('#bb', root).addEventListener('click', () => ctx.navigate('contacts'));
}

export async function renderAddContactV2View(ctx: AppContext, fragment: string): Promise<void> {
  const { root, t } = ctx;
  try {
    const parsed = await parseContactInput(fragment);
    const primary = parsed.keys.find(k => k.alg === 'xwing') || parsed.keys[0];
    const badges = parsed.keys.map(k => `<span class=g>[${escapeHtml(algTag(k.alg))}]</span>`).join('');
    root.innerHTML = `<p><b>${escapeHtml(t.t_sharedKeyBanner)}</b> ${badges}</p><div class="r t"><input type=text id=cl value="${escapeHtml(parsed.label)}" placeholder="${escapeHtml(t.t_contactLabelPlaceholder)}"></div><p class="sm t"><b>${escapeHtml(t.t_fingerprintLabel)}:</b> <code class=fp>${escapeHtml(primary.fingerprint)}</code></p><p class="sm m">${escapeHtml(t.t_verifyHint)}</p><div class="r t"><button id=ab class=p>${escapeHtml(t.t_addToContactsBtn)}</button><button id=bb>${escapeHtml(t.t_back)}</button></div><div id=ar class=t></div>`;

    $('#ab', root).addEventListener('click', async () => {
      const finalLabel = ($('#cl', root) as HTMLInputElement).value.trim() || parsed.label;
      const resDiv = $('#ar', root);
      try {
        const { contact, merged } = await addOrMergeContact(finalLabel, parsed.keys);
        ctx.refreshNav();
        await renderAfterAddActions(ctx, resDiv, contact.id, merged ? t.t_contactMerged : t.t_contactAdded);
      } catch (e: any) {
        resDiv.innerHTML = `<p class=e>${escapeHtml(String(e.message).includes('exists') ? t.t_contactExistsErr : t.t_invalidKeyErr)}</p>`;
      }
    });
    $('#bb', root).addEventListener('click', () => ctx.navigate('contacts'));
  } catch {
    root.innerHTML = `<p class=e>${escapeHtml(t.t_invalidKeyErr)}</p><button id=bb class=t>${escapeHtml(t.t_back)}</button>`;
    $('#bb', root).addEventListener('click', () => ctx.navigate('contacts'));
  }
}

export async function renderContacts(ctx: AppContext): Promise<void> {
  const { root, t } = ctx;
  const contacts = await ensureFingerprints();

  root.innerHTML = `
    <div class="r b">
      <p class=l style=margin:0>${escapeHtml(t.t_contactsTitle(contacts.length))}</p>
      <button id=mq>${escapeHtml(t.t_myQrInviteBtn)}</button>
    </div>
    <div id=cl class=ts></div>
    <hr>
    <p class=l>${escapeHtml(t.t_addContactTitle)}</p>
    <div class=s>
      <input type=text id=nl placeholder="${escapeHtml(t.t_contactLabelPlaceholder)}">
      <input type=text id=ni placeholder="${escapeHtml(t.t_contactInputPlaceholder)}">
      <div class=r><button id=ac class=p>${escapeHtml(t.t_addBtn)}</button><button id=sq>${escapeHtml(t.t_scanQrBtn)}</button></div>
      <div id=sh></div>
      <div id=as></div>
    </div>
    <hr>
    <details>
      <summary>${escapeHtml(t.t_pskSectionTitle)}</summary>
      <div class="s t">
        <p class="sm m">${escapeHtml(t.t_pskSectionDesc)}</p>
        <div class=r><input type=text id=pn placeholder="${escapeHtml(t.t_pskNamePlaceholder)}"><button id=pg class=p>${escapeHtml(t.t_pskGenerateBtn)}</button></div>
        <div id=po class=h></div>
      </div>
    </details>
    <hr>
    <details>
      <summary>${escapeHtml(t.t_backupTitle)}</summary>
      <div class="s t">
        <p class="sm m">${escapeHtml(t.t_backupExportDesc)}</p>
        <input type=password id=bp placeholder="${escapeHtml(t.t_backupPasswordPlaceholder)}">
        <div class=r><button id=ef>${escapeHtml(t.t_exportFileBtn)}</button><button id=ec>${escapeHtml(t.t_exportCopyBtn)}</button></div>
        <hr>
        <p class="sm m">${escapeHtml(t.t_backupImportDesc)}</p>
        <input type=file id=if accept=".bh-contacts,.txt">
        <textarea id=it rows=3 class=mn placeholder="${escapeHtml(t.t_backupImportPlaceholder)}"></textarea>
        <div class=r><button id=ib>${escapeHtml(t.t_importBtn)}</button></div>
        <div id=bs></div>
      </div>
    </details>
  `;

  renderList(ctx, $('#cl', root), contacts);
  $('#mq', root).addEventListener('click', () => ctx.navigate('keys'));

  async function tryAddRaw(input: string, label: string): Promise<void> {
    const statusEl = $('#as', root);
    try {
      const parsed = await parseContactInput(input, label);
      await addOrMergeContact(parsed.label, parsed.keys);
      ctx.refreshNav();
      await renderContacts(ctx);
    } catch (e: any) {
      statusEl.innerHTML = `<p class="e sm">${escapeHtml(String(e.message).includes('exists') ? t.t_contactExistsErr : t.t_invalidKeyErr)}</p>`;
    }
  }

  $('#ac', root).addEventListener('click', () =>
    tryAddRaw(($('#ni', root) as HTMLInputElement).value, ($('#nl', root) as HTMLInputElement).value),
  );

  let stopScan: (() => void) | null = null;
  $('#sq', root).addEventListener('click', async () => {
    const host = $('#sh', root);
    if (stopScan) { stopScan(); stopScan = null; return; }
    stopScan = (await import('../qr-anim.ts')).mountQrScanner(host, t, async (scanned) => {
      stopScan = null;
      ($('#ni', root) as HTMLInputElement).value = scanned;
      await tryAddRaw(scanned, ($('#nl', root) as HTMLInputElement).value);
    });
  });

  $('#pg', root).addEventListener('click', async () => {
    const name = ($('#pn', root) as HTMLInputElement).value.trim() || 'Friend';
    const { generatePsk, encodeInviteV2 } = await import('../crypto-v2.ts');
    const psk = generatePsk();
    const fp = await computeFingerprint(psk);
    await addOrMergeContact(name, [{ alg: 'psk', pub: toBase64url(psk), fingerprint: fp, addedAt: new Date().toISOString() }]);
    ctx.refreshNav();

    const frag = encodeInviteV2(getProfile().label.trim() || 'Friend', [{ alg: 'psk', bytes: psk }]);
    const shareUrl = `${location.origin}${location.pathname}#${frag}`;
    const out = $('#po', root);
    out.classList.remove('h');
    out.innerHTML = `<p class="w sm">${escapeHtml(t.t_pskSecretWarn)}</p><p class="sm ts">${escapeHtml(t.t_fingerprintLabel)}: <code class=fp>${escapeHtml(fp)}</code></p><div class="r ts"><input type=text value="${escapeHtml(shareUrl)}" readonly class=mn><button id=cpk>${escapeHtml(t.t_copyLink)}</button></div><canvas id=pq></canvas>`;
    const cpk = $('#cpk', out) as HTMLButtonElement;
    cpk.addEventListener('click', () => copyWithFeedback(shareUrl, cpk, t.t_copied));
    try { (await import('../qr.ts')).renderQR($('#pq', out) as HTMLCanvasElement, shareUrl, 5); } catch { /* ok */ }
    renderList(ctx, $('#cl', root), await ensureFingerprints());
  });

  const backupPwdEl = $('#bp', root) as HTMLInputElement;
  const backupStatus = $('#bs', root);

  $('#ef', root).addEventListener('click', async () => {
    if (!backupPwdEl.value) { backupStatus.innerHTML = `<p class="e sm">${escapeHtml(t.t_enterPasswordErr)}</p>`; return; }
    const url = URL.createObjectURL(new Blob([await exportContactsEncrypted(backupPwdEl.value)], { type: 'text/plain;charset=utf-8' }));
    const a = document.createElement('a');
    a.href = url; a.download = `bunny-hole-contacts-${new Date().toISOString().slice(0, 10)}.bh-contacts`;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    URL.revokeObjectURL(url);
  });

  const ec = $('#ec', root) as HTMLButtonElement;
  ec.addEventListener('click', async () => {
    if (!backupPwdEl.value) { backupStatus.innerHTML = `<p class="e sm">${escapeHtml(t.t_enterPasswordErr)}</p>`; return; }
    await copyWithFeedback(await exportContactsEncrypted(backupPwdEl.value), ec, t.t_copied);
  });

  const importFileEl = $('#if', root) as HTMLInputElement;
  const importTextEl = $('#it', root) as HTMLTextAreaElement;
  importFileEl.addEventListener('change', async () => { const f = importFileEl.files?.[0]; if (f) importTextEl.value = (await f.text()).trim(); });

  $('#ib', root).addEventListener('click', async () => {
    if (!backupPwdEl.value || !importTextEl.value.trim()) { backupStatus.innerHTML = `<p class="e sm">${escapeHtml(t.t_enterPasswordErr)}</p>`; return; }
    try {
      const { added, skipped } = await importContactsEncrypted(importTextEl.value, backupPwdEl.value);
      ctx.refreshNav();
      renderList(ctx, $('#cl', root), await ensureFingerprints());
      backupStatus.innerHTML = `<p class="o sm">${escapeHtml(t.t_importSuccess(added, skipped))}</p>`;
      importTextEl.value = '';
    } catch { backupStatus.innerHTML = `<p class="e sm">${escapeHtml(t.t_importFailed)}</p>`; }
  });
}

function renderList(ctx: AppContext, host: HTMLElement, contacts: Contact[]): void {
  const { t } = ctx;
  if (!contacts.length) { host.innerHTML = `<p class="m sm">${escapeHtml(t.t_noContactsYet)}</p>`; return; }
  host.innerHTML = contacts.map(c => {
    const primary = getPrimaryKey(c);
    const badges = getSortedKeys(c).map(k => `<span class=g>[${escapeHtml(algTag(k.alg))}]</span>`).join('');
    const fp = primary?.fingerprint || '';
    return `<div class=cc data-cid="${escapeHtml(c.id)}"><div class="r b"><div><b>${escapeHtml(c.label)}</b><span class="g ${c.verified ? 'o' : 'm'}">${escapeHtml(c.verified ? t.t_verifiedBadge : t.t_unverifiedBadge)}</span>${badges}</div><code class="fp sm">${escapeHtml(fp)}</code></div><div class="r ts"><button class=am>${escapeHtml(t.t_writeBtn)}</button><button class=av>${escapeHtml(t.t_verifyBtn)}</button><button class=ar>${escapeHtml(t.t_renameBtn)}</button><button class=ad>${escapeHtml(t.t_delete)}</button></div><div class="vb h ts"><p class="sm m">${escapeHtml(t.t_verifyHint)}</p><p class=fp>${escapeHtml(fp)}</p><label class=sm><input type=checkbox class=vc ${c.verified ? 'checked' : ''}> ${escapeHtml(t.t_verifyCheckbox)}</label></div></div>`;
  }).join('');

  host.querySelectorAll('.cc').forEach(card => {
    const cid = (card as HTMLElement).dataset.cid!;
    const contact = contacts.find(c => c.id === cid)!;
    card.querySelector('.am')!.addEventListener('click', () => ctx.navigate('compose', { contactId: cid }));
    const vb = card.querySelector('.vb')!;
    card.querySelector('.av')!.addEventListener('click', () => vb.classList.toggle('h'));
    card.querySelector('.vc')!.addEventListener('change', async (e) => { setContactVerified(cid, (e.target as HTMLInputElement).checked); await renderContacts(ctx); });
    card.querySelector('.ar')!.addEventListener('click', async () => {
      const next = prompt(t.t_renamePrompt, contact.label);
      if (next?.trim() && next.trim() !== contact.label) { renameContact(cid, next.trim()); await renderContacts(ctx); }
    });
    card.querySelector('.ad')!.addEventListener('click', async () => { removeContact(cid); ctx.refreshNav(); await renderContacts(ctx); });
  });
}
