// src/views/keys.ts — Lazy My Keys view (Profile Invite Card, Web Share, Static/Animated QR)
import type { AppContext } from './context.ts';
import { $, escapeHtml, computeFingerprint, copyWithFeedback, canNativeShare, shareOrCopy } from '../dom.ts';
import { toBase64url } from '../encoding.ts';
import {
  getProfile,
  getCredentialId,
  getCachedPubKey,
  setIdentity,
  setProfileLabel,
  clearIdentity,
  type ContactKey,
} from '../profile.ts';
import { buildMyInviteUrl, type InviteFormat } from '../invite.ts';

async function deriveAndCacheAllKeys(credentialId: string, secret: Uint8Array): Promise<void> {
  const now = new Date().toISOString();
  const keys: ContactKey[] = [];

  const { deriveKeyPairFromSecret, exportPublicKey } = await import('../crypto-passkey.ts');
  const p256Raw = await exportPublicKey((await deriveKeyPairFromSecret(secret)).publicKey);
  keys.push({ alg: 'p256', pub: toBase64url(p256Raw), fingerprint: await computeFingerprint(p256Raw), addedAt: now });

  try {
    const { deriveXWingPublicKey } = await import('../crypto-v2.ts');
    const { xwingPub, x25519Pub } = await deriveXWingPublicKey(secret);
    keys.push(
      { alg: 'x25519', pub: toBase64url(x25519Pub), fingerprint: await computeFingerprint(x25519Pub), addedAt: now },
      { alg: 'xwing', pub: toBase64url(xwingPub), fingerprint: await computeFingerprint(xwingPub), addedAt: now },
    );
  } catch { /* fallback to P-256 */ }

  setIdentity(credentialId, keys);
}

export async function renderKeys(ctx: AppContext): Promise<void> {
  const { root, t } = ctx;
  const credId = getCredentialId();

  if (!credId) {
    root.innerHTML = `<p>${escapeHtml(t.t_keyIntro1)}</p><p class="sm m t">${escapeHtml(t.t_keyIntro2)}</p><div class="r t"><button id=rg class=p>${escapeHtml(t.t_createPasskeyBtn)}</button><button id=rs>${escapeHtml(t.t_restorePasskeyBtn)}</button></div><div id=ks class=t></div>`;
    const statusEl = $('#ks', root);

    $('#rg', root).addEventListener('click', async () => {
      statusEl.innerHTML = '';
      try {
        const { registerPasskey, getPrfSecret } = await import('../webauthn.ts');
        const reg = await registerPasskey();
        if (!reg.prfSupported) { statusEl.innerHTML = `<p class=w>${escapeHtml(t.t_prfUnsupportedErr)}</p>`; return; }
        setIdentity(reg.credentialId);
        try { await deriveAndCacheAllKeys(reg.credentialId, await getPrfSecret(reg.credentialId)); } catch { /* ok */ }
        await renderKeys(ctx);
      } catch (e: any) { statusEl.innerHTML = `<p class=e>${escapeHtml(t.t_regFailed(e.message || String(e)))}</p>`; }
    });

    $('#rs', root).addEventListener('click', async () => {
      statusEl.innerHTML = '';
      try {
        const { discoverPrfSecret } = await import('../webauthn.ts');
        const { credentialId, secret } = await discoverPrfSecret();
        await deriveAndCacheAllKeys(credentialId, secret);
        await renderKeys(ctx);
      } catch (e: any) { statusEl.innerHTML = `<p class=e>${escapeHtml(t.t_restoreFailed(e.message || String(e)))}</p>`; }
    });
    return;
  }

  const xwingKey = getCachedPubKey('xwing');
  const x25519Key = getCachedPubKey('x25519');
  const p256Key = getCachedPubKey('p256');
  const primary = xwingKey || x25519Key || p256Key;
  const profile = getProfile();

  if (!primary) {
    root.innerHTML = `<p><b>${escapeHtml(t.t_keyActiveTitle)}</b></p><p class="sm m t">${escapeHtml(t.t_needUnlockKey)}</p><div class="r t"><button id=uk class=p>${escapeHtml(t.t_unlockKeyBtn)}</button><button id=ul>${escapeHtml(t.t_unlinkKeyBtn)}</button></div><div id=ks class=t></div>`;
    $('#uk', root).addEventListener('click', async () => {
      try {
        const { getPrfSecret } = await import('../webauthn.ts');
        await deriveAndCacheAllKeys(credId, await getPrfSecret(credId));
        await renderKeys(ctx);
      } catch (e: any) { $('#ks', root).innerHTML = `<p class="e sm">${escapeHtml(e.message || String(e))}</p>`; }
    });
    $('#ul', root).addEventListener('click', async () => {
      if (confirm(t.t_unlinkConfirm)) { clearIdentity(); await renderKeys(ctx); }
    });
    return;
  }

  const { isNativeMlKemSupported } = await import('../crypto-pqc.ts');
  const nativePqc = await isNativeMlKemSupported();
  const hasShare = canNativeShare();

  let currentLabel = profile.label || '';
  let inviteMode: InviteFormat = xwingKey ? 'pqc' : 'compact';
  let qrMode: 'static' | 'animated' = 'static';
  let shareUrl = (await buildMyInviteUrl(inviteMode, currentLabel)) || '';

  root.innerHTML = `
    <div class=bx>
      <div class="r b">
        <div>
          <b>${escapeHtml(t.t_keyActiveTitle)}</b>
          ${xwingKey ? '<span class="g o">[X-WING PQC]</span>' : x25519Key ? '<span class=g>[X25519]</span>' : ''}
        </div>
        <code class="fp sm">${escapeHtml(primary.fingerprint)}</code>
      </div>
      ${!xwingKey ? `<p class="w sm t">${escapeHtml(t.t_upgradeKeysHint)}</p>` : ''}
      <p class="sm m t">${escapeHtml(t.t_inviteCardHint)}</p>
      <div class=t><input type=text id=ml value="${escapeHtml(currentLabel)}" placeholder="${escapeHtml(t.t_myLabelPlaceholder)}"></div>
      <div class="r t">
        ${hasShare
          ? `<button id=si class=p>${escapeHtml(t.t_shareInviteBtn)}</button><button id=cs>${escapeHtml(t.t_copyLink)}</button>`
          : `<button id=cs class=p>${escapeHtml(t.t_copyInviteBtn)}</button>`}
        <button id=qb>${escapeHtml(t.t_showQr)}</button>
      </div>
      <div id=qw class="h t">
        <div id=qms class="sg h">
          <button id=qst class=a>${escapeHtml(t.t_qrStaticCameraBtn)}</button>
          <button id=qan>${escapeHtml(t.t_qrAnimatedScannerBtn)}</button>
        </div>
        <p id=qmh class="sm m"></p>
        <div id=qsh class=ts></div>
      </div>
    </div>
    <details class=t>
      <summary class=m>${escapeHtml(t.t_keyManageTitle)}</summary>
      <div class="s t">
        ${xwingKey && x25519Key ? `<label class="sm m" for=ifmt>${escapeHtml(t.t_inviteFormatLabel)}</label><select id=ifmt><option value=pqc selected>${escapeHtml(t.t_inviteFormatPqc)}</option><option value=compact>${escapeHtml(t.t_inviteFormatCompact)}</option></select>` : ''}
        <p class="sm m">${escapeHtml(t.t_inviteLinkTitle)}:</p>
        <input type=text id=su value="${escapeHtml(shareUrl)}" readonly class=mn>
        <p class="sm m">${escapeHtml(nativePqc ? t.t_pqcEngineNative : t.t_pqcEngineLazy)}</p>
        <p class="sm m">${escapeHtml(t.t_rawKeyLabel)} (${primary.alg.toUpperCase()}):</p>
        <div class=r><input type=text value="${escapeHtml(primary.pub)}" readonly class=mn><button id=cr>${escapeHtml(t.t_copyRawKeyBtn)}</button></div>
        <div class="r t"><button id=rf>${escapeHtml(t.t_refreshKeyBtn)}</button><button id=ul>${escapeHtml(t.t_unlinkKeyBtn)}</button></div>
        <div id=ms></div>
      </div>
    </details>
  `;

  const labelInput = $('#ml', root) as HTMLInputElement;
  const shareInput = $('#su', root) as HTMLInputElement;
  const copyShareBtn = $('#cs', root) as HTMLButtonElement;
  const shareInviteBtn = root.querySelector('#si') as HTMLButtonElement | null;
  const qrBtn = $('#qb', root) as HTMLButtonElement;
  const qrWrap = $('#qw', root);
  const qrModeSeg = $('#qms', root);
  const qrStaticBtn = $('#qst', root) as HTMLButtonElement;
  const qrAnimBtn = $('#qan', root) as HTMLButtonElement;
  const qrModeHint = $('#qmh', root);
  const qrStageHost = $('#qsh', root);

  let stopKeyQr: (() => void) | null = null;

  async function renderInviteQR(): Promise<void> {
    stopKeyQr?.(); stopKeyQr = null; qrStageHost.innerHTML = '';
    const isLong = shareUrl.length > 240;
    qrModeSeg.classList.toggle('h', !isLong);
    const active: 'static' | 'animated' = isLong ? qrMode : 'static';
    qrStaticBtn.classList.toggle('a', active === 'static');
    qrAnimBtn.classList.toggle('a', active === 'animated');

    if (active === 'static') {
      qrModeHint.textContent = t.t_qrStaticCameraHint;
      const canvas = document.createElement('canvas');
      qrStageHost.appendChild(canvas);
      try {
        const { renderQR } = await import('../qr.ts');
        renderQR(canvas, shareUrl, shareUrl.length > 500 ? 3 : 5);
      } catch {
        qrMode = 'animated';
        await renderInviteQR();
      }
    } else {
      qrModeHint.textContent = t.t_qrAnimatedScannerHint;
      const { mountAnimatedQrPlayer } = await import('../qr-anim.ts');
      stopKeyQr = mountAnimatedQrPlayer(qrStageHost, shareUrl, t);
    }
  }

  async function refreshShareUrl(): Promise<void> {
    shareUrl = (await buildMyInviteUrl(inviteMode, currentLabel)) || '';
    shareInput.value = shareUrl;
    if (!qrWrap.classList.contains('h')) await renderInviteQR();
  }

  labelInput.addEventListener('input', () => {
    currentLabel = labelInput.value;
    setProfileLabel(currentLabel);
    refreshShareUrl();
  });

  root.querySelector('#ifmt')?.addEventListener('change', (e) => {
    inviteMode = (e.target as HTMLSelectElement).value as InviteFormat;
    refreshShareUrl();
  });

  shareInviteBtn?.addEventListener('click', () =>
    shareOrCopy({ title: 'Bunny Hole', text: t.t_shareInviteText(currentLabel.trim()), url: shareUrl }, shareInviteBtn, t.t_copied),
  );
  copyShareBtn.addEventListener('click', () => copyWithFeedback(shareUrl, copyShareBtn, t.t_copied));

  qrBtn.addEventListener('click', async () => {
    const show = qrWrap.classList.contains('h');
    qrWrap.classList.toggle('h', !show);
    if (show) { qrBtn.textContent = t.t_hideQr; await renderInviteQR(); }
    else { stopKeyQr?.(); stopKeyQr = null; qrStageHost.innerHTML = ''; qrBtn.textContent = t.t_showQr; }
  });

  qrStaticBtn.addEventListener('click', () => { qrMode = 'static'; renderInviteQR(); });
  qrAnimBtn.addEventListener('click', () => { qrMode = 'animated'; renderInviteQR(); });

  const copyRawBtn = $('#cr', root) as HTMLButtonElement;
  copyRawBtn.addEventListener('click', () => copyWithFeedback(primary.pub, copyRawBtn, t.t_copied));

  $('#rf', root).addEventListener('click', async () => {
    try {
      const { getPrfSecret } = await import('../webauthn.ts');
      await deriveAndCacheAllKeys(credId, await getPrfSecret(credId));
      await renderKeys(ctx);
    } catch (e: any) { $('#ms', root).innerHTML = `<p class="e sm">${escapeHtml(e.message || String(e))}</p>`; }
  });

  $('#ul', root).addEventListener('click', async () => {
    if (confirm(t.t_unlinkConfirm)) { clearIdentity(); await renderKeys(ctx); }
  });
}
