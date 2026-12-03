// src/views/decrypt.ts — Lazy Decrypt view (contacts.ts loaded ONLY for PSK mode!)
import type { AppContext } from './context.ts';
import type { DecryptMode } from '../ui.ts';
import type { Dict } from '../i18n/types.ts';
import { $, escapeHtml, formatSize, copyWithFeedback } from '../dom.ts';
import {
  MODE_PWD_V1,
  MODE_P256_V1,
  MODE_INVITE_V1,
  MODE_CHUNK_PWD_V1,
  MODE_CHUNK_P256_V1,
  MODE_PWD_V2,
  MODE_X25519_V2,
  MODE_XWING_V2,
  MODE_PSK_V2,
  MODE_INVITE_V2,
  MODE_DENIABLE_V2,
  FLAG_CHUNK,
  FLAG_EXTRA_PWD,
  decodePayload,
  extractFragments,
  toBase64url,
} from '../encoding.ts';
import { getCredentialId, setIdentity } from '../profile.ts';

interface PayloadInfo {
  mode: DecryptMode;
  isPassword: boolean;
  isPasskey: boolean;
  isPsk: boolean;
  isChunk: boolean;
  hasExtraPwd: boolean;
  pskKeyId?: Uint8Array;
}

function inspectFragment(fragment: string): PayloadInfo {
  const { mode, parts } = decodePayload(fragment);
  const flags = mode >= 0x11 && mode <= 0x14 ? parts[0][0] : 0;
  return {
    mode: mode as DecryptMode,
    isPassword: mode === MODE_PWD_V1 || mode === MODE_CHUNK_PWD_V1 || mode === MODE_PWD_V2 || mode === MODE_DENIABLE_V2,
    isPasskey: mode === MODE_P256_V1 || mode === MODE_CHUNK_P256_V1 || mode === MODE_X25519_V2 || mode === MODE_XWING_V2,
    isPsk: mode === MODE_PSK_V2,
    isChunk: mode === MODE_CHUNK_PWD_V1 || mode === MODE_CHUNK_P256_V1 || !!(flags & FLAG_CHUNK),
    hasExtraPwd: !!(flags & FLAG_EXTRA_PWD),
    pskKeyId: mode === MODE_PSK_V2 ? parts[1] : undefined,
  };
}

function modeDisplayName(t: Dict, mode: DecryptMode): string {
  switch (mode) {
    case MODE_PWD_V1:
    case MODE_CHUNK_PWD_V1: return t.t_modeValPassword;
    case MODE_PWD_V2:
    case MODE_DENIABLE_V2: return t.t_modeValPwdV2;
    case MODE_P256_V1:
    case MODE_CHUNK_P256_V1: return `${t.t_modeValPasskey} · P-256`;
    case MODE_X25519_V2: return t.t_modeValX25519;
    case MODE_XWING_V2: return t.t_modeValXWing;
    case MODE_PSK_V2: return t.t_modeValPsk;
  }
}

export async function renderDecrypt(
  ctx: AppContext,
  initial?: { mode: DecryptMode; fragment: string },
): Promise<void> {
  return initial ? renderDirectDecrypt(ctx, initial.fragment) : renderManualDecrypt(ctx);
}

async function renderDirectDecrypt(ctx: AppContext, fragment: string): Promise<void> {
  const { root, t } = ctx;
  const info = inspectFragment(fragment);
  const hasCred = !!getCredentialId();
  const pskMatch = info.isPsk && info.pskKeyId
    ? await (await import('../contacts.ts')).findContactByPskKeyId(info.pskKeyId)
    : null;

  let controls = '';
  if (info.isPassword) {
    controls = `<div class="r t"><input type=password id=dp placeholder="${escapeHtml(t.t_enterPasswordDecrypt)}" autofocus><button id=db class=p>${escapeHtml(t.t_decryptBtn)}</button></div>`;
  } else if (info.isPsk) {
    controls = !pskMatch
      ? `<p class="e t">${escapeHtml(t.t_pskNotFoundErr)}</p>`
      : `<p class="sm o t">${escapeHtml(t.t_pskMatchedContact(pskMatch.contact.label))}</p>${info.hasExtraPwd ? `<p class="sm m t">${escapeHtml(t.t_extraPwdDecryptHint)}</p><input type=password id=dx placeholder="${escapeHtml(t.t_extraPwdPlaceholder)}" autofocus>` : ''}<div class="r t"><button id=db class=p>${escapeHtml(t.t_decryptPskBtn)}</button></div>`;
  } else {
    const ex = info.hasExtraPwd ? `<p class="sm m t">${escapeHtml(t.t_extraPwdDecryptHint)}</p><input type=password id=dx placeholder="${escapeHtml(t.t_extraPwdPlaceholder)}" autofocus>` : '';
    controls = hasCred
      ? `${ex}<div class="r t"><button id=db class=p>${escapeHtml(t.t_decryptWithKeyBtn)}</button></div>`
      : `<p class="w t">${escapeHtml(t.t_noPasskeyOnDevice)}</p>${ex}<div class="r t"><button id=rd class=p>${escapeHtml(t.t_restorePasskeyBtn)}</button></div>`;
  }

  root.innerHTML = `<p>${escapeHtml(info.isChunk ? t.t_receivedChunk : t.t_receivedMsg)}</p><p class="sm m">${escapeHtml(t.t_modeLabel)}: <b>${escapeHtml(modeDisplayName(t, info.mode))}</b></p>${controls}<div id=dr class=h></div><hr><button id=nm>${escapeHtml(t.t_newMsgBtn)}</button>`;

  const resultDiv = $('#dr', root);

  async function runDecrypt(overrideSecret?: Uint8Array): Promise<void> {
    const btn = root.querySelector('#db,#rd') as HTMLButtonElement | null;
    const orig = btn?.textContent || '';
    if (btn) { btn.disabled = true; btn.textContent = t.t_decryptingBtn; }
    try {
      const password = (root.querySelector('#dp') as HTMLInputElement | null)?.value;
      const extraPassword = (root.querySelector('#dx') as HTMLInputElement | null)?.value;
      let secret = overrideSecret;
      if (info.isPasskey && !secret) {
        const credId = getCredentialId();
        if (!credId) throw new Error(t.t_noPasskeyOnDevice);
        secret = await (await import('../webauthn.ts')).getPrfSecret(credId);
      }
      const creds = { password, extraPassword, secret, psk: pskMatch?.psk };
      if (!info.isChunk) showDecryptedText(ctx, resultDiv, await decryptSingleText(fragment, info, creds));
      else await decryptAndStoreChunks(ctx, resultDiv, [fragment], info, creds);
    } catch {
      resultDiv.innerHTML = `<p class="e t">${escapeHtml(info.isPassword ? t.t_decryptFailedPwd : t.t_decryptFailedKey)}</p>`;
      resultDiv.classList.remove('h');
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = orig; }
    }
  }

  root.querySelector('#db')?.addEventListener('click', () => runDecrypt());
  root.querySelector('#dp,#dx')?.addEventListener('keydown', (e) => { if ((e as KeyboardEvent).key === 'Enter') runDecrypt(); });
  root.querySelector('#rd')?.addEventListener('click', async () => {
    try {
      const { credentialId, secret } = await (await import('../webauthn.ts')).discoverPrfSecret();
      setIdentity(credentialId);
      await runDecrypt(secret);
    } catch (e: any) {
      resultDiv.innerHTML = `<p class="e t">${escapeHtml(t.t_restoreFailed(e.message || String(e)))}</p>`;
      resultDiv.classList.remove('h');
    }
  });
  $('#nm', root).addEventListener('click', () => ctx.navigate('compose'));
}

async function renderManualDecrypt(ctx: AppContext): Promise<void> {
  const { root, t } = ctx;
  root.innerHTML = `<textarea id=pi rows=5 placeholder="${escapeHtml(t.t_pasteLinksPlaceholder)}"></textarea><div class="r ts"><button id=sq>${escapeHtml(t.t_scanQrBtn)}</button></div><div id=sh class=ts></div><div id=di class="sm m t"></div><div id=mc class=t></div><div id=dr class=h></div><div id=ps></div>`;

  const inputEl = $('#pi', root) as HTMLTextAreaElement;
  const scannerHost = $('#sh', root);
  const detectEl = $('#di', root);
  const controlsEl = $('#mc', root);
  const resultDiv = $('#dr', root);

  let stopScanner: (() => void) | null = null;
  $('#sq', root).addEventListener('click', async () => {
    if (stopScanner) { stopScanner(); stopScanner = null; return; }
    stopScanner = (await import('../qr-anim.ts')).mountQrScanner(scannerHost, t, (scanned) => {
      stopScanner = null; inputEl.value = scanned; analyzeInput();
    });
  });

  async function analyzeInput(): Promise<void> {
    resultDiv.classList.add('h');
    const raw = inputEl.value.trim();
    if (!raw) { detectEl.textContent = ''; controlsEl.innerHTML = ''; return; }
    const fragments = extractFragments(raw);
    if (!fragments.length) { detectEl.innerHTML = `<span class=e>${escapeHtml(t.t_noValidLinks)}</span>`; controlsEl.innerHTML = ''; return; }

    const firstDecoded = decodePayload(fragments[0]);
    if (firstDecoded.mode === MODE_INVITE_V1 || firstDecoded.mode === MODE_INVITE_V2) {
      let label = 'Contact';
      if (firstDecoded.mode === MODE_INVITE_V1) label = new TextDecoder().decode(firstDecoded.parts[1]) || 'Contact';
      else { try { label = (await import('../crypto-v2.ts')).decodeInviteV2(fragments[0]).label || 'Contact'; } catch { /* ok */ } }
      detectEl.textContent = t.t_detectedContactShare(label);
      controlsEl.innerHTML = `<button id=os class=p>${escapeHtml(t.t_openContactShare)}</button>`;
      $('#os', controlsEl).addEventListener('click', () => ctx.openFragment(fragments[0]));
      return;
    }

    const info = inspectFragment(fragments[0]);
    const matching = fragments.filter(f => { try { return decodePayload(f).mode === info.mode; } catch { return false; } });
    detectEl.textContent = !info.isChunk
      ? (info.isPassword ? t.t_detectedSingleTextPwd : info.isPsk ? t.t_detectedSingleTextPsk : `${t.t_detectedSingleTextKey} · ${modeDisplayName(t, info.mode)}`)
      : (info.isPassword ? t.t_detectedChunksPwd(matching.length) : info.isPsk ? t.t_detectedChunksPsk(matching.length) : t.t_detectedChunksKey(matching.length));

    const ex = info.hasExtraPwd ? `<input type=password id=mx placeholder="${escapeHtml(t.t_extraPwdPlaceholder)}" class=ts>` : '';
    if (info.isPassword) {
      controlsEl.innerHTML = `<div class=r><input type=password id=mp placeholder="${escapeHtml(t.t_enterPasswordDecrypt)}"><button id=mb class=p>${escapeHtml(matching.length > 1 ? t.t_decryptAllBtn : t.t_decryptBtn)}</button></div>`;
      const pwdEl = $('#mp', controlsEl) as HTMLInputElement;
      const run = () => runBatch(matching, info, { password: pwdEl.value });
      $('#mb', controlsEl).addEventListener('click', run);
      pwdEl.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
    } else if (info.isPsk) {
      const match = info.pskKeyId ? await (await import('../contacts.ts')).findContactByPskKeyId(info.pskKeyId) : null;
      if (!match) { controlsEl.innerHTML = `<p class=e>${escapeHtml(t.t_pskNotFoundErr)}</p>`; }
      else {
        controlsEl.innerHTML = `<p class="sm o">${escapeHtml(t.t_pskMatchedContact(match.contact.label))}</p>${ex}<button id=mb class="p ts">${escapeHtml(matching.length > 1 ? t.t_decryptAllBtn : t.t_decryptPskBtn)}</button>`;
        $('#mb', controlsEl).addEventListener('click', () => runBatch(matching, info, { psk: match.psk, extraPassword: (controlsEl.querySelector('#mx') as HTMLInputElement | null)?.value }));
      }
    } else if (getCredentialId()) {
      controlsEl.innerHTML = `${ex}<button id=mb class="p ts">${escapeHtml(matching.length > 1 ? t.t_decryptAllBtn : t.t_decryptWithKeyBtn)}</button>`;
      $('#mb', controlsEl).addEventListener('click', () => runBatch(matching, info, { extraPassword: (controlsEl.querySelector('#mx') as HTMLInputElement | null)?.value }));
    } else {
      controlsEl.innerHTML = `<p class=w>${escapeHtml(t.t_noPasskeyOnDevice)}</p>${ex}<button id=mr class="p t">${escapeHtml(t.t_restorePasskeyBtn)}</button>`;
      $('#mr', controlsEl).addEventListener('click', async () => {
        try {
          const { credentialId, secret } = await (await import('../webauthn.ts')).discoverPrfSecret();
          setIdentity(credentialId);
          await runBatch(matching, info, { secret, extraPassword: (controlsEl.querySelector('#mx') as HTMLInputElement | null)?.value });
        } catch (e: any) {
          resultDiv.innerHTML = `<p class="e t">${escapeHtml(t.t_restoreFailed(e.message || String(e)))}</p>`;
          resultDiv.classList.remove('h');
        }
      });
    }
  }

  async function runBatch(
    fragments: string[],
    info: PayloadInfo,
    creds: { password?: string; extraPassword?: string; secret?: Uint8Array; psk?: Uint8Array },
  ): Promise<void> {
    const btn = controlsEl.querySelector('button') as HTMLButtonElement | null;
    const orig = btn?.textContent || '';
    if (btn) { btn.disabled = true; btn.textContent = t.t_decryptingBtn; }
    try {
      let secret = creds.secret;
      if (info.isPasskey && !secret) secret = await (await import('../webauthn.ts')).getPrfSecret(getCredentialId()!);
      const full = { ...creds, secret };
      if (!info.isChunk) showDecryptedText(ctx, resultDiv, await decryptSingleText(fragments[0], info, full));
      else { await decryptAndStoreChunks(ctx, resultDiv, fragments, info, full); await renderPendingFiles(ctx, $('#ps', root)); }
    } catch {
      resultDiv.innerHTML = `<p class="e t">${escapeHtml(info.isPassword ? t.t_decryptFailedPwd : t.t_decryptFailedKey)}</p>`;
      resultDiv.classList.remove('h');
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = orig; }
    }
  }

  inputEl.addEventListener('input', () => { analyzeInput(); });
  await renderPendingFiles(ctx, $('#ps', root));
}

async function decryptSingleText(
  fragment: string,
  info: PayloadInfo,
  creds: { password?: string; extraPassword?: string; secret?: Uint8Array; psk?: Uint8Array },
): Promise<string> {
  const td = new TextDecoder();
  if (info.mode === MODE_PWD_V1) return (await import('../crypto-password.ts')).decryptPassword(fragment, creds.password || '');
  if (info.mode === MODE_P256_V1) return (await import('../crypto-passkey.ts')).decryptAsRecipient(fragment, creds.secret!);
  const v2 = await import('../crypto-v2.ts');
  if (info.mode === MODE_PWD_V2) return td.decode((await v2.decryptPasswordV2Bytes(fragment, creds.password || '')).data);
  if (info.mode === MODE_DENIABLE_V2) return v2.decryptDeniableV2(fragment, creds.password || '');
  if (info.mode === MODE_X25519_V2) return td.decode((await v2.decryptX25519V2Bytes(fragment, creds.secret!, creds.extraPassword)).data);
  if (info.mode === MODE_XWING_V2) return td.decode((await v2.decryptXWingV2Bytes(fragment, creds.secret!, creds.extraPassword)).data);
  if (info.mode === MODE_PSK_V2) return td.decode((await v2.decryptPskV2Bytes(fragment, creds.psk!, creds.extraPassword)).data);
  throw new Error('Bad mode');
}

async function decryptAndStoreChunks(
  ctx: AppContext,
  container: HTMLElement,
  fragments: string[],
  info: PayloadInfo,
  creds: { password?: string; extraPassword?: string; secret?: Uint8Array; psk?: Uint8Array },
): Promise<void> {
  const { t } = ctx;
  const { saveChunk, getProgress, isComplete, assembleFile, clearGroup } = await import('../chunk-store.ts');
  const keyCache = new Map<string, CryptoKey>();
  let lastGroupId = '';

  for (const frag of fragments) {
    const fInfo = inspectFragment(frag);
    if (fInfo.mode === MODE_CHUNK_PWD_V1 || fInfo.mode === MODE_CHUNK_P256_V1) {
      const ch = await import('../crypto-chunked.ts');
      const meta = fInfo.mode === MODE_CHUNK_PWD_V1
        ? await ch.decryptChunkPassword(frag, creds.password || '')
        : await ch.decryptChunkPasskey(frag, creds.secret!);
      await saveChunk(meta);
      lastGroupId = toBase64url(meta.groupId);
    } else {
      const v2 = await import('../crypto-v2.ts');
      const raw = fInfo.mode === MODE_PWD_V2
        ? (await v2.decryptPasswordV2Bytes(frag, creds.password || '', keyCache)).data
        : fInfo.mode === MODE_X25519_V2
          ? (await v2.decryptX25519V2Bytes(frag, creds.secret!, creds.extraPassword)).data
          : fInfo.mode === MODE_XWING_V2
            ? (await v2.decryptXWingV2Bytes(frag, creds.secret!, creds.extraPassword)).data
            : (await v2.decryptPskV2Bytes(frag, creds.psk!, creds.extraPassword)).data;
      const meta = v2.decodeChunkV2(raw);
      await saveChunk(meta);
      lastGroupId = toBase64url(meta.groupId);
    }
  }

  const progress = await getProgress(lastGroupId);
  if (await isComplete(lastGroupId)) {
    const file = await assembleFile(lastGroupId);
    if (file) renderFileReady(ctx, container, lastGroupId, file.blob, file.mimeType, file.fileName, progress, clearGroup);
  } else {
    const w = Math.min(20, Math.max(progress.total, 6));
    const f = progress.total ? Math.round((progress.have / progress.total) * w) : 0;
    container.innerHTML = `<hr><p><b>${escapeHtml(t.t_chunkProgress(progress.have, progress.total))}</b></p><p class="mn sm">[${'█'.repeat(f)}${'░'.repeat(w - f)}] ${progress.have}/${progress.total}</p><p class="sm m">${escapeHtml(t.t_missingChunks(progress.missing.map(i => `#${i + 1}`).join(', ')))}</p><div class=t><textarea id=mc2 rows=3 placeholder="${escapeHtml(t.t_pasteMoreChunksPlaceholder)}"></textarea><button id=am class=t>${escapeHtml(t.t_addMoreChunksBtn)}</button></div>`;
    container.classList.remove('h');
    $('#am', container).addEventListener('click', async () => {
      const more = extractFragments(($('#mc2', container) as HTMLTextAreaElement).value);
      if (!more.length) return;
      try { await decryptAndStoreChunks(ctx, container, more, info, creds); }
      catch { container.insertAdjacentHTML('beforeend', `<p class="e t">${escapeHtml(info.isPassword ? t.t_decryptFailedPwd : t.t_decryptFailedKey)}</p>`); }
    });
  }
}

function showDecryptedText(ctx: AppContext, container: HTMLElement, message: string): void {
  const { t } = ctx;
  container.innerHTML = `<hr><p class=l>${escapeHtml(t.t_decryptedMsgTitle)}</p><pre class=msg>${escapeHtml(message)}</pre><div class="r t"><button id=cm>${escapeHtml(t.t_copy)}</button><button id=rp>${escapeHtml(t.t_replyBtn)}</button><button id=hm>${escapeHtml(t.t_clear)}</button></div>`;
  container.classList.remove('h');
  const cm = $('#cm', container) as HTMLButtonElement;
  cm.addEventListener('click', () => copyWithFeedback(message, cm, t.t_copied));
  $('#rp', container).addEventListener('click', () => ctx.navigate('compose'));
  $('#hm', container).addEventListener('click', () => { container.innerHTML = ''; container.classList.add('h'); });
}

function renderFileReady(
  ctx: AppContext,
  container: HTMLElement,
  groupId: string,
  blob: Blob,
  mimeType: string,
  fileName: string | undefined,
  progress: { have: number; total: number },
  clearGroup: (id: string) => Promise<void>,
): void {
  const { t } = ctx;
  const canPreview = /^(image|audio|video)\//.test(mimeType);
  const ext = mimeType.split('/')[1]?.split(';')[0]?.replace(/[^a-z0-9]/gi, '') || 'bin';
  const downloadName = fileName || `bunny-hole.${ext}`;

  container.innerHTML = `<hr><p><b>${escapeHtml(t.t_fileReadyTitle)}</b>${fileName ? ` — <code>${escapeHtml(fileName)}</code>` : ''}</p><p class="sm m">${escapeHtml(mimeType)} · ${formatSize(blob.size)} (${progress.have}/${progress.total})</p><div class="r t"><button id=dl class=p>${escapeHtml(t.t_downloadBtn)}</button>${canPreview ? `<button id=pv>${escapeHtml(t.t_previewBtn)}</button>` : ''}<button id=cl>${escapeHtml(t.t_clearMemoryBtn)}</button></div><div id=pa class=t></div>`;
  container.classList.remove('h');

  $('#dl', container).addEventListener('click', () => {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = downloadName;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    URL.revokeObjectURL(url);
  });

  container.querySelector('#pv')?.addEventListener('click', () => {
    const area = $('#pa', container);
    const existing = area.querySelector('[src]') as HTMLMediaElement | HTMLImageElement | null;
    if (existing) URL.revokeObjectURL(existing.src);
    const url = URL.createObjectURL(blob);
    area.innerHTML = mimeType.startsWith('image/')
      ? `<img src="${url}" style=max-width:100%>`
      : mimeType.startsWith('audio/')
        ? `<audio controls src="${url}"></audio>`
        : `<video controls src="${url}" style=max-width:100%></video>`;
  });

  const cl = $('#cl', container) as HTMLButtonElement;
  cl.addEventListener('click', async () => { await clearGroup(groupId); cl.textContent = t.t_clearedBtn; cl.disabled = true; });
}

async function renderPendingFiles(ctx: AppContext, host: HTMLElement): Promise<void> {
  const { t } = ctx;
  try {
    const { cleanOldChunks, listPendingGroups, clearGroup } = await import('../chunk-store.ts');
    await cleanOldChunks().catch(() => {});
    const pending = await listPendingGroups();
    if (!pending.length) { host.innerHTML = ''; return; }
    host.innerHTML = `<hr><p class=l>${escapeHtml(t.t_pendingFilesTitle)}</p>${pending.map(g => `<div class=c><div><div class=sm><b>${escapeHtml(t.t_pendingFileItem(g.mimeType, g.have, g.total))}</b></div><div class="sm m">${g.missing.length ? escapeHtml(t.t_missingChunks(g.missing.map(i => `#${i + 1}`).join(', '))) : escapeHtml(t.t_fileReadyTitle)}</div></div><button class=dg data-gid="${escapeHtml(g.groupId)}">${escapeHtml(t.t_delete)}</button></div>`).join('')}`;
    host.querySelectorAll('.dg').forEach(btn => btn.addEventListener('click', async () => {
      await clearGroup((btn as HTMLElement).dataset.gid!);
      await renderPendingFiles(ctx, host);
    }));
  } catch { host.innerHTML = ''; }
}
