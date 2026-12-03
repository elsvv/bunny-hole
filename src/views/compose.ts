// src/views/compose.ts — Lazy Compose view (contacts.ts loaded ONLY if user has contacts!)
import type { AppContext, NavOpts } from './context.ts';
import { $, escapeHtml, formatSize, copyWithFeedback, generatePassphrase, algTag, canNativeShare, shareOrCopy } from '../dom.ts';
import { getContactsCountFast, type ContactKey, type KeyAlg } from '../profile.ts';
import type { Contact } from '../contacts.ts';
import { fromBase64url } from '../encoding.ts';
import type { ImageQuality } from '../compress.ts';

const MAX_MESSAGE_BYTES = 44_000;
const CHUNK_DATA_SIZE = 42_000;
const ALG_ORDER: KeyAlg[] = ['xwing', 'psk', 'x25519', 'p256'];

interface PendingFile {
  data: Uint8Array;
  mimeType: string;
  name: string;
  originalSize: number;
  compressedSize: number;
}

const sortKeys = (keys: ContactKey[]) =>
  [...keys].sort((a, b) => ALG_ORDER.indexOf(a.alg) - ALG_ORDER.indexOf(b.alg));

export async function renderCompose(ctx: AppContext, opts?: NavOpts): Promise<void> {
  const { root, t } = ctx;
  const contacts: Contact[] = getContactsCountFast() > 0
    ? (await import('../contacts.ts')).getContacts()
    : [];
  let contentKind: 'text' | 'file' = 'text';
  let pendingFile: PendingFile | null = null;
  let lastRawFile: File | null = null;

  const hasContacts = contacts.length > 0;
  const defaultMode: 'contact' | 'password' = hasContacts ? 'contact' : 'password';

  root.innerHTML = `
    <div class=sg>
      <button id=tt class=a>${escapeHtml(t.t_tabText)}</button>
      <button id=tf>${escapeHtml(t.t_tabFile)}</button>
    </div>
    <div id=pt>
      <textarea id=mg placeholder="${escapeHtml(t.t_msgPlaceholder)}"></textarea>
      <div class="r b"><small id=cc class=m>${escapeHtml(t.t_bytesCounter(0, MAX_MESSAGE_BYTES))}</small></div>
    </div>
    <div id=pf class=h>
      <div class=bx>
        <p class=m>${escapeHtml(t.t_dropHint)}</p>
        <div class="r ts">
          <input type=file id=fi>
          <select id=iq class=h>
            <option value=high>${escapeHtml(t.t_qualityHigh)}</option>
            <option value=medium>${escapeHtml(t.t_qualityMedium)}</option>
            <option value=low>${escapeHtml(t.t_qualityLow)}</option>
          </select>
          <button id=cf class=h>${escapeHtml(t.t_clear)}</button>
        </div>
        <div id=fn class=h></div>
      </div>
    </div>
    <hr>
    <p class=l>${escapeHtml(t.t_protectHow)}</p>
    <div class=rg>
      <label class="${hasContacts ? '' : 'm'}">
        <input type=radio name=md value=contact ${defaultMode === 'contact' ? 'checked' : ''} ${hasContacts ? '' : 'disabled'}>
        <b>${escapeHtml(t.t_modeContact)}</b>
        ${hasContacts ? '' : `<small class=m> — <a href=# id=gac style=color:inherit>${escapeHtml(t.t_addContactLinkText)}</a></small>`}
      </label>
      <label>
        <input type=radio name=md value=password ${defaultMode === 'password' ? 'checked' : ''}>
        <b>${escapeHtml(t.t_modePassword)}</b>
        <small class=m> — ${escapeHtml(t.t_modePasswordHint)}</small>
      </label>
    </div>
    <div id=mf class=t></div>
    <details class=t>
      <summary class=m>${escapeHtml(t.t_cryptoSettings)}</summary>
      <div id=cd class="s ts"></div>
    </details>
    <div class="r t"><button id=eb class=p>${escapeHtml(t.t_encryptBtn)}</button></div>
    <div id=rs class=h></div>
  `;

  const msgEl = $('#mg', root) as HTMLTextAreaElement;
  const charCountEl = $('#cc', root);
  const textPanel = $('#pt', root);
  const filePanel = $('#pf', root);
  const tabTextBtn = $('#tt', root) as HTMLButtonElement;
  const tabFileBtn = $('#tf', root) as HTMLButtonElement;
  const fileInput = $('#fi', root) as HTMLInputElement;
  const qualitySel = $('#iq', root) as HTMLSelectElement;
  const clearFileBtn = $('#cf', root) as HTMLButtonElement;
  const fileInfoEl = $('#fn', root);
  const cryptoDetailsEl = $('#cd', root);
  const encryptBtn = $('#eb', root) as HTMLButtonElement;
  const resultDiv = $('#rs', root);

  function switchKind(kind: 'text' | 'file'): void {
    contentKind = kind;
    tabTextBtn.classList.toggle('a', kind === 'text');
    tabFileBtn.classList.toggle('a', kind === 'file');
    textPanel.classList.toggle('h', kind !== 'text');
    filePanel.classList.toggle('h', kind !== 'file');
    resultDiv.classList.add('h');
    root.querySelector('#dw')?.classList.toggle('h', kind === 'file');
  }

  tabTextBtn.addEventListener('click', () => switchKind('text'));
  tabFileBtn.addEventListener('click', () => switchKind('file'));
  root.querySelector('#gac')?.addEventListener('click', (e) => { e.preventDefault(); ctx.navigate('contacts'); });

  msgEl.addEventListener('input', () => {
    const len = new TextEncoder().encode(msgEl.value).length;
    charCountEl.textContent = t.t_bytesCounter(len, MAX_MESSAGE_BYTES);
    charCountEl.classList.toggle('e', len > MAX_MESSAGE_BYTES);
  });

  async function attachFile(file: File): Promise<void> {
    lastRawFile = file;
    switchKind('file');
    clearFileBtn.classList.remove('h');
    fileInfoEl.classList.remove('h');
    fileInfoEl.innerHTML = `<p class=m>${escapeHtml(t.t_processingFile)}</p>`;
    try {
      const { shouldCompress, compressImage, fileToUint8Array } = await import('../compress.ts');
      const isImg = shouldCompress(file);
      qualitySel.classList.toggle('h', !isImg);
      if (isImg) {
        const res = await compressImage(file, qualitySel.value as ImageQuality);
        const outName = res.mimeType === 'image/webp' ? file.name.replace(/\.[^.]+$/, '.webp') : file.name;
        pendingFile = { data: res.data, mimeType: res.mimeType, name: outName, originalSize: res.originalSize, compressedSize: res.compressedSize };
        const chunks = Math.max(1, Math.ceil(res.compressedSize / CHUNK_DATA_SIZE));
        fileInfoEl.innerHTML = `<p class=t><b>${escapeHtml(outName)}</b></p><p class=sm>${escapeHtml(t.t_compressedInfo(formatSize(res.originalSize), formatSize(res.compressedSize)))}</p><p class="sm m">${escapeHtml(t.t_fileMeta(res.mimeType, chunks))}</p>${res.compressedSize > 250_000 ? `<p class="w t">${escapeHtml(t.t_largeFileWarn)}</p>` : ''}`;
      } else {
        const data = await fileToUint8Array(file);
        const mimeType = file.type || 'application/octet-stream';
        pendingFile = { data, mimeType, name: file.name, originalSize: file.size, compressedSize: file.size };
        const chunks = Math.max(1, Math.ceil(data.length / CHUNK_DATA_SIZE));
        fileInfoEl.innerHTML = `<p class=t><b>${escapeHtml(file.name)}</b></p><p class=sm>${escapeHtml(t.t_fileSizeInfo(formatSize(file.size)))}</p><p class="sm m">${escapeHtml(t.t_fileMeta(mimeType, chunks))}</p>${file.size > 250_000 ? `<p class="w t">${escapeHtml(t.t_largeFileWarn)}</p>` : ''}`;
      }
    } catch (e: any) {
      fileInfoEl.innerHTML = `<p class=e>${escapeHtml(e.message || String(e))}</p>`;
      pendingFile = null;
    }
  }

  fileInput.addEventListener('change', () => { const f = fileInput.files?.[0]; if (f) attachFile(f); });
  qualitySel.addEventListener('change', () => { if (lastRawFile) attachFile(lastRawFile); });
  clearFileBtn.addEventListener('click', () => {
    fileInput.value = ''; pendingFile = null; lastRawFile = null;
    fileInfoEl.classList.add('h'); fileInfoEl.innerHTML = '';
    clearFileBtn.classList.add('h'); qualitySel.classList.add('h');
  });

  root.addEventListener('dragover', (e) => e.preventDefault());
  root.addEventListener('drop', (e) => { const f = e.dataTransfer?.files?.[0]; if (f) { e.preventDefault(); attachFile(f); } });
  msgEl.addEventListener('paste', (e) => {
    for (const item of e.clipboardData?.items || []) {
      if (item.kind === 'file') { const f = item.getAsFile(); if (f) { e.preventDefault(); attachFile(f); return; } }
    }
  });

  const getSelectedContact = () => {
    const cid = (root.querySelector('#rc') as HTMLSelectElement | null)?.value;
    return contacts.find(c => c.id === cid);
  };

  function updateCryptoDetails(): void {
    const mode = (root.querySelector('input[name=md]:checked') as HTMLInputElement)?.value;
    if (mode === 'password') {
      cryptoDetailsEl.innerHTML = `
        <p class="sm m">${escapeHtml(t.t_algPwdV2Desc)}</p>
        <div id=dw class="${contentKind === 'file' ? 'h' : ''}">
          <label class=sm><input type=checkbox id=ud> ${escapeHtml(t.t_deniableToggle)}</label>
          <div id=df class="s h ts">
            <p class="sm m">${escapeHtml(t.t_deniableHint)}</p>
            <div class=r><input type=password id=dp placeholder="${escapeHtml(t.t_decoyPasswordPlaceholder)}" autocomplete=new-password><button id=gdp>${escapeHtml(t.t_generatePassword)}</button></div>
            <textarea id=dm rows=3 placeholder="${escapeHtml(t.t_decoyMsgPlaceholder)}"></textarea>
          </div>
        </div>
      `;
      const denChk = $('#ud', cryptoDetailsEl) as HTMLInputElement;
      const denFields = $('#df', cryptoDetailsEl);
      const decoyPwd = $('#dp', cryptoDetailsEl) as HTMLInputElement;
      denChk.addEventListener('change', () => denFields.classList.toggle('h', !denChk.checked));
      $('#gdp', cryptoDetailsEl).addEventListener('click', () => {
        decoyPwd.value = generatePassphrase(); decoyPwd.type = 'text'; decoyPwd.focus(); decoyPwd.select();
      });
      return;
    }

    const contact = getSelectedContact();
    if (!contact) { cryptoDetailsEl.innerHTML = ''; return; }
    const keys = sortKeys(contact.keys);
    cryptoDetailsEl.innerHTML = `
      <label class="sm m" for=as>${escapeHtml(t.t_algSelectLabel)}</label>
      <select id=as>${keys.map(k => `<option value=${k.alg}>${escapeHtml(t.t_algName(k.alg))}</option>`).join('')}</select>
      <div id=tw>
        <label class=sm><input type=checkbox id=ue> ${escapeHtml(t.t_extraPwdToggle)}</label>
        <div id=er class="r h ts"><input type=password id=ep placeholder="${escapeHtml(t.t_extraPwdPlaceholder)}" autocomplete=new-password><button id=gep>${escapeHtml(t.t_generatePassword)}</button></div>
      </div>
    `;
    const algSel = $('#as', cryptoDetailsEl) as HTMLSelectElement;
    const twofaWrap = $('#tw', cryptoDetailsEl);
    const useExtraChk = $('#ue', cryptoDetailsEl) as HTMLInputElement;
    const extraRow = $('#er', cryptoDetailsEl);
    const extraInput = $('#ep', cryptoDetailsEl) as HTMLInputElement;

    const sync2fa = () => {
      const legacy = algSel.value === 'p256';
      twofaWrap.classList.toggle('h', legacy);
      if (legacy) { useExtraChk.checked = false; extraRow.classList.add('h'); }
    };
    algSel.addEventListener('change', sync2fa);
    sync2fa();
    useExtraChk.addEventListener('change', () => { extraRow.classList.toggle('h', !useExtraChk.checked); if (useExtraChk.checked) extraInput.focus(); });
    $('#gep', cryptoDetailsEl).addEventListener('click', () => {
      extraInput.value = generatePassphrase(); extraInput.type = 'text'; extraInput.focus(); extraInput.select();
    });
  }

  function updateModeFields(): void {
    const mode = (root.querySelector('input[name=md]:checked') as HTMLInputElement)?.value;
    const container = $('#mf', root);
    if (mode === 'password') {
      container.innerHTML = `<div class=r><input type=password id=pw placeholder="${escapeHtml(t.t_passwordPlaceholder)}" autocomplete=new-password><button id=tp>${escapeHtml(t.t_showPassword)}</button><button id=gp>${escapeHtml(t.t_generatePassword)}</button></div>`;
      const pwdInput = $('#pw', container) as HTMLInputElement;
      const toggleBtn = $('#tp', container) as HTMLButtonElement;
      toggleBtn.addEventListener('click', () => {
        const show = pwdInput.type === 'text';
        pwdInput.type = show ? 'password' : 'text';
        toggleBtn.textContent = show ? t.t_showPassword : t.t_hidePassword;
      });
      $('#gp', container).addEventListener('click', () => {
        pwdInput.value = generatePassphrase(); pwdInput.type = 'text'; toggleBtn.textContent = t.t_hidePassword; pwdInput.focus(); pwdInput.select();
      });
      pwdInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') handleEncrypt(); });
    } else if (!contacts.length) {
      container.innerHTML = `<p class=e>${escapeHtml(t.t_noContactsErr)}</p>`;
    } else {
      container.innerHTML = `<select id=rc>${contacts.map(c => {
        const k = sortKeys(c.keys)[0];
        const sel = opts?.contactId && c.id === opts.contactId ? ' selected' : '';
        return `<option value="${escapeHtml(c.id)}"${sel}>${escapeHtml(c.label)}${c.verified ? ' ✓' : ''}${k ? ` [${algTag(k.alg)}]` : ''}</option>`;
      }).join('')}</select>`;
      $('#rc', container).addEventListener('change', updateCryptoDetails);
    }
    updateCryptoDetails();
  }

  root.querySelectorAll('input[name=md]').forEach(el => el.addEventListener('change', updateModeFields));
  updateModeFields();

  const showResult = (html: string) => { resultDiv.innerHTML = html; resultDiv.classList.remove('h'); };

  async function handleEncrypt(): Promise<void> {
    const mode = (root.querySelector('input[name=md]:checked') as HTMLInputElement)?.value;
    const isFile = contentKind === 'file';
    if (isFile && !pendingFile) return;
    if (!isFile) {
      if (!msgEl.value) return;
      const len = new TextEncoder().encode(msgEl.value).length;
      if (len > MAX_MESSAGE_BYTES) { showResult(`<p class="e t">${escapeHtml(t.t_msgTooLarge(len, MAX_MESSAGE_BYTES))}</p>`); return; }
    }

    let password = '';
    let selectedAlg: KeyAlg = 'p256';
    let selectedPubB64 = '';
    let extraPassword: string | undefined;

    if (mode === 'password') {
      password = ($('#pw', root) as HTMLInputElement).value;
      if (!password) { showResult(`<p class="e t">${escapeHtml(t.t_enterPasswordErr)}</p>`); return; }
    } else {
      const contact = getSelectedContact();
      const chosen = (root.querySelector('#as') as HTMLSelectElement | null)?.value as KeyAlg | undefined;
      const key = (chosen && contact?.keys.find(k => k.alg === chosen)) || (contact ? sortKeys(contact.keys)[0] : undefined);
      if (!key) { showResult(`<p class="e t">${escapeHtml(t.t_noContactsErr)}</p>`); return; }
      selectedAlg = key.alg;
      selectedPubB64 = key.pub;
      if ((root.querySelector('#ue') as HTMLInputElement | null)?.checked && selectedAlg !== 'p256') {
        extraPassword = (root.querySelector('#ep') as HTMLInputElement | null)?.value || '';
        if (!extraPassword) { showResult(`<p class="e t">${escapeHtml(t.t_extraPwdRequiredErr)}</p>`); return; }
      }
    }

    encryptBtn.disabled = true;
    encryptBtn.textContent = t.t_encryptingBtn;
    try {
      const base = `${location.origin}${location.pathname}`;
      const needsPwdHint = mode === 'password' || !!extraPassword;

      if (!isFile) {
        const msgBytes = new TextEncoder().encode(msgEl.value);
        let fragment: string;
        if (mode === 'password') {
          if ((root.querySelector('#ud') as HTMLInputElement | null)?.checked) {
            const decoyPwd = (root.querySelector('#dp') as HTMLInputElement | null)?.value || '';
            const decoyMsg = (root.querySelector('#dm') as HTMLTextAreaElement | null)?.value || '';
            if (!decoyPwd || !decoyMsg) { showResult(`<p class="e t">${escapeHtml(t.t_deniableFieldsRequiredErr)}</p>`); return; }
            if (decoyPwd === password) { showResult(`<p class="e t">${escapeHtml(t.t_deniableSamePwdErr)}</p>`); return; }
            fragment = await (await import('../crypto-v2.ts')).encryptDeniableV2(msgEl.value, password, decoyMsg, decoyPwd);
          } else {
            fragment = await (await import('../crypto-v2.ts')).encryptPasswordV2Bytes(msgBytes, password);
          }
        } else if (selectedAlg === 'xwing' || selectedAlg === 'x25519' || selectedAlg === 'psk') {
          const v2 = await import('../crypto-v2.ts');
          const keyBytes = fromBase64url(selectedPubB64);
          fragment = selectedAlg === 'xwing'
            ? await v2.encryptXWingV2Bytes(msgBytes, keyBytes, { extraPassword })
            : selectedAlg === 'x25519'
              ? await v2.encryptX25519V2Bytes(msgBytes, keyBytes, { extraPassword })
              : await v2.encryptPskV2Bytes(msgBytes, keyBytes, { extraPassword });
        } else {
          const pk = await import('../crypto-passkey.ts');
          fragment = await pk.encryptForRecipient(msgEl.value, await pk.importPublicKey(fromBase64url(selectedPubB64)));
        }

        const url = `${base}#${fragment}`;
        const qrLbl = url.length > 220 ? t.t_showAnimQr : t.t_showQr;
        showResult(`
          <hr><p class=l>${escapeHtml(t.t_encryptedLinkTitle)}</p>
          <div class=r>
            <input type=text value="${escapeHtml(url)}" readonly class=mn>
            ${canNativeShare() ? `<button id=srb class=p>${escapeHtml(t.t_shareBtn)}</button>` : ''}
            <button id=cpb>${escapeHtml(t.t_copyLink)}</button>
          </div>
          <div class="r ts"><button id=qtb>${escapeHtml(qrLbl)}</button><button id=crb>${escapeHtml(t.t_clear)}</button></div>
          <div id=mqw class="h ts"></div>
          ${needsPwdHint ? `<p class="w t">${escapeHtml(t.t_passwordSeparateWarn)}</p>` : ''}
        `);

        const srb = resultDiv.querySelector('#srb') as HTMLButtonElement | null;
        srb?.addEventListener('click', () => shareOrCopy({ title: 'Bunny Hole', text: t.t_shareMsgText, url }, srb, t.t_copied));
        const cpb = $('#cpb', resultDiv) as HTMLButtonElement;
        cpb.addEventListener('click', () => copyWithFeedback(url, cpb, t.t_copied));

        const qtb = $('#qtb', resultDiv) as HTMLButtonElement;
        const mqw = $('#mqw', resultDiv);
        let stopQr: (() => void) | null = null;
        qtb.addEventListener('click', async () => {
          if (mqw.classList.contains('h')) {
            mqw.classList.remove('h'); qtb.textContent = t.t_hideQr;
            stopQr = (await import('../qr-anim.ts')).mountAnimatedQrPlayer(mqw, url, t);
          } else {
            stopQr?.(); stopQr = null; mqw.innerHTML = ''; mqw.classList.add('h'); qtb.textContent = qrLbl;
          }
        });
        $('#crb', resultDiv).addEventListener('click', () => {
          stopQr?.(); msgEl.value = ''; charCountEl.textContent = t.t_bytesCounter(0, MAX_MESSAGE_BYTES);
          resultDiv.classList.add('h'); resultDiv.innerHTML = '';
        });
      } else {
        let fragments: string[];
        if (mode === 'password') {
          fragments = await (await import('../crypto-v2.ts')).encryptFileV2(pendingFile!.data, pendingFile!.mimeType, pendingFile!.name, 'password', { password });
        } else if (selectedAlg !== 'p256') {
          fragments = await (await import('../crypto-v2.ts')).encryptFileV2(pendingFile!.data, pendingFile!.mimeType, pendingFile!.name, selectedAlg, { keyBytes: fromBase64url(selectedPubB64), extraPassword });
        } else {
          const [{ encryptChunksPasskey }, { importPublicKey }] = await Promise.all([import('../crypto-chunked.ts'), import('../crypto-passkey.ts')]);
          fragments = await encryptChunksPasskey(pendingFile!.data, pendingFile!.mimeType, await importPublicKey(fromBase64url(selectedPubB64)));
        }
        const joined = fragments.map(f => `${base}#${f}`).join('\n');
        showResult(`
          <hr><p class=l>${escapeHtml(t.t_generatedLinksTitle(fragments.length))}</p>
          <textarea readonly rows=6 class=mn>${escapeHtml(joined)}</textarea>
          <div class="r ts"><button id=cpa>${escapeHtml(t.t_copyAllLinks)}</button><button id=fqb>${escapeHtml(t.t_showAnimQr)}</button><button id=crb>${escapeHtml(t.t_clear)}</button></div>
          <div id=fqw class="h ts"></div>
          <p class="w t">${escapeHtml(t.t_sendAllLinksWarn)}</p>
          ${needsPwdHint ? `<p class="w t">${escapeHtml(t.t_passwordSeparateWarn)}</p>` : ''}
        `);
        const cpa = $('#cpa', resultDiv) as HTMLButtonElement;
        cpa.addEventListener('click', () => copyWithFeedback(joined, cpa, t.t_copied));
        const fqb = $('#fqb', resultDiv) as HTMLButtonElement;
        const fqw = $('#fqw', resultDiv);
        let stopFq: (() => void) | null = null;
        fqb.addEventListener('click', async () => {
          if (fqw.classList.contains('h')) {
            fqw.classList.remove('h'); fqb.textContent = t.t_hideQr;
            stopFq = (await import('../qr-anim.ts')).mountAnimatedQrPlayer(fqw, joined, t);
          } else {
            stopFq?.(); stopFq = null; fqw.innerHTML = ''; fqw.classList.add('h'); fqb.textContent = t.t_showAnimQr;
          }
        });
        $('#crb', resultDiv).addEventListener('click', () => { stopFq?.(); resultDiv.classList.add('h'); resultDiv.innerHTML = ''; });
      }
    } catch (e: any) {
      showResult(`<p class="e t">${escapeHtml(e.message || String(e))}</p>`);
    } finally {
      encryptBtn.disabled = false;
      encryptBtn.textContent = t.t_encryptBtn;
    }
  }

  encryptBtn.addEventListener('click', handleEncrypt);
}
