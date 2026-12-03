// src/qr-anim.ts — Animated QR (Air-Gap protocol, player & native-first camera scanner)
import { renderQR } from './qr.ts';
import type { Dict } from './i18n/types.ts';

export const QR_FRAME_PREFIX = 'BHQ1:';
export const DEFAULT_FRAME_CHARS = 220;

export interface ParsedQrFrame {
  sessionId: string;
  index: number;
  total: number;
  slice: string;
}

function sessionTag(payload: string): string {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < payload.length; i++) {
    h ^= payload.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return (h & 0xffff).toString(16).padStart(4, '0');
}

export function encodeAnimatedQrFrames(payload: string, maxSliceChars = DEFAULT_FRAME_CHARS): string[] {
  if (payload.length <= maxSliceChars) return [payload];
  const sid = sessionTag(payload);
  const total = Math.ceil(payload.length / maxSliceChars);
  const frames: string[] = [];
  for (let i = 0; i < total; i++) {
    frames.push(`${QR_FRAME_PREFIX}${sid}:${i + 1}/${total}:${payload.slice(i * maxSliceChars, (i + 1) * maxSliceChars)}`);
  }
  return frames;
}

export function parseAnimatedQrFrame(raw: string): ParsedQrFrame | null {
  if (!raw.startsWith(QR_FRAME_PREFIX)) return null;
  const rest = raw.slice(QR_FRAME_PREFIX.length);
  const c1 = rest.indexOf(':');
  if (c1 < 1) return null;
  const sessionId = rest.slice(0, c1);
  const afterSid = rest.slice(c1 + 1);
  const c2 = afterSid.indexOf(':');
  if (c2 < 1) return null;
  const [idxStr, totStr] = afterSid.slice(0, c2).split('/');
  const index = Number.parseInt(idxStr, 10);
  const total = Number.parseInt(totStr, 10);
  if (!Number.isFinite(index) || !Number.isFinite(total) || total < 1 || index < 1 || index > total) return null;
  return { sessionId, index, total, slice: afterSid.slice(c2 + 1) };
}

export class QrStreamAssembler {
  private sessionId = '';
  private total = 0;
  private parts = new Map<number, string>();

  feed(raw: string): { done: boolean; payload?: string; have: number; total: number } {
    const frame = parseAnimatedQrFrame(raw);
    if (!frame) return { done: true, payload: raw, have: 1, total: 1 };
    if (frame.sessionId !== this.sessionId || frame.total !== this.total) {
      this.sessionId = frame.sessionId;
      this.total = frame.total;
      this.parts.clear();
    }
    this.parts.set(frame.index, frame.slice);
    if (this.parts.size === this.total) {
      let out = '';
      for (let i = 1; i <= this.total; i++) out += this.parts.get(i) || '';
      return { done: true, payload: out, have: this.total, total: this.total };
    }
    return { done: false, have: this.parts.size, total: this.total };
  }

  reset(): void {
    this.sessionId = '';
    this.total = 0;
    this.parts.clear();
  }
}

export function mountAnimatedQrPlayer(container: HTMLElement, payload: string, t: Dict): () => void {
  const frames = encodeAnimatedQrFrames(payload);
  if (frames.length === 1) {
    container.innerHTML = `<canvas></canvas>`;
    renderQR(container.querySelector('canvas')!, frames[0], 5);
    return () => {};
  }

  let idx = 0;
  let fps = 5;
  let playing = true;
  let timer: number | undefined;

  container.innerHTML = `<div class=bx><canvas></canvas><div class="r b ts"><span class="sm mn" id=qc></span><div class=r><button id=qp>${t.t_qrPause}</button><select id=qf style=width:auto><option value=2>2 FPS</option><option value=5 selected>5 FPS</option><option value=8>8 FPS</option></select></div></div></div>`;

  const canvas = container.querySelector('canvas')!;
  const counterEl = container.querySelector('#qc')!;
  const playBtn = container.querySelector('#qp') as HTMLButtonElement;
  const fpsSel = container.querySelector('#qf') as HTMLSelectElement;

  const stop = () => { if (timer !== undefined) { clearInterval(timer); timer = undefined; } };
  const draw = () => {
    renderQR(canvas, frames[idx], 5);
    counterEl.textContent = t.t_qrFrameCounter(idx + 1, frames.length);
  };
  const start = () => {
    stop();
    timer = window.setInterval(() => {
      if (!container.isConnected) { stop(); return; }
      idx = (idx + 1) % frames.length;
      draw();
    }, Math.round(1000 / fps));
  };

  playBtn.addEventListener('click', () => {
    playing = !playing;
    playBtn.textContent = playing ? t.t_qrPause : t.t_qrPlay;
    if (playing) start(); else stop();
  });
  fpsSel.addEventListener('change', () => {
    fps = Number(fpsSel.value) || 5;
    if (playing) start();
  });

  draw();
  start();
  return stop;
}

interface QrDetectorLike {
  detect(source: ImageBitmapSource): Promise<Array<{ rawValue: string }>>;
}

async function createQrDetector(): Promise<QrDetectorLike> {
  const NativeBD = (globalThis as any).BarcodeDetector;
  if (NativeBD) {
    try {
      const fmts: string[] | undefined = await NativeBD.getSupportedFormats?.();
      if (!fmts || fmts.includes('qr_code')) return new NativeBD({ formats: ['qr_code'] });
    } catch { /* fallback */ }
  }
  const { BarcodeDetector } = await import('qr/decode.js');
  return new BarcodeDetector({ formats: ['qr_code'] });
}

export function mountQrScanner(
  container: HTMLElement,
  t: Dict,
  onComplete: (payload: string) => void,
): () => void {
  let stopped = false;
  let stream: MediaStream | null = null;
  let rafTimer: number | undefined;
  const assembler = new QrStreamAssembler();

  container.innerHTML = `<div class=bx><p id=ss class="sm m">${t.t_qrStartingCamera}</p><video id=sv playsinline muted style="width:100%;max-height:320px;background:#000;margin-top:.4rem;display:none"></video><p id=sp class="mn sm ts"></p><div class="r ts"><button id=sx>${t.t_qrStopCamera}</button><label class=sm style=cursor:pointer><span class=g>${t.t_qrScanImageFile}</span><input type=file id=si accept="image/*" class=h></label></div></div>`;

  const statusEl = container.querySelector('#ss')!;
  const progEl = container.querySelector('#sp')!;
  const videoEl = container.querySelector('#sv') as HTMLVideoElement;
  const imgInput = container.querySelector('#si') as HTMLInputElement;

  const stop = () => {
    stopped = true;
    if (rafTimer !== undefined) { clearTimeout(rafTimer); rafTimer = undefined; }
    if (stream) { for (const tr of stream.getTracks()) tr.stop(); stream = null; }
    container.innerHTML = '';
  };

  container.querySelector('#sx')!.addEventListener('click', stop);

  const capCanvas = document.createElement('canvas');
  const capCtx = capCanvas.getContext('2d', { willReadFrequently: true })!;
  let detectorPromise: Promise<QrDetectorLike> | null = null;
  const getDetector = () => (detectorPromise ??= createQrDetector());

  const handleDecoded = (raw: string): boolean => {
    const res = assembler.feed(raw);
    if (res.done && res.payload !== undefined) {
      const finalPayload = res.payload;
      stop();
      onComplete(finalPayload);
      return true;
    }
    const w = Math.min(20, Math.max(res.total, 6));
    const f = Math.round((res.have / res.total) * w);
    progEl.textContent = `[${'█'.repeat(f)}${'░'.repeat(w - f)}] ${t.t_qrScanProgress(res.have, res.total)}`;
    return false;
  };

  imgInput.addEventListener('change', async () => {
    const file = imgInput.files?.[0];
    if (!file) return;
    try {
      const detector = await getDetector();
      const bmp = await createImageBitmap(file);
      capCanvas.width = bmp.width;
      capCanvas.height = bmp.height;
      capCtx.drawImage(bmp, 0, 0);
      bmp.close();
      const hits = await detector.detect(capCanvas);
      if (hits.length && hits[0].rawValue) handleDecoded(hits[0].rawValue);
      else statusEl.textContent = t.t_qrNoQrInImage;
    } catch (e: any) {
      statusEl.textContent = t.t_qrCameraError(e.message || String(e));
    }
  });

  (async () => {
    try {
      if (!navigator.mediaDevices?.getUserMedia) throw new Error('HTTPS/localhost required');
      const detector = await getDetector();
      if (stopped) return;
      stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
      if (stopped) { stop(); return; }
      videoEl.srcObject = stream;
      videoEl.style.display = 'block';
      await videoEl.play();
      statusEl.textContent = t.t_qrScanHint;

      const tick = async () => {
        if (stopped || !container.isConnected) { stop(); return; }
        if (videoEl.readyState >= 2 && videoEl.videoWidth > 0) {
          const w = Math.min(videoEl.videoWidth, 960);
          capCanvas.width = w;
          capCanvas.height = Math.round(videoEl.videoHeight * (w / videoEl.videoWidth));
          capCtx.drawImage(videoEl, 0, 0, capCanvas.width, capCanvas.height);
          try {
            for (const hit of await detector.detect(capCanvas)) {
              if (hit.rawValue && handleDecoded(hit.rawValue)) return;
            }
          } catch { /* ignore */ }
        }
        rafTimer = window.setTimeout(tick, 90);
      };
      tick();
    } catch (e: any) {
      if (!stopped) statusEl.textContent = t.t_qrCameraError(e.message || String(e));
    }
  })();

  return stop;
}
