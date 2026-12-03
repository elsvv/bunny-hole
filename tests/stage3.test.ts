// tests/stage3.test.ts — Tests for Deniable Encryption (0x16) & Animated QR Air-Gap Protocol
import { describe, it } from 'node:test';
import { strict as assert } from 'node:assert';

import { encryptDeniableV2, decryptDeniableV2 } from '../src/crypto-v2.ts';
import { decodePayload } from '../src/encoding.ts';
import {
  encodeAnimatedQrFrames,
  parseAnimatedQrFrame,
  QrStreamAssembler,
} from '../src/qr-anim.ts';

describe('Stage 3 — Deniable Encryption (0x16)', () => {
  it('decrypts real message with real password and decoy message with decoy password', async () => {
    const frag = await encryptDeniableV2(
      'Координаты тайника: 55.7558, 37.6173',
      'real-pass-99',
      'Купить молоко и хлеб',
      'decoy-pass-11',
    );

    // Two slots must have identical byte length
    const { mode, parts } = decodePayload(frag);
    assert.equal(mode, 0x16);
    const slotLen = new DataView(parts[1].buffer, parts[1].byteOffset, 2).getUint16(0);
    assert.equal(parts[2].byteLength, slotLen * 2);

    const openReal = await decryptDeniableV2(frag, 'real-pass-99');
    assert.equal(openReal, 'Координаты тайника: 55.7558, 37.6173');

    const openDecoy = await decryptDeniableV2(frag, 'decoy-pass-11');
    assert.equal(openDecoy, 'Купить молоко и хлеб');

    // Wrong password fails cleanly
    await assert.rejects(() => decryptDeniableV2(frag, 'wrong-pass'));
  });

  it('rejects identical real and decoy passwords', async () => {
    await assert.rejects(
      () => encryptDeniableV2('secret', 'same', 'cover', 'same'),
      /different/,
    );
  });
});

describe('Stage 3 — Animated QR (Air-Gap) protocol', () => {
  it('keeps short payload as a single static QR frame', () => {
    const short = 'https://bh.example/#abc123';
    const frames = encodeAnimatedQrFrames(short, 220);
    assert.deepStrictEqual(frames, [short]);
    assert.equal(parseAnimatedQrFrame(frames[0]), null);
  });

  it('splits large payload and reassembles out-of-order with duplicates', () => {
    const payload = 'https://bh.example/#' + 'AbCdEf0123456789_-'.repeat(120);
    const frames = encodeAnimatedQrFrames(payload, 220);
    assert.ok(frames.length >= 10);

    const parsed0 = parseAnimatedQrFrame(frames[0]);
    assert.ok(parsed0);
    assert.equal(parsed0.index, 1);
    assert.equal(parsed0.total, frames.length);

    // Feed frames in reverse order with duplicates
    const assembler = new QrStreamAssembler();
    let finalRes: ReturnType<QrStreamAssembler['feed']> | null = null;
    const shuffled = [...frames].reverse();
    // Duplicate first two frames
    shuffled.splice(1, 0, shuffled[0]);

    for (const f of shuffled) {
      finalRes = assembler.feed(f);
      if (finalRes.done) break;
    }

    assert.ok(finalRes?.done);
    assert.equal(finalRes?.payload, payload);
  });

  it('resets automatically when a new Animated QR session starts mid-scan', () => {
    const p1 = 'A'.repeat(600);
    const p2 = 'B'.repeat(600);
    const f1 = encodeAnimatedQrFrames(p1, 200);
    const f2 = encodeAnimatedQrFrames(p2, 200);

    const assembler = new QrStreamAssembler();
    const r1 = assembler.feed(f1[0]);
    assert.equal(r1.done, false);
    assert.equal(r1.have, 1);

    // Now sender switches to p2
    assert.equal(assembler.feed(f2[2]).done, false);
    assert.equal(assembler.feed(f2[0]).done, false);
    const done = assembler.feed(f2[1]);
    assert.equal(done.done, true);
    assert.equal(done.payload, p2);
  });
});
