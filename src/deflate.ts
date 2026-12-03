// src/deflate.ts — Native zero-dependency deflate-raw via Compression Streams API

async function readStream(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/** Compress only when CompressionStream is available and compression actually shrinks data. */
export async function maybeCompress(
  data: Uint8Array,
): Promise<{ data: Uint8Array; compressed: boolean }> {
  if (data.byteLength < 96 || typeof CompressionStream === 'undefined') {
    return { data, compressed: false };
  }
  try {
    const cs = new CompressionStream('deflate-raw');
    const writer = cs.writable.getWriter();
    writer.write(data as unknown as BufferSource);
    writer.close();
    const out = await readStream(cs.readable as ReadableStream<Uint8Array>);
    if (out.byteLength + 4 < data.byteLength) {
      return { data: out, compressed: true };
    }
  } catch {
    // fallback to uncompressed
  }
  return { data, compressed: false };
}

export async function decompressDeflate(data: Uint8Array): Promise<Uint8Array> {
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('DecompressionStream is not supported in this browser');
  }
  const ds = new DecompressionStream('deflate-raw');
  const writer = ds.writable.getWriter();
  writer.write(data as unknown as BufferSource);
  writer.close();
  return readStream(ds.readable as ReadableStream<Uint8Array>);
}
