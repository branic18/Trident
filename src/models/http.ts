import * as https from 'https';

export type HttpResponse = {
  ok: boolean;
  status: number;
  bodyText: string;
};

type FetchLike = (
  input: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    signal?: AbortSignal;
  }
) => Promise<{
  ok: boolean;
  status: number;
  text: () => Promise<string>;
}>;

export async function httpPostJson(args: {
  url: string;
  headers: Record<string, string>;
  body: unknown;
  signal?: AbortSignal;
}): Promise<HttpResponse> {
  const bodyText = JSON.stringify(args.body);
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    ...args.headers,
  };

  const fetchImpl = (globalThis as { fetch?: unknown }).fetch as FetchLike | undefined;
  if (typeof fetchImpl === 'function') {
    const res = await fetchImpl(args.url, {
      method: 'POST',
      headers,
      body: bodyText,
      signal: args.signal,
    });
    return { ok: res.ok, status: res.status, bodyText: await res.text() };
  }

  return await httpsPostJsonFallback({
    url: args.url,
    headers,
    bodyText,
    signal: args.signal,
  });
}

async function httpsPostJsonFallback(args: {
  url: string;
  headers: Record<string, string>;
  bodyText: string;
  signal?: AbortSignal;
}): Promise<HttpResponse> {
  return await new Promise<HttpResponse>((resolve, reject) => {
    const u = new URL(args.url);
    const req = https.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port ? Number(u.port) : undefined,
        path: `${u.pathname}${u.search}`,
        method: 'POST',
        headers: {
          ...args.headers,
          'content-length': Buffer.byteLength(args.bodyText).toString(),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (d) => chunks.push(Buffer.isBuffer(d) ? d : Buffer.from(String(d))));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const status = typeof res.statusCode === 'number' ? res.statusCode : 0;
          resolve({ ok: status >= 200 && status < 300, status, bodyText: text });
        });
      }
    );

    req.on('error', reject);

    if (args.signal) {
      if (args.signal.aborted) {
        req.destroy(new Error('Aborted'));
        reject(new Error('Aborted'));
        return;
      }
      const onAbort = () => {
        req.destroy(new Error('Aborted'));
        reject(new Error('Aborted'));
      };
      args.signal.addEventListener('abort', onAbort, { once: true });
      req.on('close', () => args.signal?.removeEventListener('abort', onAbort));
    }

    req.write(args.bodyText);
    req.end();
  });
}
