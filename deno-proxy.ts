// Deno Deploy proxy: verifies Firebase ID tokens, calls HuggingFace FLUX.1-schnell
const FIREBASE_PROJECT_ID = 'fliply-4cc72';
const HF_TOKEN = Deno.env.get('HF_TOKEN') ?? '';
const HF_API_URL =
  'https://api-inference.huggingface.co/models/black-forest-labs/FLUX.1-schnell';
const JWKS_URL =
  'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';

function base64UrlToBytes(b64: string): Uint8Array {
  const padded = b64.replace(/-/g, '+').replace(/_/g, '/').padEnd(
    b64.length + ((4 - (b64.length % 4)) % 4), '=',
  );
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

async function verifyFirebaseToken(token: string): Promise<boolean> {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return false;
    const header = JSON.parse(atob(parts[0].replace(/-/g, '+').replace(/_/g, '/')));
    const payload = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')));
    const now = Math.floor(Date.now() / 1000);
    if (payload.exp <= now || payload.aud !== FIREBASE_PROJECT_ID) return false;
    if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) return false;
    if (!payload.sub) return false;
    const { keys } = await fetch(JWKS_URL).then(r => r.json()) as { keys: JsonWebKey[] };
    const keyData = keys.find((k: any) => k.kid === header.kid);
    if (!keyData) return false;
    const cryptoKey = await crypto.subtle.importKey(
      'jwk', keyData, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify'],
    );
    return await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5', cryptoKey,
      base64UrlToBytes(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
    );
  } catch { return false; }
}

Deno.serve(async (req: Request) => {
  if (req.method !== 'POST') return Response.json({ error: 'Method not allowed' }, { status: 405 });

  const auth = req.headers.get('Authorization') ?? '';
  if (!auth.startsWith('Bearer ') || !(await verifyFirebaseToken(auth.slice(7)))) {
    return Response.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const { prompt } = await req.json().catch(() => ({ prompt: null }));
  if (!prompt || typeof prompt !== 'string' || !prompt.trim()) {
    return Response.json({ error: 'Missing prompt' }, { status: 400 });
  }

  if (!HF_TOKEN) return Response.json({ error: 'HF_TOKEN not configured' }, { status: 500 });

  const hfRes = await fetch(HF_API_URL, {
    method: 'POST',
    headers: { Authorization: `Bearer ${HF_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ inputs: prompt.trim(), parameters: { num_inference_steps: 4 } }),
  });

  if (hfRes.status === 503) return Response.json({ error: 'Model is loading', retryAfterMs: 5000 }, { status: 503 });
  if (hfRes.status === 429) return Response.json({ error: 'Rate limit reached' }, { status: 429 });
  if (!hfRes.ok) return Response.json({ error: `HF error: ${hfRes.status}` }, { status: 502 });

  const buf = await hfRes.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return Response.json({ imageBase64: btoa(binary) });
});
