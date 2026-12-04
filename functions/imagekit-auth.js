// Cloudflare Pages Function
// Lives at: /functions/imagekit-auth.js
// Reachable at: https://adefrs.pages.dev/imagekit-auth
//
// Purpose: Generates a short-lived signed token that lets the browser upload
// an image DIRECTLY to ImageKit, without ever exposing your private key to
// visitors. This is the standard, secure pattern for client-side uploads.
//
// SETUP REQUIRED (one-time, in Cloudflare dashboard):
// 1. Go to your Cloudflare Pages project -> Settings -> Environment variables
// 2. Add a new variable:
//      Name:  IMAGEKIT_PRIVATE_KEY
//      Value: (paste your ImageKit PRIVATE key here — the secret one, not the public one)
// 3. Make sure it's added for "Production" (and "Preview" too, if you test preview deployments)
// 4. Redeploy your site after adding it (Cloudflare needs a fresh build to pick it up)

export async function onRequestGet(context) {
  const privateKey = context.env.IMAGEKIT_PRIVATE_KEY;

  if (!privateKey) {
    return new Response(
      JSON.stringify({ error: "Server is missing IMAGEKIT_PRIVATE_KEY. Add it in Cloudflare Pages > Settings > Environment variables." }),
      { status: 500, headers: { "Content-Type": "application/json" } }
    );
  }

  // Token is valid for 30 minutes from now (ImageKit requires expire as a unix timestamp)
  const expire = Math.floor(Date.now() / 1000) + 30 * 60;
  const token = crypto.randomUUID();

  // ImageKit's required signature: HMAC-SHA1 of (token + expire) using your private key
  const signature = await hmacSha1Hex(privateKey, token + expire);

  return new Response(
    JSON.stringify({ token, expire, signature }),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        // Allow your own site to call this; tighten if you ever add other domains
        "Access-Control-Allow-Origin": "*"
      }
    }
  );
}

async function hmacSha1Hex(key, message) {
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(key),
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const sigBuffer = await crypto.subtle.sign("HMAC", cryptoKey, enc.encode(message));
  const bytes = new Uint8Array(sigBuffer);
  return Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("");
}
