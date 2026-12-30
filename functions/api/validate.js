const ALLOWED_ORIGINS = [
  "https://tandatangansuratpesanan.pages.dev",
  "https://tandatangansuratpesanan.allaplikasi.com"
];

const GUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Harus sama persis dengan RESERVATION_MARKER di signature.js.
const RESERVATION_MARKER = "9999-12-31T23:59:59.999Z";

// Header CORS hanya boleh berisi satu origin: pantulkan origin yang diizinkan.
function corsHeaders(request) {
  const headers = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin"
  };

  const origin = request.headers.get("Origin");
  if (ALLOWED_ORIGINS.includes(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }

  return headers;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

// Parse waktu dari database secara konsisten.
// Nilai tanpa zona waktu (mis. "2026-10-16 16:59:59") dianggap UTC,
// sama seperti perilaku SQLite. Disarankan menyimpan dengan akhiran Z
// atau offset (mis. "2026-10-16T23:59:59+07:00").
function parseDbTime(value) {
  if (typeof value !== "string" || !value.trim()) return NaN;

  let text = value.trim();

  if (/^\d{4}-\d{2}-\d{2} /.test(text)) {
    text = text.replace(" ", "T");
  }

  if (/^\d{4}-\d{2}-\d{2}T[\d:.]+$/.test(text)) {
    text += "Z";
  }

  return Date.parse(text);
}

export async function onRequestOptions({ request }) {
  return new Response(null, {
    status: 204,
    headers: {
      ...corsHeaders(request),
      "Access-Control-Max-Age": "86400"
    }
  });
}

export async function onRequestPost(context) {
  const response = await handlePost(context);

  for (const [key, value] of Object.entries(corsHeaders(context.request))) {
    response.headers.set(key, value);
  }

  return response;
}

async function handlePost({ request, env }) {
  if (!ALLOWED_ORIGINS.includes(request.headers.get("Origin"))) {
    return json({ success: false, message: "Origin tidak diizinkan." }, 403);
  }

  if (!env.DB) {
    return json({ success: false, message: "Database belum dikonfigurasi." }, 500);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return json({ success: false, message: "Request JSON tidak valid." }, 400);
  }

  const guid = body && typeof body.guid === "string" ? body.guid.trim() : "";

  if (!GUID_REGEX.test(guid)) {
    return json({ success: false, message: "Link tidak valid." }, 400);
  }

  try {
    const token = await env.DB.prepare(`
      SELECT guid, store, doc_number, expires_at, status, locked_until
      FROM signing_tokens
      WHERE guid = ?
      LIMIT 1
    `).bind(guid).first();

    if (!token) {
      return json({ success: false, message: "Link tidak valid atau sudah tidak berlaku." }, 404);
    }

    const now = Date.now();
    const expiresAtMs = parseDbTime(token.expires_at);

    if (!Number.isFinite(expiresAtMs) || now >= expiresAtMs) {
      return json({ success: false, message: "Link sudah kedaluwarsa." }, 410);
    }

    if (token.status !== "ACTIVE") {
      return json({ success: false, message: "Link sudah digunakan atau tidak aktif." }, 410);
    }

    // Pengiriman sedang diproses, atau hasilnya belum dapat dipastikan.
    if (token.locked_until === RESERVATION_MARKER) {
      return json({
        success: false,
        uncertain: true,
        message: "Pengiriman tanda tangan sedang diproses atau menunggu pengecekan administrator."
      }, 409);
    }

    if (token.locked_until && parseDbTime(token.locked_until) > now) {
      return json({
        success: false,
        message: "Link sedang dikunci sementara. Silakan coba lagi nanti atau hubungi administrator."
      }, 429);
    }

    return json({
      success: true,
      guid: token.guid,
      store: token.store,
      docNumber: token.doc_number,
      expiresAt: token.expires_at
    });
  } catch (error) {
    console.error("validate: kesalahan saat memvalidasi link:", error);

    return json({ success: false, message: "Terjadi kesalahan saat memvalidasi link." }, 500);
  }
}
