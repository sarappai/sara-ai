
// SIRA AI Cloudflare Worker
// D1 authentication + private Supabase Storage + static assets.

const corsHeaders = {
  "Access-Control-Allow-Origin": "https://sara-ai-3qpx.onrender.com",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Vary": "Origin"
};

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: {
    ...corsHeaders,
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store"
  }
});

const encoder = new TextEncoder();
const MAX_FILE_SIZE = 50 * 1024 * 1024;
const BUCKET = "user-files";

const ALLOWED_TYPES = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "application/pdf",
  "text/plain",
  "application/msword",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation"
]);

const b64u = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");

const fromB64u = value => {
  const base = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base + "=".repeat((4 - base.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
};

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: encoder.encode(salt),
    iterations: 210000,
    hash: "SHA-256"
  }, key, 256);

  return b64u(bits);
}

async function sign(payload, secret) {
  const body = b64u(encoder.encode(JSON.stringify(payload)));

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(body)
  );

  return body + "." + b64u(signature);
}

async function verify(token, secret) {
  try {
    const parts = token.split(".");
    if (parts.length !== 2) return null;

    const [body, signature] = parts;

    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      fromB64u(signature),
      encoder.encode(body)
    );

    if (!valid) return null;

    const payload = JSON.parse(
      new TextDecoder().decode(fromB64u(body))
    );

    return payload.exp > Date.now() ? payload : null;
  } catch {
    return null;
  }
}

function getSecret(env) {
  if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 32) {
    throw new Error("SESSION_SECRET haijawekwa au ni fupi.");
  }
  return env.SESSION_SECRET;
}

function getSupabaseConfig(env) {
  if (!env.SUPABASE_URL || !env.SUPABASE_SECRET_KEY) {
    throw new Error("Supabase secrets hazijawekwa vizuri.");
  }

  return {
    url: env.SUPABASE_URL.replace(/\/+$/, ""),
    key: env.SUPABASE_SECRET_KEY
  };
}

async function authenticate(request, env) {
  const authorization = request.headers.get("authorization") || "";
  const token = authorization.replace(/^Bearer\s+/i, "");

  if (!token) return null;

  return await verify(token, getSecret(env));
}

async function supabaseRequest(env, path, options = {}) {
  const config = getSupabaseConfig(env);

  return fetch(`${config.url}/storage/v1${path}`, {
    ...options,
    headers: {
      "apikey": config.key,
      "Authorization": `Bearer ${config.key}`,
      ...(options.headers || {})
    }
  });
}

function encodeStoragePath(path) {
  return path.split("/").map(encodeURIComponent).join("/");
}

async function handleUpload(request, env, userId) {
  try {
    const form = await request.formData();
    const file = form.get("file");

    if (!file || typeof file === "string" || typeof file.size !== "number") {
      return json({ error: "Tafadhali chagua faili la kupakia." }, 400);
    }

    if (file.size === 0 || file.size > MAX_FILE_SIZE) {
      return json({ error: "Faili lazima liwe na ukubwa wa chini ya 50 MB." }, 400);
    }

    if (!ALLOWED_TYPES.has(file.type)) {
      return json({ error: "Aina hii ya faili hairuhusiwi." }, 415);
    }

    const safeName = file.name
      .split(/[\\/]/)
      .pop()
      .replace(/[^\w.\- ]/g, "_")
      .trim()
      .slice(0, 120) || "file";

    const path = `${userId}/${crypto.randomUUID()}-${safeName}`;

    const response = await supabaseRequest(
      env,
      `/object/${BUCKET}/${encodeStoragePath(path)}`,
      {
        method: "POST",
        headers: {
          "Content-Type": file.type,
          "x-upsert": "false",
          "cache-control": "3600"
        },
        body: file.stream()
      }
    );

    if (!response.ok) {
      const detail = await response.text();
      console.error("Supabase upload error:", response.status, detail);
      return json({ error: "Imeshindikana kuhifadhi faili. Jaribu tena." }, 502);
    }

    return json({
      ok: true,
      message: "Faili limehifadhiwa.",
      file: {
        name: safeName,
        path,
        type: file.type,
        size: file.size
      }
    }, 201);

  } catch (error) {
    console.error("Upload error:", String(error));
    return json({ error: "Hitilafu wakati wa kupakia faili." }, 500);
  }
}

async function handleListFiles(env, userId) {
  try {
    const response = await supabaseRequest(
      env,
      `/object/list/${BUCKET}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          prefix: `${userId}/`,
          limit: 100,
          offset: 0,
          sortBy: { column: "created_at", order: "desc" }
        })
      }
    );

    if (!response.ok) {
      const detail = await response.text();
      console.error("Supabase list error:", response.status, detail);
      return json({ error: "Imeshindikana kupata mafaili." }, 502);
    }

    const objects = await response.json();

    const files = objects.map(item => ({
      name: item.name,
      path: `${userId}/${item.name}`,
      size: item.metadata?.size ?? null,
      type: item.metadata?.mimetype ?? null,
      created_at: item.created_at ?? null
    }));

    return json({ ok: true, files });

  } catch (error) {
    console.error("List files error:", String(error));
    return json({ error: "Hitilafu wakati wa kupata mafaili." }, 500);
  }
}

async function handleDeleteFile(request, env, userId) {
  try {
    const body = await request.json();
    const path = typeof body.path === "string" ? body.path : "";

    // Ruhusu kufuta mafaili ndani ya folder la mtumiaji huyu pekee.
    if (
      !path.startsWith(`${userId}/`) ||
      path.includes("\\") ||
      path.split("/").length !== 2 ||
      path.split("/").some(part => !part || part === "." || part === "..")
    ) {
      return json({ error: "Njia ya faili si sahihi." }, 400);
    }

    const response = await supabaseRequest(
      env,
      `/object/${BUCKET}`,
      {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prefixes: [path] })
      }
    );

    if (!response.ok) {
      const detail = await response.text();
      console.error("Supabase delete error:", response.status, detail);
      return json({ error: "Imeshindikana kufuta faili." }, 502);
    }

    return json({ ok: true, message: "Faili limefutwa." });

  } catch (error) {
    console.error("Delete file error:", String(error));
    return json({ error: "Hitilafu wakati wa kufuta faili." }, 500);
  }
}

async function handleApi(request, env) {
  const url = new URL(request.url);

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (url.pathname === "/api/health" && request.method === "GET") {
    return json({ ok: true, service: "SIRA AI" });
  }

  if (url.pathname === "/api/register" && request.method === "POST") {
    try {
      const { name, email, password } = await request.json();

      const cleanName = typeof name === "string" ? name.trim() : "";
      const cleanEmail = typeof email === "string"
        ? email.trim().toLowerCase()
        : "";

      if (
        cleanName.length < 2 ||
        cleanName.length > 100 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail) ||
        typeof password !== "string" ||
        password.length < 8 ||
        password.length > 128
      ) {
        return json({
          error: "Tafadhali jaza jina na barua pepe sahihi; nenosiri liwe na herufi 8 au zaidi."
        }, 400);
      }

      const id = crypto.randomUUID();
      const salt = crypto.randomUUID();
      const passwordHash = salt + ":" + await hashPassword(password, salt);

      await env.DB.prepare(
        "INSERT INTO users (id, name, email, password_hash) VALUES (?, ?, ?, ?)"
      ).bind(id, cleanName, cleanEmail, passwordHash).run();

      const token = await sign({
        sub: id,
        exp: Date.now() + 7 * 86400000
      }, getSecret(env));

      return json({
        token,
        user: { id, name: cleanName, email: cleanEmail }
      }, 201);

    } catch (error) {
      const message = String(error);

      if (message.includes("UNIQUE")) {
        return json({
          error: "Barua pepe hii tayari imesajiliwa. Tafadhali ingia."
        }, 409);
      }

      if (message.includes("SESSION_SECRET")) {
        return json({ error: message }, 500);
      }

      return json({
        error: "Imeshindikana kutengeneza akaunti. Tafadhali jaribu tena."
      }, 400);
    }
  }

  if (url.pathname === "/api/login" && request.method === "POST") {
    try {
      const { email, password } = await request.json();

      const cleanEmail = typeof email === "string"
        ? email.trim().toLowerCase()
        : "";

      if (!cleanEmail || typeof password !== "string" || !password || password.length > 128) {
        return json({ error: "Weka barua pepe na nenosiri lako." }, 400);
      }

      const user = await env.DB.prepare(
        "SELECT id, name, email, password_hash FROM users WHERE email = ?"
      ).bind(cleanEmail).first();

      if (!user || typeof user.password_hash !== "string" || !user.password_hash.includes(":")) {
        return json({ error: "Barua pepe au nenosiri si sahihi." }, 401);
      }

      const [salt, storedHash] = user.password_hash.split(":");
      const suppliedHash = await hashPassword(password, salt);

      if (suppliedHash !== storedHash) {
        return json({ error: "Barua pepe au nenosiri si sahihi." }, 401);
      }

      const token = await sign({
        sub: user.id,
        exp: Date.now() + 7 * 86400000
      }, getSecret(env));

      return json({
        token,
        user: { id: user.id, name: user.name, email: user.email }
      });

    } catch (error) {
      const message = String(error);

      if (message.includes("SESSION_SECRET")) {
        return json({ error: message }, 500);
      }

      return json({
        error: "Imeshindikana kuingia. Tafadhali jaribu tena."
      }, 400);
    }
  }

  if (url.pathname === "/api/me" && request.method === "GET") {
    try {
      const payload = await authenticate(request, env);

      if (!payload) {
        return json({
          error: "Session haipo au imeisha. Tafadhali ingia tena."
        }, 401);
      }

      const user = await env.DB.prepare(
        "SELECT id, name, email, created_at FROM users WHERE id = ?"
      ).bind(payload.sub).first();

      return user
        ? json({ user })
        : json({ error: "Mtumiaji hajapatikana." }, 404);

    } catch (error) {
      const message = String(error);

      if (message.includes("SESSION_SECRET")) {
        return json({ error: message }, 500);
      }

      return json({
        error: "Imeshindikana kuthibitisha session."
      }, 500);
    }
  }

  // File upload
  if (url.pathname === "/api/upload" && request.method === "POST") {
    try {
      const payload = await authenticate(request, env);
      if (!payload) return json({ error: "Tafadhali ingia tena." }, 401);
      return await handleUpload(request, env, payload.sub);
    } catch (error) {
      console.error("Upload authentication error:", String(error));
      return json({ error: "Imeshindikana kuthibitisha session." }, 500);
    }
  }

  // List user's files
  if (url.pathname === "/api/files" && request.method === "GET") {
    try {
      const payload = await authenticate(request, env);
      if (!payload) return json({ error: "Tafadhali ingia tena." }, 401);
      return await handleListFiles(env, payload.sub);
    } catch (error) {
      console.error("Files authentication error:", String(error));
      return json({ error: "Imeshindikana kupata mafaili." }, 500);
    }
  }

  // Delete one of the user's files
  if (url.pathname === "/api/files" && request.method === "DELETE") {
    try {
      const payload = await authenticate(request, env);
      if (!payload) return json({ error: "Tafadhali ingia tena." }, 401);
      return await handleDeleteFile(request, env, payload.sub);
    } catch (error) {
      console.error("Delete authentication error:", String(error));
      return json({ error: "Imeshindikana kufuta faili." }, 500);
    }
  }

  return json({ error: "Endpoint haipo." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/api/")) {
      return handleApi(request, env);
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response("Assets binding haijasanidiwa.", { status: 500 });
  }
};
