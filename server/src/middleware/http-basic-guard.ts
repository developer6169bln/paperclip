import { timingSafeEqual } from "node:crypto";
import type { IncomingMessage } from "node:http";
import type { RequestHandler } from "express";

function expectedBasicCredentials(): { user: string; password: string } | null {
  const password = process.env.PAPERCLIP_HTTP_BASIC_PASSWORD?.trim();
  if (!password) return null;
  const user = process.env.PAPERCLIP_HTTP_BASIC_USER?.trim() || "paperclip";
  return { user, password };
}

export function isHttpBasicPasswordConfigured(): boolean {
  return expectedBasicCredentials() !== null;
}

function safeEqualUtf8(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

/** Allows WebSocket upgrades and HTTP middleware to share the same check. */
export function verifyHttpBasicAuth(
  authorizationHeader: string | string[] | undefined,
): boolean {
  const expected = expectedBasicCredentials();
  if (!expected) return true;

  const header = Array.isArray(authorizationHeader) ? authorizationHeader[0] : authorizationHeader;
  if (!header?.startsWith("Basic ")) return false;
  let decoded: string;
  try {
    decoded = Buffer.from(header.slice(6).trim(), "base64").toString("utf8");
  } catch {
    return false;
  }
  const colon = decoded.indexOf(":");
  const user = colon >= 0 ? decoded.slice(0, colon) : "";
  const pass = colon >= 0 ? decoded.slice(colon + 1) : "";
  return safeEqualUtf8(user, expected.user) && safeEqualUtf8(pass, expected.password);
}

function shouldSkipHttpBasicForRequest(req: { path: string; headers: { authorization?: string } }): boolean {
  const path = req.path;
  if (path === "/api/health" || path.startsWith("/api/health/")) return true;
  const auth = req.headers.authorization;
  if (auth && auth.toLowerCase().startsWith("bearer ")) return true;
  return false;
}

export function httpBasicGuardMiddleware(): RequestHandler {
  if (!isHttpBasicPasswordConfigured()) {
    return (_req, _res, next) => next();
  }

  return (req, res, next) => {
    if (shouldSkipHttpBasicForRequest(req)) {
      next();
      return;
    }
    if (!verifyHttpBasicAuth(req.headers.authorization)) {
      res.setHeader("WWW-Authenticate", 'Basic realm="Paperclip"');
      res.status(401).type("text/plain").send("Authentication required");
      return;
    }
    next();
  };
}

export function verifyHttpBasicForUpgrade(req: IncomingMessage): boolean {
  if (!isHttpBasicPasswordConfigured()) return true;
  const auth = req.headers.authorization;
  if (auth && auth.toLowerCase().startsWith("bearer ")) return true;
  return verifyHttpBasicAuth(auth);
}
