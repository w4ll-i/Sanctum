const helmet = require('helmet');
const cors = require('cors');
const compression = require('compression');

/**
 * Configure security headers via Helmet.
 * CSP is set to be strict: only allow resources from self in production.
 */
function configureHelmet() {
  return helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'wasm-unsafe-eval'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        // The browser itself queries HIBP (first 5 characters of a SHA-1 hash only).
        connectSrc: ["'self'", 'https://api.pwnedpasswords.com'],
        fontSrc: ["'self'"],
        objectSrc: ["'none'"],
        mediaSrc: ["'none'"],
        frameSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
      },
    },
    crossOriginEmbedderPolicy: false,
    hsts: false, // HSTS is set by nginx
  });
}

/**
 * True when the page was served by this very server: browsers also send an
 * Origin header on same-origin POST, PUT and DELETE requests.
 */
function isSameOrigin(origin, req) {
  try {
    return new URL(origin).host === req.get('host');
  } catch {
    return false;
  }
}

/**
 * Configure CORS. Same-origin requests are always allowed, whatever address the
 * server is reached at (localhost, LAN IP, VPN name). Other origins have to be
 * listed in the ALLOWED_ORIGINS env var (space-separated).
 */
function configureCors() {
  const allowedOrigins = (process.env.ALLOWED_ORIGINS || 'http://localhost:5173')
    .split(' ')
    .filter(Boolean);

  return cors((req, callback) => {
    const origin = req.get('origin');
    // No Origin header: same-origin GET, curl, native clients
    if (origin && !allowedOrigins.includes(origin) && !isSameOrigin(origin, req)) {
      return callback(new Error(`CORS: origin ${origin} not allowed`));
    }
    return callback(null, {
      origin: true,
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization'],
      maxAge: 86400,
    });
  });
}

/**
 * Middleware to add security-related response headers not covered by Helmet.
 */
function additionalSecurityHeaders(req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
}

module.exports = {
  configureHelmet,
  configureCors,
  additionalSecurityHeaders,
  configureCompression: () => compression(),
};
