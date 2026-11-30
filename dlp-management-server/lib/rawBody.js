'use strict';
// express.raw() does not exist in Express ~4.16 (added in 4.17) — collect the
// raw request bytes ourselves, bounded. If an upstream parser (express.json)
// already consumed the body, fall through: the handler's Buffer.isBuffer
// check turns that into the same 400 as any other non-binary body.
module.exports = function rawBodyLimit(maxBytes) {
  return function rawBody(req, res, next) {
    if (req._body || req.readableEnded) return next();
    const chunks = [];
    let size = 0;
    let done = false;
    req.on('data', (chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > maxBytes) {
        done = true;
        res.status(413).json({ error: 'document too large' });
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      req.body = Buffer.concat(chunks);
      next();
    });
    req.on('error', (err) => {
      if (done) return;
      done = true;
      next(err);
    });
  };
};
