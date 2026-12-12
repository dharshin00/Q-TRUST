import {
  createCipheriv, createDecipheriv, createHash, createHmac, createPublicKey,
  decapsulate, encapsulate, generateKeyPairSync, hkdfSync, randomBytes, sign, verify
} from 'node:crypto';

export function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}
export const digest = value => createHash('sha256').update(value).digest('hex');
export const mac = (key, value) => createHmac('sha256', key).update(value).digest('hex');
export const publicBytes = key => key.export({ type: 'spki', format: 'der' }).toString('base64');
export const identity = () => generateKeyPairSync('ml-dsa-65');
export const recipientKeys = () => generateKeyPairSync('ml-kem-768');

export function readPublic(encoded, algorithm) {
  const bytes = Buffer.from(encoded, 'base64');
  const key = createPublicKey({ key: bytes, type: 'spki', format: 'der' });
  if (key.asymmetricKeyType !== algorithm || publicBytes(key) !== encoded) throw new Error('Invalid public key');
  return key;
}

function signedBytes({ agent, audience, fingerprint, action, resource, timestamp, nonce, payload }) {
  return Buffer.from(canonical({
    domain: 'q-trust.request.v1', agent, audience, fingerprint, action, resource, timestamp, nonce,
    payloadDigest: digest(canonical(payload))
  }));
}
export function signRequest(request, privateKey) {
  return { ...request, signature: sign(null, signedBytes(request), privateKey).toString('base64') };
}
export function verifies(request, key) {
  return verify(null, signedBytes(request), key, Buffer.from(request.signature, 'base64'));
}

function channelKey(sharedKey, context, ciphertext) {
  return Buffer.from(hkdfSync('sha256', sharedKey, Buffer.from(digest(ciphertext), 'hex'), context, 32));
}
export const channelContext = (audience, sender, recipient, id = '', expires = 0) =>
  Buffer.from(canonical(['q-trust.message.v1', audience, sender, recipient, id, expires]));

export function seal(key, context, message) {
  const { sharedKey, ciphertext } = encapsulate(key);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', channelKey(sharedKey, context, ciphertext), iv);
  cipher.setAAD(context);
  const content = Buffer.concat([cipher.update(message, 'utf8'), cipher.final()]);
  return { kem: ciphertext.toString('base64'), iv: iv.toString('base64'),
    content: content.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
}

export function open(key, context, envelope) {
  const ciphertext = Buffer.from(envelope.kem, 'base64');
  const sharedKey = decapsulate(key, ciphertext);
  const cipher = createDecipheriv('aes-256-gcm', channelKey(sharedKey, context, ciphertext),
    Buffer.from(envelope.iv, 'base64'), { authTagLength: 16 });
  cipher.setAAD(context);
  cipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
  return Buffer.concat([cipher.update(Buffer.from(envelope.content, 'base64')), cipher.final()]).toString('utf8');
}
