import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { digest, identity, publicBytes, signRequest } from '../security/crypto.mjs';

export function demoAgent(gateway, role, id = role, lifetime = 3600000, algorithm = 'ml-dsa-65') {
  const keys = algorithm === 'ml-dsa-65' ? identity() : generateKeyPairSync(algorithm);
  const encoded = publicBytes(keys.publicKey);
  const registration = gateway.register({ id, role, publicKey: encoded, expires: gateway.clock() + lifetime }, 'simulation');
  return {
    ...registration,
    request(resource, action, payload = {}, fields = {}) {
      return signRequest({
        agent: id, audience: gateway.audience, fingerprint: digest(Buffer.from(encoded, 'base64')),
        action, resource, timestamp: gateway.clock(), nonce: randomUUID(), payload, ...fields
      }, keys.privateKey);
    }
  };
}
