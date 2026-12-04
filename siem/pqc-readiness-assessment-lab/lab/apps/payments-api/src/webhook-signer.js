// Assinatura de webhooks enviados a lojistas (FICTÍCIO)
const crypto = require('crypto');

const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

function signWebhook(payload) {
  const signer = crypto.createSign('RSA-SHA1');
  signer.update(JSON.stringify(payload));
  return signer.sign(privateKey, 'base64');
}

module.exports = { signWebhook, publicKey };
