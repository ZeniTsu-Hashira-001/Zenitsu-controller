
'use strict';
const crypto = require('crypto');

function masterKey() {
  const raw = process.env.CONTROLLER_MASTER_KEY || '';
  if (!/^[a-f0-9]{64}$/i.test(raw)) throw new Error('CONTROLLER_MASTER_KEY doit être une clé hexadécimale de 64 caractères.');
  return Buffer.from(raw, 'hex');
}

function encrypt(plainText) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', masterKey(), iv);
  const encrypted = Buffer.concat([cipher.update(String(plainText), 'utf8'), cipher.final()]);
  return [iv.toString('hex'), cipher.getAuthTag().toString('hex'), encrypted.toString('hex')].join(':');
}

function decrypt(payload) {
  const [ivHex, tagHex, encryptedHex] = String(payload).split(':');
  if (!ivHex || !tagHex || !encryptedHex) throw new Error('Secret chiffré invalide.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', masterKey(), Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(encryptedHex, 'hex')), decipher.final()]).toString('utf8');
}

module.exports = { encrypt, decrypt };