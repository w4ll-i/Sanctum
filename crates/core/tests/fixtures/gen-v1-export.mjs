// Generates import/sanctum-v1-export.json with the real v1 client cryptography.
// Run once, from the repository root (needs frontend/node_modules):
//   node crates/core/tests/fixtures/gen-v1-export.mjs
// Salt, IVs and keys are random, so every run produces different bytes.
import { writeFileSync } from 'node:fs';
import {
  DEFAULT_KDF_PARAMS,
  decryptItem,
  encryptItem,
  prepareLogin,
  prepareRegistration,
} from '../../../../frontend/src/crypto/vault.js';

const PASSWORD = 'correct horse v1';
const EMAIL = 'v1@example.com';

const items = [
  {
    type: 'login',
    name: 'Café "Le Grand", Paris',
    favorite: true,
    data: {
      username: 'zoë@exemple.fr',
      password: 'pa,ss"wörd\'é',
      uris: ['https://cafe.example.fr/connexion', '', 'https://cafe.example.fr/admin'],
      notes: 'Ligne un\nLigne deux – déjà vu',
      customFields: [
        { name: 'PIN', value: '4242', type: 'password' },
        { name: 'Table', value: '7', type: 'text' },
      ],
    },
  },
  { type: 'note', name: 'Wi-Fi', favorite: false, data: { content: 'SSID: maison\nClé: s3cr3t' } },
  {
    type: 'card',
    name: 'Visa perso',
    favorite: false,
    data: { holderName: 'Zoë Martin', number: '4111 1111 1111 1111', expiry: '04/2031', cvv: '123', notes: 'bleue' },
  },
  {
    type: 'identity',
    name: 'Moi',
    favorite: false,
    data: {
      firstName: 'Zoë', lastName: 'Martin', email: 'zoe@exemple.fr', phone: '+33 6 00 00 00 00',
      address: '1 rue de la Paix', city: 'Paris', postalCode: '75002', country: 'France', notes: '',
    },
  },
];

const { kdfParams, protectedSymmetricKey, _symmetricKey } =
  await prepareRegistration(PASSWORD, EMAIL, DEFAULT_KDF_PARAMS);

const createdAt = 1700000000000;
const rows = [];
for (const [index, item] of items.entries()) {
  rows.push({
    id: `00000000-0000-4000-8000-00000000000${index + 1}`,
    type: item.type,
    encrypted_data: await encryptItem(item, _symmetricKey),
    created_at: createdAt,
    updated_at: createdAt,
  });
}

// Round trip through the v1 login flow before writing anything.
const { symmetricKey } = await prepareLogin(PASSWORD, EMAIL, kdfParams, protectedSymmetricKey);
for (const [index, row] of rows.entries()) {
  const plain = await decryptItem(row.encrypted_data, symmetricKey);
  if (JSON.stringify(plain) !== JSON.stringify(items[index])) throw new Error(`row ${index} mismatch`);
}

// Same shape as GET /api/vault/export in backend/src/routes/vault.js.
const out = {
  version: 1,
  exportedAt: createdAt,
  user: { email: EMAIL, username: 'v1user' },
  kdfParams,
  protectedSymmetricKey,
  items: rows,
};
writeFileSync(new URL('./import/sanctum-v1-export.json', import.meta.url), `${JSON.stringify(out, null, 2)}\n`);
console.log(`wrote ${rows.length} items`);
