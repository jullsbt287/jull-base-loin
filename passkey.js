import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import { createClient } from '@supabase/supabase-js';

const { SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, RP_ID, ORIGIN } = process.env;
const db = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false },
});

const must = ({ data, error }) => { if (error) throw error; return data; };

async function currentUser(req) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  const { data, error } = await db.auth.getUser(token);
  if (error || !data.user) throw new Error('Silakan login dulu');
  return data.user;
}

async function saveChallenge(challenge, type, user_id = null) {
  return must(await db.from('passkey_challenges')
    .insert({ challenge, type, user_id }).select('id').single()).id;
}

// Dihapus saat dipakai, jadi tidak bisa dipakai dua kali
async function takeChallenge(id, type) {
  const row = must(await db.from('passkey_challenges').delete()
    .eq('id', id).eq('type', type)
    .gt('expires_at', new Date().toISOString())
    .select().maybeSingle());
  if (!row) throw new Error('Sesi kedaluwarsa, coba lagi');
  return row;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  try {
    const { action, challengeId, response } = req.body;

    if (action === 'register-options') {
      const user = await currentUser(req);
      const options = await generateRegistrationOptions({
        rpName: 'JULL-Xml', rpID: RP_ID, userName: user.email,
        userID: new TextEncoder().encode(user.id),
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      });
      const id = await saveChallenge(options.challenge, 'register', user.id);
      return res.json({ options, challengeId: id });
    }

    if (action === 'register-verify') {
      const user = await currentUser(req);
      const row = await takeChallenge(challengeId, 'register');
      if (row.user_id !== user.id) throw new Error('Akun tidak cocok');
      const result = await verifyRegistrationResponse({
        response, expectedChallenge: row.challenge,
        expectedOrigin: ORIGIN, expectedRPID: RP_ID,
      });
      if (!result.verified) throw new Error('Verifikasi gagal');
      const c = result.registrationInfo.credential;
      must(await db.from('passkeys').insert({
        id: c.id, user_id: user.id, counter: c.counter,
        public_key: Buffer.from(c.publicKey).toString('base64url'),
        transports: c.transports,
      }));
      return res.json({ ok: true });
    }

    if (action === 'login-options') {
      const options = await generateAuthenticationOptions({
        rpID: RP_ID, userVerification: 'required',
      });
      const id = await saveChallenge(options.challenge, 'login');
      return res.json({ options, challengeId: id });
    }

    if (action === 'login-verify') {
      const row = await takeChallenge(challengeId, 'login');
      const key = must(await db.from('passkeys').select().eq('id', response.id).maybeSingle());
      if (!key) throw new Error('Sidik jari belum diaktifkan');
      const result = await verifyAuthenticationResponse({
        response, expectedChallenge: row.challenge,
        expectedOrigin: ORIGIN, expectedRPID: RP_ID,
        credential: {
          id: key.id, counter: Number(key.counter), transports: key.transports,
          publicKey: Buffer.from(key.public_key, 'base64url'),
        },
      });
      if (!result.verified) throw new Error('Verifikasi gagal');
      must(await db.from('passkeys')
        .update({ counter: result.authenticationInfo.newCounter }).eq('id', key.id));
      const { user } = must(await db.auth.admin.getUserById(key.user_id));
      const link = must(await db.auth.admin.generateLink({ type: 'magiclink', email: user.email }));
      return res.json({ token_hash: link.properties.hashed_token });
    }

    throw new Error('Aksi tidak dikenal');
  } catch (e) {
    console.error(e);
    return res.status(400).json({ error: e.message });
  }
}
