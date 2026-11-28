import { startRegistration, startAuthentication }
  from 'https://cdn.jsdelivr.net/npm/@simplewebauthn/browser@13/+esm';

async function api(body, token) {
  const r = await fetch('/api/passkey', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(token && { Authorization: `Bearer ${token}` }),
    },
    body: JSON.stringify(body),
  });
  const data = await r.json();
  if (!r.ok) throw new Error(data.error);
  return data;
}

// Panggil setelah user berhasil login pakai password
export async function aktifkanSidikJari(sb) {
  const { data } = await sb.auth.getSession();
  const token = data.session?.access_token;
  const { options, challengeId } = await api({ action: 'register-options' }, token);
  const response = await startRegistration({ optionsJSON: options });
  await api({ action: 'register-verify', challengeId, response }, token);
}

export async function loginSidikJari(sb) {
  const { options, challengeId } = await api({ action: 'login-options' });
  const response = await startAuthentication({ optionsJSON: options });
  const { token_hash } = await api({ action: 'login-verify', challengeId, response });
  const { error } = await sb.auth.verifyOtp({ token_hash, type: 'email' });
  if (error) throw error;
}
