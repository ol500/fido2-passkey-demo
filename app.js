/**
 * FIDO2/WebAuthn Client
 * Uses the WebAuthn API (built into modern browsers)
 */

const API_BASE = 'http://localhost:3000';

/**
 * Convert ArrayBuffer to base64url
 */
function arrayBufferToBase64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

/**
 * Convert base64url to ArrayBuffer
 */
function base64urlToArrayBuffer(base64url) {
  const binary = atob(base64url.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

/**
 * Show message in a div
 */
function showMessage(elementId, message, type = 'info') {
  const element = document.getElementById(elementId);
  element.innerHTML = `<div class="message ${type}">${message}</div>`;
}

/**
 * Check if WebAuthn is supported
 */
function checkWebAuthnSupport() {
  if (!window.PublicKeyCredential) {
    showMessage('registerMessage', 'WebAuthn is not supported in this browser. Please use a modern browser like Chrome, Firefox, Safari, or Edge.', 'error');
    return false;
  }
  return true;
}

/**
 * Register a new passkey
 */
async function register() {
  if (!checkWebAuthnSupport()) return;
  
  const username = document.getElementById('regUsername').value.trim();
  if (!username) {
    showMessage('registerMessage', 'Please enter a username', 'error');
    return;
  }
  
  const registerBtn = document.getElementById('registerBtn');
  registerBtn.disabled = true;
  showMessage('registerMessage', 'Starting registration...', 'info');
  
  try {
    // Step 1: Get challenge from server
    const startResponse = await fetch(`${API_BASE}/api/register/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username })
    });
    
    if (!startResponse.ok) {
      const error = await startResponse.json();
      throw new Error(error.error || 'Failed to start registration');
    }
    
    const options = await startResponse.json();
    
    // Store original challenge string before converting
    const originalChallenge = options.challenge;
    
    // Convert challenge and user.id to ArrayBuffer
    options.challenge = base64urlToArrayBuffer(options.challenge);
    options.user.id = base64urlToArrayBuffer(options.user.id);
    
    // Step 2: Create credential using WebAuthn API
    showMessage('registerMessage', 'Please use your authenticator (Touch ID, Face ID, Windows Hello, etc.)...', 'info');
    
    const credential = await navigator.credentials.create({
      publicKey: options
    });
    
    // Step 3: Send credential to server
    const credentialForServer = {
      id: credential.id,
      rawId: arrayBufferToBase64url(credential.rawId),
      response: {
        attestationObject: arrayBufferToBase64url(credential.response.attestationObject),
        clientDataJSON: arrayBufferToBase64url(credential.response.clientDataJSON)
      },
      type: credential.type
    };
    
    const finishResponse = await fetch(`${API_BASE}/api/register/finish`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username,
        credential: credentialForServer,
        challenge: originalChallenge
      })
    });
    
    if (!finishResponse.ok) {
      const error = await finishResponse.json();
      throw new Error(error.error || 'Failed to complete registration');
    }
    
    showMessage('registerMessage', '✅ Passkey created successfully! You can now authenticate.', 'success');
    document.getElementById('regUsername').value = '';
    loadUsers();
    
  } catch (error) {
    console.error('Registration error:', error);
    showMessage('registerMessage', `❌ Error: ${error.message}`, 'error');
  } finally {
    registerBtn.disabled = false;
  }
}

/**
 * Authenticate with an existing passkey
 */
async function authenticate() {
  if (!checkWebAuthnSupport()) return;
  
  const username = document.getElementById('authUsername').value.trim();
  if (!username) {
    showMessage('authenticateMessage', 'Please enter a username', 'error');
    return;
  }
  
  const authenticateBtn = document.getElementById('authenticateBtn');
  authenticateBtn.disabled = true;
  showMessage('authenticateMessage', 'Starting authentication...', 'info');
  
  try {
    // Step 1: Get challenge from server
    const startResponse = await fetch(`${API_BASE}/api/authenticate/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username })
    });
    
    if (!startResponse.ok) {
      const error = await startResponse.json();
      throw new Error(error.error || 'Failed to start authentication');
    }
    
    const options = await startResponse.json();
    
    // Store original challenge string before converting
    const originalChallenge = options.challenge;
    
    // Convert challenge and credential IDs to ArrayBuffer
    options.challenge = base64urlToArrayBuffer(options.challenge);
    options.allowCredentials = options.allowCredentials.map(cred => ({
      ...cred,
      id: base64urlToArrayBuffer(cred.id)
    }));
    
    // Step 2: Get assertion using WebAuthn API
    showMessage('authenticateMessage', 'Please use your authenticator to sign in...', 'info');
    
    const assertion = await navigator.credentials.get({
      publicKey: options
    });
    
    // Step 3: Send assertion to server
    const assertionForServer = {
      id: assertion.id,
      rawId: arrayBufferToBase64url(assertion.rawId),
      response: {
        authenticatorData: arrayBufferToBase64url(assertion.response.authenticatorData),
        clientDataJSON: arrayBufferToBase64url(assertion.response.clientDataJSON),
        signature: arrayBufferToBase64url(assertion.response.signature),
        userHandle: assertion.response.userHandle ? arrayBufferToBase64url(assertion.response.userHandle) : null
      },
      type: assertion.type
    };
    
    const finishResponse = await fetch(`${API_BASE}/api/authenticate/finish`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username,
        assertion: assertionForServer,
        challenge: originalChallenge
      })
    });
    
    if (!finishResponse.ok) {
      const error = await finishResponse.json();
      throw new Error(error.error || 'Failed to complete authentication');
    }
    
    const result = await finishResponse.json();
    showMessage('authenticateMessage', `✅ ${result.message}`, 'success');
    document.getElementById('authUsername').value = '';
    
  } catch (error) {
    console.error('Authentication error:', error);
    showMessage('authenticateMessage', `❌ Error: ${error.message}`, 'error');
  } finally {
    authenticateBtn.disabled = false;
  }
}

/**
 * Load and display registered users
 */
async function loadUsers() {
  try {
    const response = await fetch(`${API_BASE}/api/users`);
    if (!response.ok) {
      throw new Error('Failed to load users');
    }
    
    const users = await response.json();
    const usersList = document.getElementById('usersList');
    
    if (users.length === 0) {
      usersList.innerHTML = '<div class="message info">No users registered yet.</div>';
      return;
    }
    
    usersList.innerHTML = users.map(user => `
      <div class="user-item">
        <span><strong>${user.username}</strong></span>
        <span>${user.credentialCount} passkey(s)</span>
      </div>
    `).join('');
    
  } catch (error) {
    console.error('Error loading users:', error);
    document.getElementById('usersList').innerHTML = 
      '<div class="message error">Failed to load users</div>';
  }
}

// Load users on page load (handled in recovery section)

/**
 * Show registration flow modal
 */
function showRegistrationFlow() {
  const modal = document.getElementById('registrationModal');
  modal.style.display = 'block';
}

/**
 * Show authentication flow modal
 */
function showAuthenticationFlow() {
  const modal = document.getElementById('authenticationModal');
  modal.style.display = 'block';
}

/**
 * Close modal
 */
function closeModal(modalId) {
  const modal = document.getElementById(modalId);
  modal.style.display = 'none';
}

// Close modal when clicking outside of it
window.addEventListener('click', (event) => {
  const registrationModal = document.getElementById('registrationModal');
  const authenticationModal = document.getElementById('authenticationModal');
  const recoveryModal = document.getElementById('recoveryModal');
  const architectureModal = document.getElementById('architectureModal');
  const implementationModal = document.getElementById('implementationModal');
  
  if (event.target === registrationModal) {
    registrationModal.style.display = 'none';
  }
  if (event.target === authenticationModal) {
    authenticationModal.style.display = 'none';
  }
  if (event.target === recoveryModal) {
    recoveryModal.style.display = 'none';
  }
  if (event.target === architectureModal) {
    architectureModal.style.display = 'none';
  }
  if (event.target === implementationModal) {
    implementationModal.style.display = 'none';
  }
});

/**
 * Show recovery flow modal
 */
function showRecoveryFlow() {
  const modal = document.getElementById('recoveryModal');
  modal.style.display = 'block';
}

/**
 * Show architecture modal
 */
function showArchitecture() {
  const modal = document.getElementById('architectureModal');
  modal.style.display = 'block';
}

/**
 * Show implementation approaches modal
 */
function showImplementationApproaches() {
  const modal = document.getElementById('implementationModal');
  modal.style.display = 'block';
}

/**
 * Initiate account recovery
 */
async function initiateRecovery() {
  const email = document.getElementById('recoveryEmail').value.trim();
  const method = document.getElementById('recoveryMethod').value;
  
  if (!email) {
    showMessage('recoveryMessage', 'Please enter your email', 'error');
    return;
  }
  
  const recoveryBtn = document.getElementById('recoveryBtn');
  recoveryBtn.disabled = true;
  showMessage('recoveryMessage', 'Sending recovery code/link...', 'info');
  
  try {
    const response = await fetch(`${API_BASE}/api/recovery/initiate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, method })
    });
    
    if (!response.ok) {
      const error = await response.json();
      throw new Error(error.error || 'Failed to send recovery code/link');
    }
    
    const result = await response.json();
    
    if (method === 'code') {
      showMessage('recoveryMessage', 
        `✅ Recovery code sent! Check your email. (Demo: Code is ${result.code})`, 
        'success');
      document.getElementById('recoveryVerification').style.display = 'block';
      document.getElementById('recoveryCodeLabel').textContent = 'Enter 6-Digit Code:';
      document.getElementById('recoveryCode').placeholder = '000000';
      document.getElementById('recoveryCode').maxLength = 6;
    } else {
      showMessage('recoveryMessage', 
        `✅ Recovery link sent! Check your email. (Demo: Token is ${result.token})`, 
        'success');
      document.getElementById('recoveryVerification').style.display = 'block';
      document.getElementById('recoveryCodeLabel').textContent = 'Enter Magic Link Token:';
      document.getElementById('recoveryCode').placeholder = 'Paste token from email';
      document.getElementById('recoveryCode').maxLength = 200;
    }
    
  } catch (error) {
    console.error('Recovery error:', error);
    showMessage('recoveryMessage', `❌ Error: ${error.message}`, 'error');
  } finally {
    recoveryBtn.disabled = false;
  }
}

/**
 * Verify recovery code
 */
async function verifyRecovery() {
  const email = document.getElementById('recoveryEmail').value.trim();
  const code = document.getElementById('recoveryCode').value.trim();
  const method = document.getElementById('recoveryMethod').value;
  
  if (!email || !code) {
    showMessage('recoveryVerifyMessage', 'Please enter email and code', 'error');
    return;
  }
  
  try {
    const response = await fetch(`${API_BASE}/api/recovery/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ 
        email, 
        code: method === 'code' ? code : null,
        token: method === 'link' ? code : null
      })
    });
    
    if (!response.ok) {
      const error = await response.json();
      throw new Error(error.error || 'Failed to verify recovery code');
    }
    
    const result = await response.json();
    showMessage('recoveryVerifyMessage', 
      `✅ ${result.message} You can now register a new passkey.`, 
      'success');
    
    // Clear form
    document.getElementById('recoveryCode').value = '';
    document.getElementById('recoveryVerification').style.display = 'none';
    
  } catch (error) {
    console.error('Verification error:', error);
    showMessage('recoveryVerifyMessage', `❌ Error: ${error.message}`, 'error');
  }
}

// Handle magic link token from URL
window.addEventListener('load', () => {
  loadUsers();
  
  const urlParams = new URLSearchParams(window.location.search);
  const token = urlParams.get('token');
  if (token) {
    // Auto-fill and verify if token is present
    document.getElementById('recoveryMethod').value = 'link';
    document.getElementById('recoveryCode').value = token;
    document.getElementById('recoveryCodeLabel').textContent = 'Enter Magic Link Token:';
    document.getElementById('recoveryCode').placeholder = 'Paste token from email';
    document.getElementById('recoveryCode').maxLength = 200;
    document.getElementById('recoveryVerification').style.display = 'block';
    // Could auto-verify here if desired
  }
});

