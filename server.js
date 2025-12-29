/**
 * Minimal FIDO2/WebAuthn Server
 * No persistent storage - all data in memory
 * Uses Web Crypto API (built-in Node.js)
 */

import http from 'http';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { readFileSync } from 'fs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// In-memory storage (no persistence)
const users = new Map(); // username -> { id, credentials: [], email, trustedDevices: [] }
const challenges = new Map(); // challenge -> { type, userId, timestamp }
const recoveryCodes = new Map(); // email -> { codeHash, tokenHash, method, expiresAt, used }
const emailToUsername = new Map(); // email -> username
const deviceFingerprints = new Map(); // deviceId -> { deviceData, riskScore, firstSeen, lastSeen }

// Web Crypto API (built-in Node.js 18+)
const crypto = globalThis.crypto;
if (!crypto) {
  throw new Error('Web Crypto API not available. Please use Node.js 18+');
}

/**
 * Generate a random challenge (base64url encoded)
 */
function generateChallenge() {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  return Buffer.from(array).toString('base64url');
}

/**
 * Generate a user ID (base64url encoded)
 */
function generateUserId() {
  const array = new Uint8Array(16);
  crypto.getRandomValues(array);
  return Buffer.from(array).toString('base64url');
}

/**
 * Generate a device ID (base64url encoded)
 */
function generateDeviceId() {
  const array = new Uint8Array(16);
  crypto.getRandomValues(array);
  return Buffer.from(array).toString('base64url');
}

/**
 * Calculate risk score based on device data comparison
 */
function calculateRiskScore(newDeviceData, storedDeviceData) {
  let riskScore = 0;
  const riskFactors = [];
  
  // Geolocation change (high risk)
  if (storedDeviceData && storedDeviceData.timezone !== newDeviceData.timezone) {
    riskScore += 30;
    riskFactors.push('Timezone changed');
  }
  
  // Browser/OS change (medium-high risk)
  if (storedDeviceData && storedDeviceData.userAgent !== newDeviceData.userAgent) {
    riskScore += 25;
    riskFactors.push('Browser/OS changed');
  }
  
  // Screen resolution change (medium risk)
  if (storedDeviceData && storedDeviceData.screenResolution !== newDeviceData.screenResolution) {
    riskScore += 15;
    riskFactors.push('Screen resolution changed');
  }
  
  // Language change (low-medium risk)
  if (storedDeviceData && storedDeviceData.language !== newDeviceData.language) {
    riskScore += 10;
    riskFactors.push('Language changed');
  }
  
  // Platform change (high risk)
  if (storedDeviceData && storedDeviceData.platform !== newDeviceData.platform) {
    riskScore += 20;
    riskFactors.push('Platform changed');
  }
  
  // New device (medium risk - first time)
  if (!storedDeviceData) {
    riskScore += 20;
    riskFactors.push('New device');
  }
  
  return {
    score: Math.min(riskScore, 100), // Cap at 100
    factors: riskFactors,
    level: riskScore < 20 ? 'low' : riskScore < 50 ? 'medium' : riskScore < 75 ? 'high' : 'critical'
  };
}

/**
 * Create device fingerprint from collected data
 */
async function createDeviceFingerprint(deviceData) {
  // Create a hash of key device characteristics for comparison
  const fingerprintData = [
    deviceData.userAgent,
    deviceData.platform,
    deviceData.screenResolution,
    deviceData.timezone,
    deviceData.language
  ].join('|');
  
  const fingerprintBuffer = Buffer.from(fingerprintData);
  const hashBuffer = await crypto.subtle.digest('SHA-256', fingerprintBuffer);
  return Buffer.from(hashBuffer).toString('base64url');
}

/**
 * Verify the signature in the attestation response
 * This is a simplified version - in production, you'd verify the full attestation
 */
async function verifyAttestation(attestationObject, clientDataJSON, challenge) {
  // Parse clientDataJSON
  const clientData = JSON.parse(Buffer.from(clientDataJSON, 'base64url').toString());
  
  // Verify challenge matches
  if (clientData.challenge !== challenge) {
    throw new Error('Challenge mismatch');
  }
  
  // Verify origin (in production, check against your domain)
  // For localhost demo, we'll skip strict origin checking
  
  // Verify type
  if (clientData.type !== 'webauthn.create') {
    throw new Error('Invalid type');
  }
  
  // Extract credential ID and public key from attestationObject
  // This is simplified - real implementation would parse CBOR properly
  // For demo purposes, we'll store the raw attestation
  return {
    credentialId: generateChallenge(), // Simplified - would extract from attestation
    publicKey: attestationObject, // Simplified - would extract actual public key
  };
}

/**
 * Verify the signature in the assertion response
 */
async function verifyAssertion(authenticatorData, clientDataJSON, signature, publicKey, challenge) {
  // Parse clientDataJSON
  const clientData = JSON.parse(Buffer.from(clientDataJSON, 'base64url').toString());
  
  // Verify challenge
  if (clientData.challenge !== challenge) {
    throw new Error('Challenge mismatch');
  }
  
  // Verify type
  if (clientData.type !== 'webauthn.get') {
    throw new Error('Invalid type');
  }
  
  // In a real implementation, you would:
  // 1. Verify the signature using the public key
  // 2. Check the authenticator data flags
  // 3. Verify the user presence/verification flags
  
  // For this demo, we'll do basic validation
  const clientDataHash = Buffer.from(await crypto.subtle.digest('SHA-256', Buffer.from(clientDataJSON, 'base64url')));
  const dataToVerify = Buffer.concat([
    Buffer.from(authenticatorData, 'base64url'),
    clientDataHash
  ]);
  
  // Note: Full signature verification would require parsing the public key
  // and using it to verify. This is simplified for the demo.
  return true;
}

const server = http.createServer(async (req, res) => {
  // CORS headers for local development
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  
  if (req.method === 'OPTIONS') {
    res.writeHead(200);
    res.end();
    return;
  }
  
  // Construct URL safely
  const host = req.headers.host || 'localhost:3000';
  let url;
  try {
    url = new URL(req.url, `http://${host}`);
  } catch (err) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: `Invalid URL: ${err.message}` }));
    return;
  }
  
  // Debug logging for API routes
  if (url.pathname.startsWith('/api/')) {
    console.log(`[${req.method}] ${url.pathname}${url.search}`);
  }
  
  // Serve static files
  if (url.pathname === '/' || url.pathname === '/index.html') {
    try {
      const html = readFileSync(join(__dirname, 'index.html'), 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(html);
      return;
    } catch (err) {
      res.writeHead(404);
      res.end('Not found');
      return;
    }
  }
  
  if (url.pathname === '/app.js') {
    try {
      const js = readFileSync(join(__dirname, 'app.js'), 'utf8');
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end(js);
      return;
    } catch (err) {
      res.writeHead(404);
      res.end('Not found');
      return;
    }
  }
  
  // API endpoints
  if (url.pathname === '/api/register/start' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk.toString(); });
    req.on('end', async () => {
      try {
        const { username } = JSON.parse(body);
        
        if (!username) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Username required' }));
          return;
        }
        
        // Check if user exists
        if (users.has(username)) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'User already exists' }));
          return;
        }
        
        // Generate challenge
        const challenge = generateChallenge();
        const userId = generateUserId();
        
        // Store challenge
        challenges.set(challenge, {
          type: 'registration',
          userId,
          username,
          timestamp: Date.now()
        });
        
        // Clean up old challenges (older than 5 minutes)
        const now = Date.now();
        for (const [ch, data] of challenges.entries()) {
          if (now - data.timestamp > 300000) {
            challenges.delete(ch);
          }
        }
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          challenge,
          userId,
          rp: {
            name: 'FIDO2 Demo',
            id: 'localhost'
          },
          user: {
            id: userId,
            name: username,
            displayName: username
          },
          pubKeyCredParams: [
            { type: 'public-key', alg: -7 }, // ES256
            { type: 'public-key', alg: -257 } // RS256
          ],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            userVerification: 'preferred'
          },
          timeout: 60000,
          attestation: 'direct'
        }));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }
  
  if (url.pathname === '/api/register/finish' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk.toString(); });
    req.on('end', async () => {
      try {
        const { username, credential, challenge, deviceData } = JSON.parse(body);
        
        // Verify challenge
        const challengeData = challenges.get(challenge);
        if (!challengeData || challengeData.type !== 'registration') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid challenge' }));
          return;
        }
        
        if (challengeData.username !== username) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Username mismatch' }));
          return;
        }
        
        // Verify attestation
        const { credentialId, publicKey } = await verifyAttestation(
          credential.response.attestationObject,
          credential.response.clientDataJSON,
          challenge
        );
        
        // Store credential
        if (!users.has(username)) {
          users.set(username, {
            id: challengeData.userId,
            username,
            credentials: [],
            email: null,
            trustedDevices: []
          });
        } else if (!users.get(username).email) {
          users.get(username).email = null;
        }
        if (!users.get(username).trustedDevices) {
          users.get(username).trustedDevices = [];
        }
        
        users.get(username).credentials.push({
          id: credential.id,
          publicKey,
          counter: 0
        });
        
        // Handle device binding if device data provided
        let deviceId = null;
        if (deviceData) {
          deviceId = generateDeviceId();
          const fingerprint = await createDeviceFingerprint(deviceData);
          const riskAssessment = calculateRiskScore(deviceData, null); // New device
          
          const deviceInfo = {
            deviceId,
            fingerprint,
            deviceData: {
              userAgent: deviceData.userAgent,
              platform: deviceData.platform,
              screenResolution: deviceData.screenResolution,
              timezone: deviceData.timezone,
              language: deviceData.language,
              cookieEnabled: deviceData.cookieEnabled,
              doNotTrack: deviceData.doNotTrack
            },
            firstSeen: new Date().toISOString(),
            lastSeen: new Date().toISOString(),
            riskScore: riskAssessment.score,
            riskLevel: riskAssessment.level,
            isTrusted: true,
            bindingMethod: 'registration'
          };
          
          users.get(username).trustedDevices.push(deviceInfo);
          deviceFingerprints.set(deviceId, deviceInfo);
        }
        
        // Remove challenge
        challenges.delete(challenge);
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: true, deviceId }));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }
  
  if (url.pathname === '/api/authenticate/start' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk.toString(); });
    req.on('end', async () => {
      try {
        const { username } = JSON.parse(body);
        
        if (!username) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Username required' }));
          return;
        }
        
        const user = users.get(username);
        if (!user) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'User not found' }));
          return;
        }
        
        if (user.credentials.length === 0) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'No credentials found' }));
          return;
        }
        
        // Generate challenge
        const challenge = generateChallenge();
        
        // Store challenge
        challenges.set(challenge, {
          type: 'authentication',
          userId: user.id,
          username,
          timestamp: Date.now()
        });
        
        // Get allowed credentials
        const allowCredentials = user.credentials.map(cred => ({
          id: cred.id,
          type: 'public-key'
        }));
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          challenge,
          allowCredentials,
          timeout: 60000,
          userVerification: 'preferred'
        }));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }
  
  if (url.pathname === '/api/authenticate/finish' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk.toString(); });
    req.on('end', async () => {
      try {
        const { username, assertion, challenge, deviceData, deviceId } = JSON.parse(body);
        
        // Verify challenge
        const challengeData = challenges.get(challenge);
        if (!challengeData || challengeData.type !== 'authentication') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid challenge' }));
          return;
        }
        
        if (challengeData.username !== username) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Username mismatch' }));
          return;
        }
        
        const user = users.get(username);
        if (!user) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'User not found' }));
          return;
        }
        
        // Find credential
        const credential = user.credentials.find(c => c.id === assertion.id);
        if (!credential) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Credential not found' }));
          return;
        }
        
        // Verify assertion
        await verifyAssertion(
          assertion.response.authenticatorData,
          assertion.response.clientDataJSON,
          assertion.response.signature,
          credential.publicKey,
          challenge
        );
        
        // Update counter (simplified - would check counter in real implementation)
        credential.counter++;
        
        // Handle device data and risk assessment
        let riskAssessment = null;
        let deviceInfo = null;
        if (deviceData) {
          if (!user.trustedDevices) {
            user.trustedDevices = [];
          }
          
          // Check if device is already known
          let existingDevice = null;
          if (deviceId) {
            existingDevice = user.trustedDevices.find(d => d.deviceId === deviceId);
          }
          
          // If not found by deviceId, try to find by fingerprint
          if (!existingDevice) {
            const fingerprint = await createDeviceFingerprint(deviceData);
            existingDevice = user.trustedDevices.find(d => d.fingerprint === fingerprint);
          }
          
          if (existingDevice) {
            // Update existing device
            riskAssessment = calculateRiskScore(deviceData, existingDevice.deviceData);
            existingDevice.lastSeen = new Date().toISOString();
            existingDevice.riskScore = riskAssessment.score;
            existingDevice.riskLevel = riskAssessment.level;
            // Update device data if changed
            existingDevice.deviceData = {
              userAgent: deviceData.userAgent,
              platform: deviceData.platform,
              screenResolution: deviceData.screenResolution,
              timezone: deviceData.timezone,
              language: deviceData.language,
              cookieEnabled: deviceData.cookieEnabled,
              doNotTrack: deviceData.doNotTrack
            };
            deviceInfo = existingDevice;
          } else {
            // New device - bind it
            const newDeviceId = generateDeviceId();
            const fingerprint = await createDeviceFingerprint(deviceData);
            riskAssessment = calculateRiskScore(deviceData, null);
            
            deviceInfo = {
              deviceId: newDeviceId,
              fingerprint,
              deviceData: {
                userAgent: deviceData.userAgent,
                platform: deviceData.platform,
                screenResolution: deviceData.screenResolution,
                timezone: deviceData.timezone,
                language: deviceData.language,
                cookieEnabled: deviceData.cookieEnabled,
                doNotTrack: deviceData.doNotTrack
              },
              firstSeen: new Date().toISOString(),
              lastSeen: new Date().toISOString(),
              riskScore: riskAssessment.score,
              riskLevel: riskAssessment.level,
              isTrusted: riskAssessment.score < 50, // Auto-trust if low risk
              bindingMethod: 'authentication'
            };
            
            user.trustedDevices.push(deviceInfo);
            deviceFingerprints.set(newDeviceId, deviceInfo);
          }
        }
        
        // Remove challenge
        challenges.delete(challenge);
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ 
          success: true, 
          message: 'Authentication successful',
          deviceId: deviceInfo ? deviceInfo.deviceId : null,
          riskAssessment: riskAssessment ? {
            score: riskAssessment.score,
            level: riskAssessment.level,
            factors: riskAssessment.factors
          } : null
        }));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }
  
  // List users (for demo purposes)
  if (url.pathname === '/api/users' && req.method === 'GET') {
    const userList = Array.from(users.values()).map(u => ({
      username: u.username,
      credentialCount: u.credentials.length
    }));
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(userList));
    return;
  }
  
  // Get user's trusted devices (must be before /api/devices/ route)
  if (url.pathname === '/api/devices' && req.method === 'GET') {
    console.log('Matched /api/devices route');
    try {
      const username = url.searchParams.get('username');
      console.log('GET /api/devices - username:', username);
      console.log('Users in map:', Array.from(users.keys()));
      
      if (!username) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Username required' }));
        return;
      }
      
      const user = users.get(username);
      console.log('User found:', !!user);
      
      if (!user) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'User not found', availableUsers: Array.from(users.keys()) }));
        return;
      }
      
      // Ensure trustedDevices array exists
      if (!user.trustedDevices) {
        user.trustedDevices = [];
      }
      
      console.log('Trusted devices count:', user.trustedDevices.length);
      
      const devices = user.trustedDevices.map(device => ({
        deviceId: device.deviceId,
        deviceData: device.deviceData,
        firstSeen: device.firstSeen,
        lastSeen: device.lastSeen,
        riskScore: device.riskScore,
        riskLevel: device.riskLevel,
        isTrusted: device.isTrusted,
        bindingMethod: device.bindingMethod
      }));
      
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(devices));
    } catch (err) {
      console.error('Error in /api/devices:', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: err.message, stack: err.stack }));
    }
    return;
  }
  
  // Get device details
  if (url.pathname.startsWith('/api/devices/') && req.method === 'GET') {
    const deviceId = url.pathname.split('/').pop();
    const device = deviceFingerprints.get(deviceId);
    
    if (!device) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Device not found' }));
      return;
    }
    
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(device));
    return;
  }
  
  // Remove trusted device
  if (url.pathname.startsWith('/api/devices/') && req.method === 'DELETE') {
    let body = '';
    req.on('data', chunk => { body += chunk.toString(); });
    req.on('end', () => {
      try {
        const { username, deviceId } = JSON.parse(body);
        
        if (!username || !deviceId) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Username and deviceId required' }));
          return;
        }
        
        const user = users.get(username);
        if (!user) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'User not found' }));
          return;
        }
        
        if (!user.trustedDevices) {
          user.trustedDevices = [];
        }
        
        const deviceIndex = user.trustedDevices.findIndex(d => d.deviceId === deviceId);
        if (deviceIndex === -1) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Device not found' }));
          return;
        }
        
        user.trustedDevices.splice(deviceIndex, 1);
        deviceFingerprints.delete(deviceId);
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: true, message: 'Device removed' }));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }
  
  // Recovery: Initiate
  if (url.pathname === '/api/recovery/initiate' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk.toString(); });
    req.on('end', async () => {
      try {
        const { email, method } = JSON.parse(body);
        
        if (!email) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Email required' }));
          return;
        }
        
        // Find user by email (or create mapping if doesn't exist)
        let username = emailToUsername.get(email);
        if (!username) {
          // For demo: if user doesn't exist, we'll still send code (don't reveal)
          // In production, you'd check if email exists first
        }
        
        let code, token, codeHash, tokenHash;
        const expiresAt = Date.now() + (method === 'code' ? 15 * 60 * 1000 : 60 * 60 * 1000); // 15 min or 1 hour
        
        if (method === 'code') {
          // Generate 6-digit code
          code = Math.floor(100000 + Math.random() * 900000).toString();
          // Hash the code with email as salt
          const codeData = code + email;
          const codeBuffer = Buffer.from(codeData);
          const hashBuffer = await crypto.subtle.digest('SHA-256', codeBuffer);
          codeHash = Buffer.from(hashBuffer).toString('base64url');
        } else {
          // Generate magic link token
          const tokenArray = new Uint8Array(32);
          crypto.getRandomValues(tokenArray);
          token = Buffer.from(tokenArray).toString('base64url');
          const tokenBuffer = Buffer.from(token);
          const hashBuffer = await crypto.subtle.digest('SHA-256', tokenBuffer);
          tokenHash = Buffer.from(hashBuffer).toString('base64url');
        }
        
        // Store recovery data
        recoveryCodes.set(email, {
          codeHash: method === 'code' ? codeHash : null,
          tokenHash: method === 'link' ? tokenHash : null,
          method,
          expiresAt,
          used: false
        });
        
        // Simulate email sending (in production, use email service)
        if (method === 'code') {
          console.log(`\n📧 EMAIL SENT TO ${email}:`);
          console.log(`   Subject: Your account recovery code`);
          console.log(`   Your recovery code is: ${code}`);
          console.log(`   Valid for 15 minutes\n`);
        } else {
          const recoveryUrl = `http://localhost:3000/recover?token=${token}`;
          console.log(`\n📧 EMAIL SENT TO ${email}:`);
          console.log(`   Subject: Reset your account`);
          console.log(`   Click here to recover: ${recoveryUrl}`);
          console.log(`   Valid for 1 hour\n`);
        }
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ 
          success: true, 
          message: method === 'code' 
            ? 'Recovery code sent to email' 
            : 'Recovery link sent to email',
          // In demo, return code/token for testing (remove in production!)
          ...(method === 'code' ? { code } : { token })
        }));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }
  
  // Recovery: Verify
  if (url.pathname === '/api/recovery/verify' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk.toString(); });
    req.on('end', async () => {
      try {
        const { email, code, token } = JSON.parse(body);
        
        if (!email) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Email required' }));
          return;
        }
        
        const recoveryData = recoveryCodes.get(email);
        if (!recoveryData) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid recovery code or link' }));
          return;
        }
        
        if (recoveryData.used) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Recovery code/link already used' }));
          return;
        }
        
        if (Date.now() > recoveryData.expiresAt) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Recovery code/link expired' }));
          recoveryCodes.delete(email);
          return;
        }
        
        let isValid = false;
        
        if (recoveryData.method === 'code' && code) {
          // Verify code
          const codeData = code + email;
          const codeBuffer = Buffer.from(codeData);
          const hashBuffer = await crypto.subtle.digest('SHA-256', codeBuffer);
          const codeHash = Buffer.from(hashBuffer).toString('base64url');
          isValid = codeHash === recoveryData.codeHash;
        } else if (recoveryData.method === 'link' && token) {
          // Verify token
          const tokenBuffer = Buffer.from(token);
          const hashBuffer = await crypto.subtle.digest('SHA-256', tokenBuffer);
          const tokenHash = Buffer.from(hashBuffer).toString('base64url');
          isValid = tokenHash === recoveryData.tokenHash;
        }
        
        if (!isValid) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid recovery code or link' }));
          return;
        }
        
        // Mark as used
        recoveryData.used = true;
        
        // Find or create user
        let username = emailToUsername.get(email);
        if (!username) {
          // Create username from email (for demo)
          username = email.split('@')[0];
          emailToUsername.set(email, username);
        }
        
        // Ensure user exists (or create placeholder)
        if (!users.has(username)) {
          const userId = generateUserId();
          users.set(username, {
            id: userId,
            username,
            credentials: [],
            email
          });
        } else {
          users.get(username).email = email;
        }
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ 
          success: true, 
          message: 'Recovery successful. You can now create a new passkey.',
          username
        }));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }
  
  res.writeHead(404);
  res.end('Not found');
});

const PORT = 3000;
server.listen(PORT, () => {
  console.log(`FIDO2 Demo Server running on http://localhost:${PORT}`);
  console.log('Open http://localhost:3000 in your browser');
});

