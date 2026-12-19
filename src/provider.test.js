'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');

test('creates ephemeral tokens using the v1alpha Live API', async () => {
  const providerPath = require.resolve('./provider');
  const sdkPath = require.resolve('@google/genai');
  const previousProvider = require.cache[providerPath];
  const previousSdk = require.cache[sdkPath];
  let clientOptions;

  require.cache[sdkPath] = {
    id: sdkPath,
    filename: sdkPath,
    loaded: true,
    exports: {
      GoogleGenAI: class MockGoogleGenAI {
        constructor(options) {
          clientOptions = options;
          this.authTokens = {
            create: async () => ({ name: 'test-token' }),
          };
        }
      },
    },
  };

  try {
    delete require.cache[providerPath];
    const { createGeminiTokenProvider } = require('./provider');
    const provider = createGeminiTokenProvider({
      credentials: {
        count: 1,
        getNext: () => ({
          key: 'test-key',
          slot: 1,
          fingerprint: 'test-fingerprint',
        }),
        disable() {},
      },
      redis: {
        incr: async () => 1,
        get: async () => null,
        set: async () => 'OK',
      },
      projectId: 'test-project',
    });

    const result = await provider({
      expireTime: new Date(Date.now() + 30 * 60_000).toISOString(),
      newSessionExpireTime: new Date(Date.now() + 60_000).toISOString(),
      liveConnectConstraints: {
        model: 'gemini-2.5-flash-native-audio-preview-12-2025',
        config: { responseModalities: ['AUDIO'] },
      },
    }, new AbortController().signal);

    assert.equal(result.name, 'test-token');
    assert.equal(clientOptions.httpOptions.apiVersion, 'v1alpha');
  } finally {
    delete require.cache[providerPath];
    if (previousProvider) require.cache[providerPath] = previousProvider;
    if (previousSdk) require.cache[sdkPath] = previousSdk;
    else delete require.cache[sdkPath];
  }
});
