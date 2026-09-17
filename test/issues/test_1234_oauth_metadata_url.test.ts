import { describe, it, expect, vi, beforeEach } from 'vitest';
import { auth, type OAuthClientProvider } from '../../src/client/auth.js';

describe('Issue #1234 - Resource metadata URL lost after redirect', () => {
    const mockFetch = vi.fn();
    global.fetch = mockFetch;

    beforeEach(() => {
        mockFetch.mockReset();
    });

    it('should capture and save the discovered resource metadata URL', async () => {
        const serverUrl = 'https://mcp-server.example.com';
        const wellKnownUrl = 'https://mcp-server.example.com/.well-known/oauth-protected-resource';
        const authServerUrl = 'https://auth.example.com';
        const authWellKnownUrl = 'https://auth.example.com/.well-known/oauth-authorization-server';

        const resourceMetadata = {
            resource: 'https://mcp-server.example.com',
            authorization_servers: [authServerUrl]
        };

        const authMetadata = {
            issuer: authServerUrl,
            authorization_endpoint: `${authServerUrl}/auth`,
            token_endpoint: `${authServerUrl}/token`,
            registration_endpoint: `${authServerUrl}/register`,
            response_types_supported: ['code'],
            grant_types_supported: ['authorization_code'],
            code_challenge_methods_supported: ['S256']
        };

        const clientInformation = {
            client_id: 'test-client-id',
            client_secret: 'test-client-secret'
        };

        // Mock discovery and registration calls
        mockFetch.mockImplementation(async url => {
            const urlStr = String(url);
            if (urlStr === wellKnownUrl) {
                return new Response(JSON.stringify(resourceMetadata), {
                    status: 200
                });
            }
            if (urlStr === authWellKnownUrl) {
                return new Response(JSON.stringify(authMetadata), {
                    status: 200
                });
            }
            if (urlStr === `${authServerUrl}/register`) {
                return new Response(JSON.stringify(clientInformation), {
                    status: 201
                });
            }
            return new Response(null, { status: 404 });
        });

        const saveDiscoveryState = vi.fn();
        const provider: OAuthClientProvider = {
            clientMetadata: {
                client_name: 'Test Client',
                redirect_uris: ['https://client.example.com/callback']
            },
            redirectUrl: 'https://client.example.com/callback',
            clientInformation: () => undefined,
            tokens: () => undefined,
            saveTokens: vi.fn(),
            codeVerifier: () => '',
            saveDiscoveryState,
            saveClientInformation: vi.fn(),
            saveCodeVerifier: vi.fn(),
            redirectToAuthorization: () => {}
        };

        try {
            await auth(provider, { serverUrl });
        } catch {
            // Ignore errors after discovery
        }

        expect(saveDiscoveryState).toHaveBeenCalled();
        const savedState = saveDiscoveryState.mock.calls[0][0];

        expect(savedState.resourceMetadataUrl).toBe(wellKnownUrl);
        expect(savedState.authorizationServerMetadataUrl).toBe(authWellKnownUrl);
    });
});
