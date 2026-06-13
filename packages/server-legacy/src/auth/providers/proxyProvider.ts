import { randomUUID } from 'node:crypto';

import type { FetchLike, OAuthClientInformationFull, OAuthTokenRevocationRequest, OAuthTokens } from '@modelcontextprotocol/core';
import { OAuthClientInformationFullSchema, OAuthTokensSchema } from '@modelcontextprotocol/core';
import type { Request, Response } from 'express';

import type { OAuthRegisteredClientsStore } from '../clients.js';
import { ServerError } from '../errors.js';
import type { AuthorizationParams, OAuthServerProvider } from '../provider.js';
import type { AuthInfo } from '../types.js';

export type ProxyEndpoints = {
    authorizationUrl: string;
    tokenUrl: string;
    /**
     * Optional local callback URL registered with the upstream authorization server.
     *
     * When set, authorization requests send this URL upstream and the provider relays
     * the upstream callback back to the original MCP client redirect URI.
     */
    callbackUrl?: string;
    revocationUrl?: string;
    registrationUrl?: string;
};

export type ProxyOptions = {
    /**
     * Individual endpoint URLs for proxying specific OAuth operations
     */
    endpoints: ProxyEndpoints;

    /**
     * Function to verify access tokens and return auth info
     */
    verifyAccessToken: (token: string) => Promise<AuthInfo>;

    /**
     * Function to fetch client information from the upstream server
     */
    getClient: (clientId: string) => Promise<OAuthClientInformationFull | undefined>;

    /**
     * Custom fetch implementation used for all network requests.
     */
    fetch?: FetchLike;
};

type PendingAuthorization = {
    redirectUri: string;
    state?: string;
    expiresAt: number;
};

const AUTHORIZATION_STATE_TTL_MS = 10 * 60 * 1000;

/**
 * Implements an OAuth server that proxies requests to another OAuth server.
 */
export class ProxyOAuthServerProvider implements OAuthServerProvider {
    protected readonly _endpoints: ProxyEndpoints;
    protected readonly _verifyAccessToken: (token: string) => Promise<AuthInfo>;
    protected readonly _getClient: (clientId: string) => Promise<OAuthClientInformationFull | undefined>;
    protected readonly _fetch?: FetchLike;
    protected readonly _pendingAuthorizations = new Map<string, PendingAuthorization>();

    skipLocalPkceValidation = true;

    revokeToken?: (client: OAuthClientInformationFull, request: OAuthTokenRevocationRequest) => Promise<void>;

    constructor(options: ProxyOptions) {
        this._endpoints = options.endpoints;
        this._verifyAccessToken = options.verifyAccessToken;
        this._getClient = options.getClient;
        this._fetch = options.fetch;
        if (options.endpoints?.revocationUrl) {
            this.revokeToken = async (client: OAuthClientInformationFull, request: OAuthTokenRevocationRequest) => {
                const revocationUrl = this._endpoints.revocationUrl;

                if (!revocationUrl) {
                    throw new Error('No revocation endpoint configured');
                }

                const params = new URLSearchParams();
                params.set('token', request.token);
                params.set('client_id', client.client_id);
                if (client.client_secret) {
                    params.set('client_secret', client.client_secret);
                }
                if (request.token_type_hint) {
                    params.set('token_type_hint', request.token_type_hint);
                }

                const response = await (this._fetch ?? fetch)(revocationUrl, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/x-www-form-urlencoded'
                    },
                    body: params.toString()
                });
                await response.body?.cancel();

                if (!response.ok) {
                    throw new ServerError(`Token revocation failed: ${response.status}`);
                }
            };
        }
    }

    get authorizationCallbackUrl(): string | undefined {
        return this._endpoints.callbackUrl;
    }

    get clientsStore(): OAuthRegisteredClientsStore {
        const registrationUrl = this._endpoints.registrationUrl;
        return {
            getClient: this._getClient,
            ...(registrationUrl && {
                registerClient: async (client: OAuthClientInformationFull) => {
                    const response = await (this._fetch ?? fetch)(registrationUrl, {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json'
                        },
                        body: JSON.stringify(client)
                    });

                    if (!response.ok) {
                        await response.body?.cancel();
                        throw new ServerError(`Client registration failed: ${response.status}`);
                    }

                    const data = await response.json();
                    return OAuthClientInformationFullSchema.parse(data);
                }
            })
        };
    }

    async authorize(client: OAuthClientInformationFull, params: AuthorizationParams, res: Response): Promise<void> {
        // Start with required OAuth parameters
        const targetUrl = new URL(this._endpoints.authorizationUrl);
        const proxyState = this._endpoints.callbackUrl ? randomUUID() : undefined;
        const upstreamRedirectUri = this._endpoints.callbackUrl ?? params.redirectUri;

        if (proxyState) {
            this._deleteExpiredAuthorizations();
            this._pendingAuthorizations.set(proxyState, {
                redirectUri: params.redirectUri,
                state: params.state,
                expiresAt: Date.now() + AUTHORIZATION_STATE_TTL_MS
            });
        }

        const searchParams = new URLSearchParams({
            client_id: client.client_id,
            response_type: 'code',
            redirect_uri: upstreamRedirectUri,
            code_challenge: params.codeChallenge,
            code_challenge_method: 'S256'
        });

        // Add optional standard OAuth parameters
        if (proxyState) {
            searchParams.set('state', proxyState);
        } else if (params.state) {
            searchParams.set('state', params.state);
        }
        if (params.scopes?.length) searchParams.set('scope', params.scopes.join(' '));
        if (params.resource) searchParams.set('resource', params.resource.href);

        targetUrl.search = searchParams.toString();
        res.redirect(targetUrl.toString());
    }

    async handleAuthorizationCallback(req: Request, res: Response): Promise<void> {
        this._deleteExpiredAuthorizations();

        const state = getSingleQueryParam(req.query.state);
        const pending = state ? this._pendingAuthorizations.get(state) : undefined;

        if (!state || !pending) {
            res.status(400).json({ error: 'invalid_request', error_description: 'Unknown OAuth authorization state' });
            return;
        }

        this._pendingAuthorizations.delete(state);

        const redirectUrl = new URL(pending.redirectUri);
        const error = getSingleQueryParam(req.query.error);
        const errorDescription = getSingleQueryParam(req.query.error_description);
        const code = getSingleQueryParam(req.query.code);

        if (error) {
            redirectUrl.searchParams.set('error', error);
            if (errorDescription) {
                redirectUrl.searchParams.set('error_description', errorDescription);
            }
        } else if (code) {
            redirectUrl.searchParams.set('code', code);
        } else {
            redirectUrl.searchParams.set('error', 'invalid_request');
            redirectUrl.searchParams.set('error_description', 'Missing authorization code');
        }

        if (pending.state) {
            redirectUrl.searchParams.set('state', pending.state);
        }

        res.redirect(302, redirectUrl.toString());
    }

    async challengeForAuthorizationCode(_client: OAuthClientInformationFull, _authorizationCode: string): Promise<string> {
        // In a proxy setup, we don't store the code challenge ourselves
        // Instead, we proxy the token request and let the upstream server validate it
        return '';
    }

    async exchangeAuthorizationCode(
        client: OAuthClientInformationFull,
        authorizationCode: string,
        codeVerifier?: string,
        redirectUri?: string,
        resource?: URL
    ): Promise<OAuthTokens> {
        const params = new URLSearchParams({
            grant_type: 'authorization_code',
            client_id: client.client_id,
            code: authorizationCode
        });

        if (client.client_secret) {
            params.append('client_secret', client.client_secret);
        }

        if (codeVerifier) {
            params.append('code_verifier', codeVerifier);
        }

        const upstreamRedirectUri = this._endpoints.callbackUrl ?? redirectUri;
        if (upstreamRedirectUri) {
            params.append('redirect_uri', upstreamRedirectUri);
        }

        if (resource) {
            params.append('resource', resource.href);
        }

        const response = await (this._fetch ?? fetch)(this._endpoints.tokenUrl, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: params.toString()
        });

        if (!response.ok) {
            await response.body?.cancel();
            throw new ServerError(`Token exchange failed: ${response.status}`);
        }

        const data = await response.json();
        return OAuthTokensSchema.parse(data);
    }

    async exchangeRefreshToken(
        client: OAuthClientInformationFull,
        refreshToken: string,
        scopes?: string[],
        resource?: URL
    ): Promise<OAuthTokens> {
        const params = new URLSearchParams({
            grant_type: 'refresh_token',
            client_id: client.client_id,
            refresh_token: refreshToken
        });

        if (client.client_secret) {
            params.set('client_secret', client.client_secret);
        }

        if (scopes?.length) {
            params.set('scope', scopes.join(' '));
        }

        if (resource) {
            params.set('resource', resource.href);
        }

        const response = await (this._fetch ?? fetch)(this._endpoints.tokenUrl, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: params.toString()
        });

        if (!response.ok) {
            await response.body?.cancel();
            throw new ServerError(`Token refresh failed: ${response.status}`);
        }

        const data = await response.json();
        return OAuthTokensSchema.parse(data);
    }

    async verifyAccessToken(token: string): Promise<AuthInfo> {
        return this._verifyAccessToken(token);
    }

    protected _deleteExpiredAuthorizations(): void {
        const now = Date.now();
        for (const [state, pending] of this._pendingAuthorizations) {
            if (pending.expiresAt <= now) {
                this._pendingAuthorizations.delete(state);
            }
        }
    }
}

function getSingleQueryParam(value: unknown): string | undefined {
    return typeof value === 'string' ? value : undefined;
}
