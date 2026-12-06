import { TestBed } from '@angular/core/testing';
import { PLATFORM_ID } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Router } from '@angular/router';
import { OAuth2Service } from './oauth2.service';
import { OAuth2StorageService } from './oauth2-storage.service';
import { OAuth2Config } from '../models/oauth2-config.model';
import { OAUTH2_STORAGE_KEYS } from '../models/oauth2-types.model';
import { OAUTH2_CONFIG_TOKEN } from '../tokens/oauth2-config.token';

describe('OAuth2Service - navigateToAccountManagement', () => {
  const baseConfig: OAuth2Config = {
    clientId: 'ng-client-123',
    redirectUri: 'http://localhost/oauth2/callback',
    authorizationEndpoint: 'https://auth.witspry.com/auth/authorize',
    tokenEndpoint: 'https://auth.witspry.com/oauth/token',
    scope: 'openid profile email',
    redirectRoute: '/console/dashboard',
    autoRefresh: false,
  };

  let mockStorageService: jest.Mocked<OAuth2StorageService>;
  let mockHttp: jest.Mocked<HttpClient>;
  let mockRouter: jest.Mocked<Router>;

  const createService = (platformId: string = 'browser') => {
    TestBed.configureTestingModule({
      providers: [
        OAuth2Service,
        { provide: OAUTH2_CONFIG_TOKEN, useValue: baseConfig },
        { provide: PLATFORM_ID, useValue: platformId },
        { provide: HttpClient, useValue: mockHttp },
        { provide: Router, useValue: mockRouter },
        { provide: OAuth2StorageService, useValue: mockStorageService },
      ],
    });
    return TestBed.inject(OAuth2Service);
  };

  beforeEach(() => {
    const store = new Map<string, string>();
    store.set(OAUTH2_STORAGE_KEYS.ACCESS_TOKEN, 'acc-ng-1');
    store.set(OAUTH2_STORAGE_KEYS.TOKEN_EXPIRES_AT, String(Date.now() + 3600_000));
    store.set(OAUTH2_STORAGE_KEYS.REFRESH_TOKEN, 'ref-ng-1');

    mockStorageService = {
      isAvailable: jest.fn().mockReturnValue(true),
      getItem: jest.fn((k: string) => store.get(k) ?? null),
      setItem: jest.fn((k: string, v: string) => {
        store.set(k, v);
      }),
      removeItem: jest.fn((k: string) => {
        store.delete(k);
      }),
      clearAll: jest.fn(() => store.clear()),
    } as any;

    mockHttp = { post: jest.fn(), get: jest.fn() } as any;
    mockRouter = { navigate: jest.fn() } as any;
  });

  afterEach(() => {
    jest.restoreAllMocks();
    TestBed.resetTestingModule();
  });

  it('posts returnTo using window.location.href by default, or resolved relative/absolute returnTo', async () => {
    const service = createService('browser');
    window.history.replaceState(null, '', '/console/users?page=2');

    const submitSpy = jest.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(() => {});
    (globalThis as any).fetch = jest.fn().mockImplementation(async () => ({
      json: async () => ({ csrfToken: 'csrf-ng-1' }),
    }));

    const readLastForm = () => {
      const forms = document.querySelectorAll('form');
      const form = forms[forms.length - 1] as HTMLFormElement;
      const inputs = Object.fromEntries(
        Array.from(form.querySelectorAll('input')).map((el) => [el.name, el.value]),
      );
      const action = form.action;
      form.remove();
      return { action, inputs };
    };

    await service.navigateToAccountManagement();
    let submitted = readLastForm();
    expect(submitSpy).toHaveBeenCalledTimes(1);
    expect(submitted.action).toBe('https://auth.witspry.com/auth/account/session');
    expect(submitted.inputs).toEqual({
      _csrf: 'csrf-ng-1',
      refreshToken: 'ref-ng-1',
      clientId: 'ng-client-123',
      redirectUri: 'http://localhost/oauth2/callback',
      returnTo: window.location.href,
    });

    await service.navigateToAccountManagement('/dashboard');
    submitted = readLastForm();
    expect(submitted.inputs['returnTo']).toBe(`${window.location.origin}/dashboard`);

    await service.navigateToAccountManagement('http://localhost/custom');
    submitted = readLastForm();
    expect(submitted.inputs['returnTo']).toBe('http://localhost/custom');
  });

  it('throws when refresh token is missing or when invoked on non-browser platform', async () => {
    const serverService = createService('server');
    await expect(serverService.navigateToAccountManagement()).rejects.toThrow(
      'navigateToAccountManagement requires a browser environment.',
    );

    TestBed.resetTestingModule();
    mockStorageService.getItem.mockReturnValue(null);
    const browserService = createService('browser');
    await expect(browserService.navigateToAccountManagement()).rejects.toThrow(
      'No refresh token available to access account management.',
    );
  });
});
