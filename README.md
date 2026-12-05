# ExternalAppAuth

A MediaWiki extension that closes a wiki behind the login of an **external application**
(your SaaS, ERP, help-desk...). Users log in to the wiki with the same login and password
they use in the application; the application's **profile** of the user decides which wiki
groups they belong to. Nothing about any specific application is hardcoded: everything
is configured with `$wg` settings.

- Requires MediaWiki **1.39+** (PHP 7.4+). Written against the core APIs of 1.39 through 1.46 (signatures checked; no runtime test suite yet).
- Uses only public extension points: a `PrimaryAuthenticationProvider` (AuthManager) and the
  `TitleReadWhitelist`, `BeforeInitialize` and `AuthChangeFormFields` hooks. **No core patch.**
- License: GPL-2.0-or-later.

## How it works

```
Browser ──login form──▶ Wiki (Special:UserLogin)
                          │  POST {endpoint}  (server to server, HTTPS)
                          │  Header  X-Wiki-Secret: <shared secret>
                          │  Body    {"identifier": "...", "password": "..."}
                          ▼
                     External application
                          │  200 {"user": {"id": 42, "name": "Ana", "email": "ana@example.com", "profile": "carrier"}}
                          │  401/403/404/422 = invalid credentials · 429 = too many attempts
                          ▼
Wiki: account "Ana (42)" auto-created on the first login, linked to external id 42,
      groups synchronized from the profile on every login.
```

1. The user opens any page. If anonymous users cannot read it, they are redirected to
   `Special:UserLogin` (with `returnto`), unless the page is listed as public.
2. The user types the application's login (e-mail, phone, user name... whatever the
   application accepts) and password.
3. The wiki server POSTs them to the application's endpoint with the shared secret header.
   The password is **never stored** in the wiki and the secret never reaches the browser.
4. On `200`, the extension reads the user's id, name, e-mail and profile (paths are configurable).
   - The wiki account is the one already linked to that external id, or a new one named
     by `$wgExternalAppAuthUsernameFormat` (default `$name ($id)`), auto-created.
     Renaming the user in the application does **not** create a new wiki account.
   - An existing wiki account with that name that is *not* linked is never taken over
     (unless `$wgExternalAppAuthAdoptExistingAccounts`, for migrations).
   - Groups listed in `$wgExternalAppAuthGroupMap` are added/removed to match the current profile.
   - Real name and e-mail are copied (optional).
5. On a "reject" status the provider **abstains** (default), so local wiki accounts (the
   installer admin, bot accounts) still log in with their local password.
6. On `429` the user sees "too many attempts"; on any other answer, "try again later".

### Endpoint contract

| | |
|---|---|
| Method | `POST`, `Content-Type: application/json` |
| Auth | header `$wgExternalAppAuthSecretHeader` (default `X-Wiki-Secret`) = shared secret (32+ chars) |
| Body | `{ "<identifier field>": "...", "<password field>": "..." }` (`$wgExternalAppAuthRequestFields`) |
| Success | `200` + JSON with at least a stable id; name, e-mail and profile are optional (`$wgExternalAppAuthResponseFields`, dot paths). `profile` may be a string or a list. |
| Wrong credentials / no access | one of `$wgExternalAppAuthRejectStatuses` (default 401, 403, 404, 422) |
| Throttled | one of `$wgExternalAppAuthThrottleStatuses` (default 429) |

The application should compare the secret in constant time, rate-limit per identifier,
refuse inactive users, and return only what the wiki needs (never tokens or API keys).

## Installation

1. Download into `extensions/ExternalAppAuth`:
   ```sh
   cd extensions
   git clone https://github.com/ControleOnline/mediawiki-extension-ExternalAppAuth.git ExternalAppAuth
   ```
2. Add to `LocalSettings.php` (example below) and keep the secret in the server environment.
3. Optional: install [Extension:Lockdown](https://www.mediawiki.org/wiki/Extension:Lockdown)
   to restrict namespaces per group.

## LocalSettings.php example

```php
wfLoadExtension( 'ExternalAppAuth' );

$wgExternalAppAuthEndpoint = 'https://app.example.com/api/wiki/auth';
$wgExternalAppAuthSecret = getenv( 'WIKI_AUTH_SECRET' ) ?: ''; // same value as in the application; never commit it
$wgExternalAppAuthAppName = 'Example App';
$wgExternalAppAuthPasswordResetUrl = 'https://app.example.com/forgot-password';
// $wgExternalAppAuthSignupUrl = 'https://app.example.com/signup';

// Application profile => wiki group(s)
$wgExternalAppAuthGroupMap = [
	'admin'    => [ 'app-staff', 'editor' ],
	'customer' => 'customer',
	'partner'  => 'partner',
];
$wgGroupPermissions['app-staff']['read'] = true;
$wgGroupPermissions['editor']['edit'] = true;
$wgGroupPermissions['customer']['read'] = true;
$wgGroupPermissions['partner']['read'] = true;

// Closed wiki: anonymous visitors only see the login page and the public pages below.
$wgGroupPermissions['*']['read'] = false;
$wgGroupPermissions['*']['edit'] = false;
$wgGroupPermissions['*']['createaccount'] = false;
$wgGroupPermissions['*']['autocreateaccount'] = true; // accounts are created on the first login
// Logged-in users without a mapped group read nothing; readers do not edit.
$wgGroupPermissions['user']['read'] = false;
$wgGroupPermissions['user']['edit'] = false;
$wgGroupPermissions['sysop']['read'] = true;
$wgGroupPermissions['bot']['read'] = true;
// Optional: accounts and passwords are managed in the application (this also disables reset for local accounts).
$wgPasswordResetRoutes = [ 'username' => false, 'email' => false ];

// What stays public
$wgExternalAppAuthPublicPages = [ 'Main Page' ];
$wgExternalAppAuthPublicNamespaces = [ /* e.g. NS_HELP */ ];
```

### All settings

| Setting | Default | Meaning |
|---|---|---|
| `$wgExternalAppAuthEndpoint` | `''` | Credential check URL. Empty disables the extension's login. Must be HTTPS. |
| `$wgExternalAppAuthSecret` | `''` | Shared secret (32+ chars). Load it from the environment. |
| `$wgExternalAppAuthSecretHeader` | `X-Wiki-Secret` | Header carrying the secret. |
| `$wgExternalAppAuthAllowInsecureEndpoint` | `false` | Allow `http://` (local development only). |
| `$wgExternalAppAuthTimeout` | `10` | Seconds. |
| `$wgExternalAppAuthRequestFields` | `identifier`, `password` | JSON keys sent. |
| `$wgExternalAppAuthResponseFields` | `user.id`, `user.name`, `user.email`, `user.profile` | Dot paths read from the answer. |
| `$wgExternalAppAuthRejectStatuses` | `[401, 403, 404, 422]` | "Invalid credentials". |
| `$wgExternalAppAuthThrottleStatuses` | `[429]` | "Too many attempts". |
| `$wgExternalAppAuthLocalFallback` | `true` | On reject, let local wiki accounts try their local password. |
| `$wgExternalAppAuthGroupMap` | `[]` | Profile => group or list of groups. All groups here are managed (added/removed). |
| `$wgExternalAppAuthRequireMappedProfile` | `true` | With a non-empty map, refuse unmapped profiles. |
| `$wgExternalAppAuthUsernameFormat` | `$name ($id)` | Name of new wiki accounts. |
| `$wgExternalAppAuthAdoptExistingAccounts` | `false` | Link existing unlinked accounts with the same name (migration). |
| `$wgExternalAppAuthSyncUserInfo` | `true` | Copy real name and e-mail on every login. |
| `$wgExternalAppAuthPublicPages` | `[]` | Titles readable by anyone. |
| `$wgExternalAppAuthPublicNamespaces` | `[]` | Namespaces readable by anyone. |
| `$wgExternalAppAuthRedirectAnonymous` | `true` | Redirect anonymous visitors of non-readable pages to the login. |
| `$wgExternalAppAuthAppName` | `''` | Name shown on the login form. |
| `$wgExternalAppAuthPasswordResetUrl` / `$wgExternalAppAuthSignupUrl` | `''` | Links shown on the login form. |

### Notes

- Bots/MCP readers: use a local account in the `bot` group with a bot password
  (`Special:BotPasswords`); the API is not affected by this extension.
- Search may show titles of namespaces a group cannot read when using Lockdown;
  see [Lockdown › Searching](https://www.mediawiki.org/wiki/Extension:Lockdown).
- Migrating from another integration that created accounts named like the format:
  enable `$wgExternalAppAuthAdoptExistingAccounts` for a while, so each account gets linked
  on its next login, then disable it.

---

## Português (pt-BR)

Extensão do MediaWiki que **fecha a wiki atrás do login de uma aplicação externa**. O usuário
entra na wiki com o mesmo login e a mesma senha da aplicação, e o **perfil** dele na aplicação
define os grupos da wiki. Nada é específico de uma aplicação: tudo se configura por `$wg`.

**Como funciona**

1. Quem não está logado e abre uma página que não pode ler vai direto para `Especial:Entrar`.
   As páginas e os namespaces públicos (`$wgExternalAppAuthPublicPages` / `PublicNamespaces`) continuam abertos.
2. O servidor da wiki faz `POST` no endpoint da aplicação com o login e a senha, mais o segredo
   compartilhado no cabeçalho `X-Wiki-Secret`. A senha não fica guardada na wiki e o segredo não vai ao navegador.
3. Com `200`, a conta da wiki é a que já está vinculada ao id externo. Se não houver, uma conta nova
   `Nome (id)` é criada no primeiro login. Mudar o nome na aplicação não cria outra conta.
   Os grupos do `$wgExternalAppAuthGroupMap` acompanham o perfil a cada login.
4. Com 401/403/404/422, a extensão se abstém, e as contas locais da wiki (administrador, bots) entram com a senha local.
   Com 429, a mensagem é "muitas tentativas". Em qualquer outra resposta, a mensagem é "tente de novo".
5. Uma conta local que já existe com o mesmo nome nunca é tomada, salvo com `$wgExternalAppAuthAdoptExistingAccounts`, que serve para migração.

**Instalação**: clone em `extensions/ExternalAppAuth`, adicione `wfLoadExtension( 'ExternalAppAuth' );` e
as configurações do exemplo acima no `LocalSettings.php`. Guarde o segredo numa variável de ambiente
(`getenv( 'WIKI_AUTH_SECRET' )`), com o mesmo valor configurado na aplicação, e nunca o coloque no repositório.
O endpoint precisa ser HTTPS.

**Do lado da aplicação**: o endpoint deve comparar o segredo em tempo constante, limitar tentativas por
identificador, recusar usuários inativos e devolver só id, nome, e-mail e perfil.
