<?php
/**
 * @license GPL-2.0-or-later
 */

namespace MediaWiki\Extension\ExternalAppAuth;

use MediaWiki\Auth\AuthManager;
use MediaWiki\Permissions\PermissionManager;

/**
 * - TitleReadWhitelist: pages/namespaces that stay public in a closed wiki.
 * - BeforeInitialize: anonymous visitors of a page they cannot read go straight to the login.
 * - AuthChangeFormFields: links to the external application (password reset, sign-up) on the login form.
 *
 * Hook interfaces are not declared on purpose: their namespaces changed between
 * MediaWiki releases, and HookHandlers only need the method names.
 */
class Hooks {
	/** Special pages an anonymous visitor must always reach (never redirected). */
	private const LOGIN_PAGES = [ 'Userlogin', 'Userlogout', 'CreateAccount', 'PasswordReset', 'ResetPassword', 'Confirmemail' ];

	/** @var \MediaWiki\Config\Config|\Config */
	private $config;
	/** @var \MediaWiki\Title\TitleFactory|\TitleFactory */
	private $titles;
	/** @var PermissionManager */
	private $permissions;

	/**
	 * Untyped on purpose: Config and TitleFactory moved namespaces between 1.39 and 1.4x.
	 *
	 * @param \MediaWiki\Config\Config|\Config $config
	 * @param \MediaWiki\Title\TitleFactory|\TitleFactory $titles
	 * @param PermissionManager $permissions
	 */
	public function __construct( $config, $titles, $permissions ) {
		$this->config = $config;
		$this->titles = $titles;
		$this->permissions = $permissions;
	}

	/**
	 * @param \Title $title
	 * @param \User $user
	 * @param bool &$allowed
	 * @return bool|void
	 */
	public function onTitleReadWhitelist( $title, $user, &$allowed ) {
		$namespaces = array_map( 'intval', (array)$this->config->get( 'ExternalAppAuthPublicNamespaces' ) );
		if ( in_array( $title->getNamespace(), $namespaces, true ) ) {
			$allowed = true;

			return;
		}
		foreach ( (array)$this->config->get( 'ExternalAppAuthPublicPages' ) as $page ) {
			$public = $this->titles->newFromText( (string)$page );
			if ( $public && $public->equals( $title ) ) {
				$allowed = true;

				return;
			}
		}
	}

	/**
	 * Same approach as Extension:PluggableAuth's auto-login: core throws a PermissionsError
	 * right after this hook, and the error page drops any OutputPage redirect, so the
	 * redirect is sent here and the request ends.
	 *
	 * @param \Title $title
	 * @param null $unused
	 * @param \OutputPage $output
	 * @param \User $user
	 * @param \WebRequest $request
	 * @param mixed $entryPoint
	 * @return bool|void
	 */
	public function onBeforeInitialize( $title, $unused, $output, $user, $request, $entryPoint ) {
		if ( !$this->config->get( 'ExternalAppAuthRedirectAnonymous' ) || !$title || $user->isRegistered() ) {
			return;
		}
		foreach ( self::LOGIN_PAGES as $page ) {
			if ( $title->isSpecial( $page ) ) {
				return;
			}
		}
		if ( $this->permissions->userCan( 'read', $user, $title, PermissionManager::RIGOR_QUICK ) ) {
			return;
		}
		$query = $request->getQueryValues(); // GET only: never put POSTed data in the URL
		unset( $query['title'] );
		$url = $this->titles->makeTitle( NS_SPECIAL, 'Userlogin' )->getFullURL( array_filter( [
			'returnto' => $title->getPrefixedDBkey(),
			'returntoquery' => $query ? wfArrayToCgi( $query ) : null,
		] ) );
		$request->response()->header( 'Location: ' . $url, true, 302 );
		$request->response()->header( 'Cache-Control: private, no-store' );
		exit;
	}

	/**
	 * @param \MediaWiki\Auth\AuthenticationRequest[] $requests
	 * @param array $fieldInfo
	 * @param array &$formDescriptor
	 * @param string $action
	 * @return bool|void
	 */
	public function onAuthChangeFormFields( $requests, $fieldInfo, &$formDescriptor, $action ) {
		if ( $action !== AuthManager::ACTION_LOGIN ) {
			return;
		}
		$app = (string)$this->config->get( 'ExternalAppAuthAppName' );
		$app = $app !== '' ? $app : wfMessage( 'externalappauth-appname-default' )->text();
		$links = [];
		foreach ( [
			'ExternalAppAuthPasswordResetUrl' => 'externalappauth-link-password-reset',
			'ExternalAppAuthSignupUrl' => 'externalappauth-link-signup',
		] as $setting => $message ) {
			$url = (string)$this->config->get( $setting );
			if ( $url !== '' && preg_match( '#^https?://#i', $url ) ) {
				$links[] = '<a href="' . htmlspecialchars( $url ) . '" rel="noopener" target="_blank">'
					. htmlspecialchars( wfMessage( $message, $app )->text() ) . '</a>';
			}
		}
		if ( !$links ) {
			return;
		}
		$formDescriptor['externalappauth-links'] = [
			'type' => 'info',
			'raw' => true,
			'default' => '<div class="mw-externalappauth-links">' . implode( ' · ', $links ) . '</div>',
			'weight' => 250,
		];
	}
}
