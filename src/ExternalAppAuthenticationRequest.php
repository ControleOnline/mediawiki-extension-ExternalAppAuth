<?php
/**
 * @license GPL-2.0-or-later
 */

namespace MediaWiki\Extension\ExternalAppAuth;

use MediaWiki\Auth\AuthenticationRequest;

/**
 * Login fields. Same names as the core password form (username/password), so the
 * form shows a single pair of fields that serves both the external application and
 * local wiki accounts. The "username" may be whatever the application accepts as a
 * login (e-mail, phone, user name...).
 */
class ExternalAppAuthenticationRequest extends AuthenticationRequest {
	/** @var string|null */
	public $username;

	/** @var string|null */
	public $password;

	/** @var string */
	private $appName;

	/**
	 * @param string $appName Name of the external application, for the labels
	 *  (optional because core may rebuild requests with `new static()`)
	 */
	public function __construct( string $appName = '' ) {
		$this->appName = $appName;
	}

	/**
	 * @return array
	 */
	public function getFieldInfo() {
		if ( $this->appName === '' ) {
			$this->appName = wfMessage( 'externalappauth-appname-default' )->text();
		}

		return [
			'username' => [
				'type' => 'string',
				'label' => wfMessage( 'externalappauth-username', $this->appName ),
				'help' => wfMessage( 'externalappauth-username-help', $this->appName ),
			],
			'password' => [
				'type' => 'password',
				'label' => wfMessage( 'externalappauth-password', $this->appName ),
				'help' => wfMessage( 'externalappauth-password-help', $this->appName ),
				'sensitive' => true,
			],
		];
	}
}
