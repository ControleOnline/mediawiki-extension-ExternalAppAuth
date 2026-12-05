<?php
/**
 * @license GPL-2.0-or-later
 */

namespace MediaWiki\Extension\ExternalAppAuth;

use MediaWiki\Auth\AbstractPrimaryAuthenticationProvider;
use MediaWiki\Auth\AuthenticationRequest;
use MediaWiki\Auth\AuthenticationResponse;
use MediaWiki\Auth\AuthManager;
use MediaWiki\Http\HttpRequestFactory;
use MediaWiki\User\UserGroupManager;
use MediaWiki\User\UserIdentityLookup;
use MediaWiki\User\UserNameUtils;
use MediaWiki\User\UserOptionsManager;
use StatusValue;
use Wikimedia\Rdbms\ILoadBalancer;

/**
 * Logs in with an account of an external application.
 *
 * The wiki server POSTs the login name and password to the application's endpoint
 * (server to server, with a shared secret header). The password is never stored in
 * the wiki. On success the application returns the user's stable id, name, e-mail and
 * profile; the wiki account is created on the first login (auto-creation), stays linked
 * to the external id, and its groups follow the profile on every login.
 *
 * When the application rejects the credentials the provider abstains (by default), so
 * local wiki accounts (installer admin, bots) keep logging in with their local password.
 */
class ExternalAppPrimaryAuthenticationProvider extends AbstractPrimaryAuthenticationProvider {
	/** User option that links a wiki account to the external id (not user-settable: not registered as a preference). */
	public const LINK_OPTION = 'externalappauth-id';

	private const MIN_SECRET_LENGTH = 32;

	/** @var HttpRequestFactory */
	private $http;
	/** @var UserGroupManager */
	private $groups;
	/** @var UserNameUtils */
	private $names;
	/** @var UserIdentityLookup */
	private $identities;
	/** @var UserOptionsManager */
	private $options;
	/** @var ILoadBalancer */
	private $lb;

	/** @var array<string,array> External account by wiki username, between authentication and postAuthentication */
	private $accounts = [];

	public function __construct(
		HttpRequestFactory $http,
		UserGroupManager $groups,
		UserNameUtils $names,
		UserIdentityLookup $identities,
		UserOptionsManager $options,
		ILoadBalancer $lb
	) {
		$this->http = $http;
		$this->groups = $groups;
		$this->names = $names;
		$this->identities = $identities;
		$this->options = $options;
		$this->lb = $lb;
	}

	/**
	 * @param string $action
	 * @param array $options
	 * @return AuthenticationRequest[]
	 */
	public function getAuthenticationRequests( $action, array $options ) {
		if ( $action !== AuthManager::ACTION_LOGIN || !$this->isConfigured() ) {
			return [];
		}

		return [ new ExternalAppAuthenticationRequest( (string)$this->config->get( 'ExternalAppAuthAppName' ) ) ];
	}

	/**
	 * @param AuthenticationRequest[] $reqs
	 * @return AuthenticationResponse
	 */
	public function beginPrimaryAuthentication( array $reqs ) {
		$req = AuthenticationRequest::getRequestByClass( $reqs, ExternalAppAuthenticationRequest::class );
		if ( !$req || !$this->isConfigured() ) {
			return AuthenticationResponse::newAbstain();
		}
		$identifier = trim( (string)$req->username );
		$password = (string)$req->password;
		if ( $identifier === '' || $password === '' ) {
			return AuthenticationResponse::newAbstain();
		}

		$fields = (array)$this->config->get( 'ExternalAppAuthRequestFields' );
		$request = $this->http->create( (string)$this->config->get( 'ExternalAppAuthEndpoint' ), [
			'method' => 'POST',
			'timeout' => (int)$this->config->get( 'ExternalAppAuthTimeout' ),
			'postData' => json_encode( [
				(string)( $fields['identifier'] ?? 'identifier' ) => $identifier,
				(string)( $fields['password'] ?? 'password' ) => $password,
			] ),
		], __METHOD__ );
		$request->setHeader( 'Content-Type', 'application/json' );
		$request->setHeader( 'Accept', 'application/json' );
		$request->setHeader(
			(string)$this->config->get( 'ExternalAppAuthSecretHeader' ),
			(string)$this->config->get( 'ExternalAppAuthSecret' )
		);
		$request->execute();
		$status = (int)$request->getStatus();

		if ( in_array( $status, array_map( 'intval', (array)$this->config->get( 'ExternalAppAuthRejectStatuses' ) ), true ) ) {
			return $this->config->get( 'ExternalAppAuthLocalFallback' )
				? AuthenticationResponse::newAbstain()
				: AuthenticationResponse::newFail( wfMessage( 'wrongpassword' ) );
		}
		if ( in_array( $status, array_map( 'intval', (array)$this->config->get( 'ExternalAppAuthThrottleStatuses' ) ), true ) ) {
			return AuthenticationResponse::newFail( wfMessage( 'externalappauth-throttled' ) );
		}

		$body = json_decode( (string)$request->getContent(), true );
		$account = $status === 200 && is_array( $body ) ? $this->readAccount( $body ) : null;
		if ( $account === null ) {
			$this->logger->warning( 'ExternalAppAuth: endpoint unavailable or unexpected answer', [ 'status' => $status ] );

			return AuthenticationResponse::newFail( wfMessage( 'externalappauth-unavailable', $this->appName() ) );
		}

		$map = (array)$this->config->get( 'ExternalAppAuthGroupMap' );
		if ( $map && $this->config->get( 'ExternalAppAuthRequireMappedProfile' ) && !$this->wantedGroups( $account['profiles'] ) ) {
			return AuthenticationResponse::newFail( wfMessage( 'externalappauth-noaccess' ) );
		}

		$username = $this->wikiUsername( $account );
		if ( $username === null ) {
			return AuthenticationResponse::newFail( wfMessage( 'externalappauth-namecollision' ) );
		}
		$this->accounts[$username] = $account;

		return AuthenticationResponse::newPass( $username );
	}

	/**
	 * Links the account to the external id, copies name/e-mail and synchronizes groups.
	 *
	 * @param \User|null $user
	 * @param AuthenticationResponse $response
	 */
	public function postAuthentication( $user, AuthenticationResponse $response ) {
		if ( $user === null || $response->status !== AuthenticationResponse::PASS || !isset( $this->accounts[$user->getName()] ) ) {
			return;
		}
		$account = $this->accounts[$user->getName()];
		unset( $this->accounts[$user->getName()] );

		if ( (string)$this->options->getOption( $user, self::LINK_OPTION ) !== $account['id'] ) {
			$this->options->setOption( $user, self::LINK_OPTION, $account['id'] );
			$this->options->saveOptions( $user );
		}

		if ( $this->config->get( 'ExternalAppAuthSyncUserInfo' ) ) {
			$changed = false;
			if ( $account['name'] !== '' && $user->getRealName() !== $account['name'] ) {
				$user->setRealName( $account['name'] );
				$changed = true;
			}
			if ( $account['email'] !== '' && $user->getEmail() !== $account['email'] ) {
				$user->setEmail( $account['email'] );
				$changed = true;
			}
			if ( $changed ) {
				$user->saveSettings();
			}
		}

		$managed = [];
		foreach ( (array)$this->config->get( 'ExternalAppAuthGroupMap' ) as $groups ) {
			$managed = array_merge( $managed, (array)$groups );
		}
		$wanted = $this->wantedGroups( $account['profiles'] );
		$current = $this->groups->getUserGroups( $user );
		foreach ( array_unique( $managed ) as $group ) {
			$group = (string)$group;
			$has = in_array( $group, $current, true );
			if ( in_array( $group, $wanted, true ) ) {
				if ( !$has ) {
					$this->groups->addUserToGroup( $user, $group );
				}
			} elseif ( $has ) {
				$this->groups->removeUserFromGroup( $user, $group );
			}
		}
	}

	/**
	 * Accounts are created by auto-creation on the first login, never by this provider.
	 *
	 * @param string $username
	 * @param int $flags
	 * @return bool
	 */
	public function testUserExists( $username, $flags = 0 ) {
		return false;
	}

	/**
	 * Passwords live in the external application; nothing to change here.
	 *
	 * @param AuthenticationRequest $req
	 * @param bool $checkData
	 * @return StatusValue
	 */
	public function providerAllowsAuthenticationDataChange( AuthenticationRequest $req, $checkData = true ) {
		return StatusValue::newGood( 'ignored' );
	}

	/**
	 * @param AuthenticationRequest $req
	 */
	public function providerChangeAuthenticationData( AuthenticationRequest $req ) {
	}

	/**
	 * @return string
	 */
	public function accountCreationType() {
		return self::TYPE_NONE;
	}

	/**
	 * @param \User $user
	 * @param \User $creator
	 * @param AuthenticationRequest[] $reqs
	 * @return AuthenticationResponse
	 */
	public function beginPrimaryAccountCreation( $user, $creator, array $reqs ) {
		return AuthenticationResponse::newAbstain();
	}

	private function isConfigured(): bool {
		$endpoint = (string)$this->config->get( 'ExternalAppAuthEndpoint' );
		if ( $endpoint === '' || strlen( (string)$this->config->get( 'ExternalAppAuthSecret' ) ) < self::MIN_SECRET_LENGTH ) {
			return false;
		}
		if ( strtolower( (string)parse_url( $endpoint, PHP_URL_SCHEME ) ) !== 'https'
			&& !$this->config->get( 'ExternalAppAuthAllowInsecureEndpoint' )
		) {
			$this->logger->warning( 'ExternalAppAuth: endpoint is not HTTPS; login through the external application is disabled' );

			return false;
		}

		return true;
	}

	private function appName(): string {
		$name = (string)$this->config->get( 'ExternalAppAuthAppName' );

		return $name !== '' ? $name : wfMessage( 'externalappauth-appname-default' )->text();
	}

	/**
	 * @param array $body Decoded JSON answer of the endpoint
	 * @return array|null [ 'id' => string, 'name' => string, 'email' => string, 'profiles' => string[] ]
	 */
	private function readAccount( array $body ): ?array {
		$paths = (array)$this->config->get( 'ExternalAppAuthResponseFields' );
		$id = self::path( $body, (string)( $paths['id'] ?? 'user.id' ) );
		if ( !is_scalar( $id ) || trim( (string)$id ) === '' ) {
			return null;
		}
		$name = self::path( $body, (string)( $paths['name'] ?? '' ) );
		$email = self::path( $body, (string)( $paths['email'] ?? '' ) );
		$profiles = self::path( $body, (string)( $paths['profile'] ?? '' ) );
		$profiles = is_array( $profiles ) ? $profiles : ( $profiles === null ? [] : [ $profiles ] );

		return [
			'id' => trim( (string)$id ),
			'name' => is_scalar( $name ) ? trim( (string)$name ) : '',
			'email' => is_string( $email ) && filter_var( $email, FILTER_VALIDATE_EMAIL ) ? $email : '',
			'profiles' => array_values( array_map( 'strval', array_filter( $profiles, 'is_scalar' ) ) ),
		];
	}

	/**
	 * @param array $data
	 * @param string $path Dot path ("user.id"); empty = not used
	 * @return mixed|null
	 */
	private static function path( array $data, string $path ) {
		if ( $path === '' ) {
			return null;
		}
		foreach ( explode( '.', $path ) as $key ) {
			if ( !is_array( $data ) || !array_key_exists( $key, $data ) ) {
				return null;
			}
			$data = $data[$key];
		}

		return $data;
	}

	/**
	 * @param string[] $profiles
	 * @return string[] Wiki groups for these profiles
	 */
	private function wantedGroups( array $profiles ): array {
		$map = (array)$this->config->get( 'ExternalAppAuthGroupMap' );
		$groups = [];
		foreach ( $profiles as $profile ) {
			if ( isset( $map[$profile] ) ) {
				$groups = array_merge( $groups, array_map( 'strval', (array)$map[$profile] ) );
			}
		}

		return array_values( array_unique( $groups ) );
	}

	/**
	 * Wiki username for the external account: the account already linked to the external
	 * id, else a new name from ExternalAppAuthUsernameFormat. An existing, unlinked account
	 * with that name is never taken over unless ExternalAppAuthAdoptExistingAccounts is set.
	 *
	 * @param array $account
	 * @return string|null null = name collision / invalid name
	 */
	private function wikiUsername( array $account ): ?string {
		$linked = $this->lb->getConnection( DB_PRIMARY )->selectField(
			'user_properties',
			'up_user',
			[ 'up_property' => self::LINK_OPTION, 'up_value' => $account['id'] ],
			__METHOD__
		);
		if ( $linked ) {
			$identity = $this->identities->getUserIdentityByUserId( (int)$linked );
			if ( $identity ) {
				return $identity->getName();
			}
		}

		$name = preg_replace( '/[@:>=<\[\]|{}\/#_]+/u', ' ', $account['name'] ) ?? '';
		$name = mb_substr( trim( preg_replace( '/\s+/u', ' ', $name ) ?? '' ), 0, 60 );
		if ( $name === '' ) {
			$name = 'User';
		}
		$candidate = strtr( (string)$this->config->get( 'ExternalAppAuthUsernameFormat' ), [
			'$name' => $name,
			'$id' => $account['id'],
		] );
		$canonical = $this->names->getCanonical( $candidate, UserNameUtils::RIGOR_CREATABLE );
		if ( $canonical === false ) {
			$this->logger->warning( 'ExternalAppAuth: cannot build a valid username', [ 'id' => $account['id'] ] );

			return null;
		}

		$existing = $this->identities->getUserIdentityByName( $canonical );
		if ( $existing && $existing->isRegistered() && !$this->config->get( 'ExternalAppAuthAdoptExistingAccounts' ) ) {
			$this->logger->warning( 'ExternalAppAuth: username taken by an unlinked account', [ 'id' => $account['id'] ] );

			return null;
		}

		return $canonical;
	}
}
