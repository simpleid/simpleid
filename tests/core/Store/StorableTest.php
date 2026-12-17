<?php

namespace SimpleID\Store;

use PHPUnit\Framework\TestCase;
use SimpleID\Models\User;
use SimpleID\Protocols\Connect\ConnectDynamicClient;
use SimpleID\Protocols\OAuth\Authorization;
use SimpleID\Protocols\OAuth\OAuthClient;
use SimpleID\Protocols\OpenID\RelyingParty;
use SimpleID\Protocols\XRDS\XRDSServices;

class StorableTest extends TestCase {
    public function testUser() {
        $user = new User([ 'userinfo' => [ 'email' => 'example@example.com' ] ], true);
        $user->setStoreID('example');

        $user->set('auth_login_last_active_block.3', 'auth_password');
        $user->addActivity('client.example.com', [ 'id' => 'client.example.com', 'time' => 1, 'type' => 'app' ]);
        $user->clients['client.example.com'] = [ 'store_id' => 'client.example.com', 'consents' => [ 'oauth' => [ 'openid' ] ] ];

        $data = $user->getStoreData();
        $this->assertSame([ 3 => 'auth_password' ], $data['container']['auth_login_last_active_block']);
        $this->assertArrayNotHasKey('userinfo', $data['container']);

        $loaded = User::fromStoreData($data);
        $this->assertSame('auth_password', $loaded['auth_login_last_active_block'][3]);
        $this->assertSame($user->getActivities(), $loaded->getActivities());
        $this->assertSame($user->clients, $loaded->clients);
        $this->assertSame($data, $loaded->getStoreData());
    }

    public function testAuthorization() {
        $authorization = Authorization::fromStoreData([
            'auth_state' => 'state', 'owner_ref' => 'user:example', 'client_ref' => 'client:example',
            'available_scope' => [ 'openid', 'profile' ], 'issue_refresh_token' => false, 'additional' => [ 'code_challenge' => 'abc' ]
        ]);

        $data = $authorization->getStoreData();
        $this->assertSame('user:example', $data['owner_ref']);
        $this->assertSame([ 'openid', 'profile' ], $data['available_scope']);

        $loaded = Authorization::fromStoreData($data);
        $this->assertSame('state', $loaded->getAuthState());
        $this->assertSame([ 'openid', 'profile' ], $loaded->getScope());
        $this->assertFalse($loaded->getIssueRefreshToken());
        $this->assertSame([ 'code_challenge' => 'abc' ], $loaded->additional);
        $this->assertSame($data, $loaded->getStoreData());
    }

    public function testOAuthClient() {
        $client = new OAuthClient([]);
        $client->loadData([ 'oauth' => [ 'client_name' => 'Example client' ] ], true);
        $client->setStoreID('client.example.com');
        $client->set('oauth.redirect_uris', [ 'https://client.example.com/cb' ]);

        $data = $client->getStoreData();
        $this->assertFalse($data['dynamic']);
        $this->assertArrayNotHasKey('client_name', $data['container']['oauth']);

        $loaded = OAuthClient::fromStoreData($data);
        $this->assertInstanceOf(OAuthClient::class, $loaded);
        $this->assertFalse($loaded->isDynamic());
        $this->assertSame([ 'https://client.example.com/cb' ], $loaded['oauth']['redirect_uris']);
        $this->assertSame($data, $loaded->getStoreData());
    }

    public function testConnectClient() {
        $client = new ConnectDynamicClient([ 'oauth' => [ 'client_name' => 'Example dynamic client' ] ]);

        $data = $client->getStoreData();
        $this->assertTrue($data['dynamic']);

        $loaded = ConnectDynamicClient::fromStoreData($data);
        $this->assertInstanceOf(ConnectDynamicClient::class, $loaded);

        $this->assertTrue($loaded->isDynamic());
        $this->assertSame($data, $loaded->getStoreData());
    }

    public function testOpenIDRelyingParty() {
        $rp = new RelyingParty('https://example.com/');
        $rp->set('openid.services', new XRDSServices([ [ 'type' => [ 'http://specs.openid.net/auth/2.0/server' ], 'uri' => 'https://example.com/endpoint' ] ]));
        $rp->set('openid.discovery_time', 1700000000);
        $rp->setStoreID('rp');

        $data = $rp->getStoreData();

        // The services found by discovery are stored as an array
        $this->assertIsArray($data['container']['openid']['services']);

        $loaded = RelyingParty::fromStoreData($data);
        $this->assertInstanceOf(RelyingParty::class, $loaded);
        $this->assertSame('https://example.com/', $loaded->getRealm());
        $this->assertSame(1700000000, $loaded->getDiscoveryTime());
        $this->assertInstanceOf(XRDSServices::class, $loaded->getServices());
        $this->assertSame($rp->getServices()->toArray(), $loaded->getServices()->toArray());
        $this->assertSame($data, $loaded->getStoreData());
    }
}

?>
