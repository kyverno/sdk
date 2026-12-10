package regcreds

import (
	"context"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	awsecr "github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/ecrpublic"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/awslabs/amazon-ecr-credential-helper/ecr-login"
	"github.com/awslabs/amazon-ecr-credential-helper/ecr-login/api"
	ecrversion "github.com/awslabs/amazon-ecr-credential-helper/ecr-login/version"
	"github.com/google/go-containerregistry/pkg/authn"
	"golang.org/x/sync/singleflight"
)

const (
	// ecrExpiryMargin is how long before ExpiresAt a cached token is refreshed.
	ecrExpiryMargin = 30 * time.Minute
	// ecrUnknownExpiryTTL applies when ExpiresAt is not known, which happens when
	// ecr-login serves the token from its file cache. That cache only returns
	// tokens in the first half of their 12h lifetime, so at least 6h remain.
	ecrUnknownExpiryTTL = 3 * time.Hour
	// maxECRCacheEntries bounds the number of registry hosts kept in memory.
	maxECRCacheEntries = 1000
	// maxECRConfigEntries bounds the per-region AWS configs kept in memory. Real
	// regions times the FIPS variant stay far below it.
	maxECRConfigEntries = 64
)

// amazonKeychain is shared by every caller of KeychainsForProviders so that
// the cache outlives the keychains built per policy or per request.
var amazonKeychain = authn.NewKeychainFromHelper(newECRCredentialCache(newECRTokenSource().fetch))

// ecrToken is a registry credential returned by an ECR token source.
type ecrToken struct {
	username  string
	secret    string
	expiresAt time.Time
	// cacheable is false when ecr-login fell back to a stale file-cache token
	// after a failed AWS call.
	cacheable bool
}

type ecrCacheEntry struct {
	username   string
	secret     string
	validUntil time.Time
}

// ecrCredentialCache is an authn.Helper that keeps ECR credentials in memory,
// keyed by registry host, until shortly before they expire. Concurrent misses
// for the same host share one fetch. Errors are not cached.
type ecrCredentialCache struct {
	fetch      func(serverURL string) (ecrToken, error)
	now        func() time.Time
	maxEntries int

	mu      sync.Mutex
	entries map[string]ecrCacheEntry
	group   singleflight.Group
}

func newECRCredentialCache(fetch func(serverURL string) (ecrToken, error)) *ecrCredentialCache {
	return &ecrCredentialCache{
		fetch:      fetch,
		now:        time.Now,
		maxEntries: maxECRCacheEntries,
		entries:    map[string]ecrCacheEntry{},
	}
}

func (c *ecrCredentialCache) Get(serverURL string) (string, string, error) {
	key := ecrCacheKey(serverURL)
	if entry, ok := c.lookup(key); ok {
		return entry.username, entry.secret, nil
	}
	v, err, _ := c.group.Do(key, func() (any, error) {
		if entry, ok := c.lookup(key); ok {
			return entry, nil
		}
		token, err := c.fetch(serverURL)
		if err != nil {
			return nil, err
		}
		entry := ecrCacheEntry{username: token.username, secret: token.secret}
		if token.cacheable {
			entry.validUntil = c.validUntil(token.expiresAt)
			c.store(key, entry)
		}
		return entry, nil
	})
	if err != nil {
		return "", "", err
	}
	entry := v.(ecrCacheEntry)
	return entry.username, entry.secret, nil
}

func (c *ecrCredentialCache) lookup(key string) (ecrCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return ecrCacheEntry{}, false
	}
	if !c.now().Before(entry.validUntil) {
		delete(c.entries, key)
		return ecrCacheEntry{}, false
	}
	return entry, true
}

// store removes expired entries before adding one, and evicts the entry closest
// to expiry once maxEntries is reached, so hosts that are never looked up
// again do not keep credentials in memory.
func (c *ecrCredentialCache) store(key string, entry ecrCacheEntry) {
	now := c.now()
	if !now.Before(entry.validUntil) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		if !now.Before(e.validUntil) {
			delete(c.entries, k)
		}
	}
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		var oldestKey string
		var oldest time.Time
		for k, e := range c.entries {
			if oldestKey == "" || e.validUntil.Before(oldest) {
				oldestKey, oldest = k, e.validUntil
			}
		}
		delete(c.entries, oldestKey)
	}
	c.entries[key] = entry
}

// validUntil keeps a token until ecrExpiryMargin before it expires, or until
// half its remaining lifetime for tokens with less than twice the margin left.
func (c *ecrCredentialCache) validUntil(expiresAt time.Time) time.Time {
	now := c.now()
	if expiresAt.IsZero() {
		return now.Add(ecrUnknownExpiryTTL)
	}
	remaining := expiresAt.Sub(now)
	margin := ecrExpiryMargin
	if remaining < 2*margin {
		margin = remaining / 2
	}
	return now.Add(remaining - margin)
}

// ecrCacheKey returns the registry host. ECR hosts encode the registry ID,
// region, partition and FIPS variant, so each gets its own entry.
func ecrCacheKey(serverURL string) string {
	trimmed := strings.TrimPrefix(serverURL, "https://")
	if u, err := url.Parse("https://" + trimmed); err == nil && u.Host != "" {
		return strings.ToLower(u.Host)
	}
	return strings.ToLower(trimmed)
}

// ecrTokenSource fetches tokens through ecr-login's ECRHelper, so registry
// parsing, the FIPS endpoint and ECR Public handling stay ecr-login's. It
// reuses one aws.Config per region and FIPS variant, which lets the AWS SDK's
// credentials cache keep STS credentials until they expire instead of running
// a new web-identity exchange for every token.
type ecrTokenSource struct {
	load       func(ecrConfigKey) (aws.Config, error)
	maxConfigs int
	loads      singleflight.Group

	mu      sync.Mutex
	configs map[ecrConfigKey]aws.Config
	// pending holds configs that have been loaded but have not yet served a
	// successful token request. Concurrent misses share them, so a region gets
	// one config and one credentials cache.
	pending map[ecrConfigKey]aws.Config
}

type ecrConfigKey struct {
	region string
	fips   bool
}

func (k ecrConfigKey) String() string {
	if k.fips {
		return k.region + "|fips"
	}
	return k.region
}

func newECRTokenSource() *ecrTokenSource {
	return &ecrTokenSource{
		load:       loadECRConfig,
		maxConfigs: maxECRConfigEntries,
		configs:    map[ecrConfigKey]aws.Config{},
		pending:    map[ecrConfigKey]aws.Config{},
	}
}

func (s *ecrTokenSource) fetch(serverURL string) (ecrToken, error) {
	observer := &ecrTokenObserver{}
	helper := ecr.NewECRHelper(
		ecr.WithLogger(io.Discard),
		ecr.WithClientFactory(&ecrClientFactory{source: s, observer: observer}),
	)
	username, secret, err := helper.Get(serverURL)
	if observer.loaded != nil {
		if err == nil && !observer.failed {
			s.remember(observer.loaded.key, observer.loaded.cfg)
		} else {
			s.forget(observer.loaded.key)
		}
	}
	if err != nil {
		return ecrToken{}, err
	}
	return ecrToken{
		username:  username,
		secret:    secret,
		expiresAt: observer.expiresAt,
		cacheable: !observer.failed,
	}, nil
}

// ecrUserAgent matches the User-Agent that api.DefaultClientFactory sets.
var ecrUserAgent = awsconfig.WithAPIOptions([]func(*middleware.Stack) error{
	smithyhttp.AddHeaderValue("User-Agent", "amazon-ecr-credential-helper/"+ecrversion.Version),
})

// config returns the shared config for key. A newly loaded config stays pending,
// shared by concurrent misses, until a token request made with it succeeds (see
// remember); a failed request drops it (see forget), so lookups for unknown or
// failing regions leave nothing behind.
func (s *ecrTokenSource) config(key ecrConfigKey) (cfg aws.Config, loaded bool, err error) {
	s.mu.Lock()
	if cfg, ok := s.configs[key]; ok {
		s.mu.Unlock()
		return cfg, false, nil
	}
	if cfg, ok := s.pending[key]; ok {
		s.mu.Unlock()
		return cfg, true, nil
	}
	s.mu.Unlock()
	v, err, _ := s.loads.Do(key.String(), func() (any, error) {
		s.mu.Lock()
		if cfg, ok := s.pending[key]; ok {
			s.mu.Unlock()
			return cfg, nil
		}
		s.mu.Unlock()
		cfg, err := s.load(key)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.pending[key] = cfg
		s.mu.Unlock()
		return cfg, nil
	})
	if err != nil {
		return aws.Config{}, false, err
	}
	return v.(aws.Config), true, nil
}

// forget drops a pending config after a failed token request.
func (s *ecrTokenSource) forget(key ecrConfigKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, key)
}

// remember keeps a config that served a successful token request, evicting an
// arbitrary entry once maxConfigs is reached.
func (s *ecrTokenSource) remember(key ecrConfigKey, cfg aws.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, key)
	if _, ok := s.configs[key]; ok {
		return
	}
	if len(s.configs) >= s.maxConfigs {
		for k := range s.configs {
			delete(s.configs, k)
			break
		}
	}
	s.configs[key] = cfg
}

// loadECRConfig loads the same config as api.DefaultClientFactory's
// NewClientFromRegion and NewClientWithFipsEndpoint.
func loadECRConfig(key ecrConfigKey) (aws.Config, error) {
	opts := []func(*awsconfig.LoadOptions) error{ecrUserAgent, awsconfig.WithRegion(key.region)}
	if key.fips {
		opts = append(opts, awsconfig.WithEndpointDiscovery(aws.EndpointDiscoveryEnabled))
	}
	return awsconfig.LoadDefaultConfig(context.TODO(), opts...)
}

// ecrClientFactory builds ecr-login clients from the shared per-region configs,
// adding a middleware that records the token expiry of each call.
type ecrClientFactory struct {
	api.DefaultClientFactory
	source   *ecrTokenSource
	observer *ecrTokenObserver
}

func (f *ecrClientFactory) client(key ecrConfigKey) (api.Client, error) {
	cfg, loaded, err := f.source.config(key)
	if err != nil {
		return nil, err
	}
	if loaded {
		f.observer.loaded = &ecrLoadedConfig{key: key, cfg: cfg}
	}
	cfg = cfg.Copy()
	cfg.APIOptions = append(slices.Clone(cfg.APIOptions), f.observer.addToStack)
	return f.NewClientWithOptions(api.Options{Config: cfg}), nil
}

func (f *ecrClientFactory) NewClientFromRegion(region string) api.Client {
	client, err := f.client(ecrConfigKey{region: region})
	if err != nil {
		// api.DefaultClientFactory panics here; return the error instead.
		return ecrErrorClient{err: err}
	}
	return client
}

func (f *ecrClientFactory) NewClientWithFipsEndpoint(region string) (api.Client, error) {
	return f.client(ecrConfigKey{region: region, fips: true})
}

type ecrErrorClient struct{ err error }

func (c ecrErrorClient) GetCredentials(string) (*api.Auth, error)             { return nil, c.err }
func (c ecrErrorClient) GetCredentialsByRegistryID(string) (*api.Auth, error) { return nil, c.err }
func (c ecrErrorClient) ListCredentials() ([]*api.Auth, error)                { return nil, c.err }

// ecrTokenObserver records the outcome of GetAuthorizationToken calls made
// during one ECRHelper.Get. ecr-login's api.Auth does not carry ExpiresAt, and
// when a call fails ecr-login may return a stale file-cache token without an
// error; the observer lets the cache tell these cases apart.
type ecrTokenObserver struct {
	expiresAt time.Time
	failed    bool
	// loaded is set when the client used a config that is not shared yet.
	loaded *ecrLoadedConfig
}

type ecrLoadedConfig struct {
	key ecrConfigKey
	cfg aws.Config
}

func (o *ecrTokenObserver) addToStack(stack *middleware.Stack) error {
	return stack.Initialize.Add(middleware.InitializeMiddlewareFunc("KyvernoECRTokenObserver",
		func(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler) (middleware.InitializeOutput, middleware.Metadata, error) {
			out, metadata, err := next.HandleInitialize(ctx, in)
			o.record(out.Result, err)
			return out, metadata, err
		}), middleware.After)
}

func (o *ecrTokenObserver) record(result any, err error) {
	if err != nil {
		o.failed = true
		return
	}
	switch output := result.(type) {
	case *awsecr.GetAuthorizationTokenOutput:
		for _, data := range output.AuthorizationData {
			o.observeExpiry(data.ExpiresAt)
		}
	case *ecrpublic.GetAuthorizationTokenOutput:
		if output.AuthorizationData != nil {
			o.observeExpiry(output.AuthorizationData.ExpiresAt)
		}
	}
}

func (o *ecrTokenObserver) observeExpiry(expiresAt *time.Time) {
	if expiresAt == nil {
		return
	}
	if o.expiresAt.IsZero() || expiresAt.Before(o.expiresAt) {
		o.expiresAt = *expiresAt
	}
}
