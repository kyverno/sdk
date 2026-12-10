package regcreds

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awsecr "github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/aws/aws-sdk-go-v2/service/ecrpublic"
	ecrpublictypes "github.com/aws/aws-sdk-go-v2/service/ecrpublic/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testECRHost     = "123456789012.dkr.ecr.us-west-2.amazonaws.com"
	testECRHostFIPS = "123456789012.dkr.ecr-fips.us-west-2.amazonaws.com"
	testECRHostEast = "123456789012.dkr.ecr.us-east-1.amazonaws.com"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// fakeTokenFetcher counts calls per server URL and issues tokens with a
// configurable lifetime.
type fakeTokenFetcher struct {
	clock    *fakeClock
	lifetime time.Duration
	err      error
	release  chan struct{}

	mu    sync.Mutex
	calls map[string]int
}

func newFakeTokenFetcher(clock *fakeClock, lifetime time.Duration) *fakeTokenFetcher {
	return &fakeTokenFetcher{clock: clock, lifetime: lifetime, calls: map[string]int{}}
}

func (f *fakeTokenFetcher) fetch(serverURL string) (ecrToken, error) {
	if f.release != nil {
		<-f.release
	}
	f.mu.Lock()
	f.calls[serverURL]++
	n := f.calls[serverURL]
	err := f.err
	f.mu.Unlock()
	if err != nil {
		return ecrToken{}, err
	}
	token := ecrToken{username: "AWS", secret: fmt.Sprintf("%s-%d", serverURL, n), cacheable: true}
	if f.lifetime > 0 {
		token.expiresAt = f.clock.Now().Add(f.lifetime)
	}
	return token, nil
}

func (f *fakeTokenFetcher) callCount(serverURL string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[serverURL]
}

func newTestCache(fetch func(string) (ecrToken, error), clock *fakeClock) *ecrCredentialCache {
	cache := newECRCredentialCache(fetch)
	cache.now = clock.Now
	return cache
}

func TestECRCredentialCache_ReusesTokenWithinLifetime(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	fetcher := newFakeTokenFetcher(clock, 12*time.Hour)
	cache := newTestCache(fetcher.fetch, clock)

	for range 5 {
		user, secret, err := cache.Get(testECRHost)
		require.NoError(t, err)
		assert.Equal(t, "AWS", user)
		assert.Equal(t, testECRHost+"-1", secret)
		clock.Advance(time.Hour)
	}
	assert.Equal(t, 1, fetcher.callCount(testECRHost))
}

func TestECRCredentialCache_RefreshesBeforeExpiry(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	fetcher := newFakeTokenFetcher(clock, 12*time.Hour)
	cache := newTestCache(fetcher.fetch, clock)

	_, _, err := cache.Get(testECRHost)
	require.NoError(t, err)

	clock.Advance(12*time.Hour - ecrExpiryMargin - time.Second)
	_, secret, err := cache.Get(testECRHost)
	require.NoError(t, err)
	assert.Equal(t, testECRHost+"-1", secret)
	assert.Equal(t, 1, fetcher.callCount(testECRHost))

	clock.Advance(time.Second)
	_, secret, err = cache.Get(testECRHost)
	require.NoError(t, err)
	assert.Equal(t, testECRHost+"-2", secret)
	assert.Equal(t, 2, fetcher.callCount(testECRHost))
}

func TestECRCredentialCache_ShortLivedTokenKeptForHalfItsLifetime(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	fetcher := newFakeTokenFetcher(clock, 40*time.Minute)
	cache := newTestCache(fetcher.fetch, clock)

	_, _, err := cache.Get(testECRHost)
	require.NoError(t, err)
	clock.Advance(19 * time.Minute)
	_, _, err = cache.Get(testECRHost)
	require.NoError(t, err)
	assert.Equal(t, 1, fetcher.callCount(testECRHost))

	clock.Advance(time.Minute)
	_, _, err = cache.Get(testECRHost)
	require.NoError(t, err)
	assert.Equal(t, 2, fetcher.callCount(testECRHost))
}

func TestECRCredentialCache_UnknownExpiryUsesFallbackTTL(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	fetcher := newFakeTokenFetcher(clock, 0)
	cache := newTestCache(fetcher.fetch, clock)

	_, _, err := cache.Get(testECRHost)
	require.NoError(t, err)
	clock.Advance(ecrUnknownExpiryTTL - time.Second)
	_, _, err = cache.Get(testECRHost)
	require.NoError(t, err)
	assert.Equal(t, 1, fetcher.callCount(testECRHost))

	clock.Advance(time.Second)
	_, _, err = cache.Get(testECRHost)
	require.NoError(t, err)
	assert.Equal(t, 2, fetcher.callCount(testECRHost))
}

func TestECRCredentialCache_ExpiredTokenNotCached(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	calls := 0
	cache := newTestCache(func(string) (ecrToken, error) {
		calls++
		return ecrToken{username: "AWS", secret: "s", expiresAt: clock.Now(), cacheable: true}, nil
	}, clock)

	for range 3 {
		_, _, err := cache.Get(testECRHost)
		require.NoError(t, err)
	}
	assert.Equal(t, 3, calls)
}

func TestECRCredentialCache_UncacheableTokenReturnedButNotStored(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	calls := 0
	cache := newTestCache(func(string) (ecrToken, error) {
		calls++
		return ecrToken{username: "AWS", secret: "stale", expiresAt: clock.Now().Add(time.Hour)}, nil
	}, clock)

	for range 3 {
		user, secret, err := cache.Get(testECRHost)
		require.NoError(t, err)
		assert.Equal(t, "AWS", user)
		assert.Equal(t, "stale", secret)
	}
	assert.Equal(t, 3, calls)
}

func TestECRCredentialCache_ConcurrentMissesShareOneFetch(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	fetcher := newFakeTokenFetcher(clock, 12*time.Hour)
	fetcher.release = make(chan struct{})
	cache := newTestCache(fetcher.fetch, clock)

	const workers = 50
	var started, done sync.WaitGroup
	started.Add(workers)
	done.Add(workers)
	secrets := make([]string, workers)
	errs := make([]error, workers)
	for i := range workers {
		go func() {
			defer done.Done()
			started.Done()
			_, secrets[i], errs[i] = cache.Get(testECRHost)
		}()
	}
	started.Wait()
	// Give every goroutine time to join the in-flight call before it returns.
	time.Sleep(50 * time.Millisecond)
	close(fetcher.release)
	done.Wait()

	for i := range workers {
		require.NoError(t, errs[i])
		assert.Equal(t, testECRHost+"-1", secrets[i])
	}
	assert.Equal(t, 1, fetcher.callCount(testECRHost))
}

func TestECRCredentialCache_ErrorsNotCached(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	fetcher := newFakeTokenFetcher(clock, 12*time.Hour)
	fetcher.err = errors.New("throttled")
	cache := newTestCache(fetcher.fetch, clock)

	for range 3 {
		_, _, err := cache.Get(testECRHost)
		require.Error(t, err)
	}
	assert.Equal(t, 3, fetcher.callCount(testECRHost))

	fetcher.mu.Lock()
	fetcher.err = nil
	fetcher.mu.Unlock()
	_, secret, err := cache.Get(testECRHost)
	require.NoError(t, err)
	assert.Equal(t, testECRHost+"-4", secret)
	_, _, err = cache.Get(testECRHost)
	require.NoError(t, err)
	assert.Equal(t, 4, fetcher.callCount(testECRHost))
}

func TestECRCredentialCache_SeparateEntriesPerRegistry(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	fetcher := newFakeTokenFetcher(clock, 12*time.Hour)
	cache := newTestCache(fetcher.fetch, clock)

	hosts := []string{testECRHost, testECRHostFIPS, testECRHostEast, "210987654321.dkr.ecr.us-west-2.amazonaws.com", "public.ecr.aws"}
	for range 2 {
		for _, host := range hosts {
			_, secret, err := cache.Get(host)
			require.NoError(t, err)
			assert.Equal(t, host+"-1", secret)
		}
	}
	for _, host := range hosts {
		assert.Equal(t, 1, fetcher.callCount(host), host)
	}
}

func TestECRCredentialCache_RemovesExpiredEntriesOnStore(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	fetcher := newFakeTokenFetcher(clock, 12*time.Hour)
	cache := newTestCache(fetcher.fetch, clock)

	_, _, err := cache.Get(testECRHost)
	require.NoError(t, err)
	clock.Advance(12 * time.Hour)
	_, _, err = cache.Get(testECRHostEast)
	require.NoError(t, err)

	cache.mu.Lock()
	defer cache.mu.Unlock()
	assert.NotContains(t, cache.entries, testECRHost)
	assert.Contains(t, cache.entries, testECRHostEast)
}

func TestECRCredentialCache_EvictsEntryClosestToExpiryAtCapacity(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	fetcher := newFakeTokenFetcher(clock, 12*time.Hour)
	cache := newTestCache(fetcher.fetch, clock)
	cache.maxEntries = 2

	for _, host := range []string{testECRHost, testECRHostEast} {
		_, _, err := cache.Get(host)
		require.NoError(t, err)
		clock.Advance(time.Minute)
	}
	_, _, err := cache.Get(testECRHostFIPS)
	require.NoError(t, err)

	cache.mu.Lock()
	assert.Len(t, cache.entries, 2)
	assert.NotContains(t, cache.entries, testECRHost)
	cache.mu.Unlock()

	_, _, err = cache.Get(testECRHostEast)
	require.NoError(t, err)
	assert.Equal(t, 1, fetcher.callCount(testECRHostEast))
}

func TestECRCacheKey(t *testing.T) {
	tests := map[string]string{
		testECRHost:                                    testECRHost,
		"https://" + testECRHost:                       testECRHost,
		testECRHost + "/repo/image":                    testECRHost,
		"123456789012.DKR.ECR.us-west-2.amazonaws.com": testECRHost,
		testECRHostFIPS:                                testECRHostFIPS,
		testECRHost + ":443":                           testECRHost + ":443",
	}
	for in, want := range tests {
		assert.Equal(t, want, ecrCacheKey(in), in)
	}
}

func TestECRTokenObserver(t *testing.T) {
	early := time.Unix(1_700_000_000, 0)
	late := early.Add(time.Hour)

	o := &ecrTokenObserver{}
	o.record(&awsecr.GetAuthorizationTokenOutput{AuthorizationData: []ecrtypes.AuthorizationData{{ExpiresAt: &late}, {ExpiresAt: &early}, {}}}, nil)
	assert.Equal(t, early, o.expiresAt)
	assert.False(t, o.failed)

	o = &ecrTokenObserver{}
	o.record(&ecrpublic.GetAuthorizationTokenOutput{AuthorizationData: &ecrpublictypes.AuthorizationData{ExpiresAt: &late}}, nil)
	assert.Equal(t, late, o.expiresAt)

	o = &ecrTokenObserver{}
	o.record(nil, errors.New("denied"))
	assert.True(t, o.failed)
	assert.True(t, o.expiresAt.IsZero())
}

// fakeECR serves GetAuthorizationToken over the AWS JSON protocol.
type fakeECR struct {
	mu        sync.Mutex
	expiresAt time.Time
	fail      atomic.Bool
	calls     atomic.Int32
}

func (f *fakeECR) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	if f.fail.Load() {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"__type":"AccessDeniedException","message":"denied"}`)
		return
	}
	f.mu.Lock()
	expiresAt := f.expiresAt
	f.mu.Unlock()
	token := base64.StdEncoding.EncodeToString([]byte("AWS:password"))
	fmt.Fprintf(w, `{"authorizationData":[{"authorizationToken":%q,"expiresAt":%d,"proxyEndpoint":"https://%s"}]}`,
		token, expiresAt.Unix(), testECRHost)
}

func newTestTokenSource(t *testing.T, server *httptest.Server) (*ecrTokenSource, *atomic.Int32) {
	t.Helper()
	t.Setenv("AWS_ECR_DISABLE_CACHE", "true")
	return newTestTokenSourceWithFileCache(t, server)
}

func newTestTokenSourceWithFileCache(t *testing.T, server *httptest.Server) (*ecrTokenSource, *atomic.Int32) {
	t.Helper()
	loads := &atomic.Int32{}
	source := newECRTokenSource()
	source.load = func(key ecrConfigKey) (aws.Config, error) {
		loads.Add(1)
		return aws.Config{
			Region:       key.region,
			Credentials:  aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider("AKID", "SECRET", "")),
			BaseEndpoint: aws.String(server.URL),
			HTTPClient:   server.Client(),
		}, nil
	}
	return source, loads
}

func TestECRTokenSource_RecordsExpiryAndReusesConfig(t *testing.T) {
	expiresAt := time.Now().Add(12 * time.Hour).Truncate(time.Second)
	ecrServer := &fakeECR{expiresAt: expiresAt}
	server := httptest.NewServer(ecrServer)
	defer server.Close()
	source, loads := newTestTokenSource(t, server)

	for range 3 {
		token, err := source.fetch(testECRHost)
		require.NoError(t, err)
		assert.Equal(t, "AWS", token.username)
		assert.Equal(t, "password", token.secret)
		assert.True(t, token.cacheable)
		assert.True(t, expiresAt.Equal(token.expiresAt), "got %v", token.expiresAt)
	}
	_, err := source.fetch(testECRHostEast)
	require.NoError(t, err)

	assert.Equal(t, int32(4), ecrServer.calls.Load())
	assert.Equal(t, int32(2), loads.Load(), "one config per region")
}

func TestECRTokenSource_FailedLookupDoesNotKeepConfig(t *testing.T) {
	ecrServer := &fakeECR{}
	ecrServer.fail.Store(true)
	server := httptest.NewServer(ecrServer)
	defer server.Close()
	source, loads := newTestTokenSource(t, server)

	for range 2 {
		_, err := source.fetch(testECRHost)
		require.Error(t, err)
	}
	source.mu.Lock()
	assert.Empty(t, source.configs)
	source.mu.Unlock()
	assert.Equal(t, int32(2), loads.Load(), "a config is only shared after a successful request")
}

func TestECRTokenSource_ConfigCacheIsBounded(t *testing.T) {
	ecrServer := &fakeECR{expiresAt: time.Now().Add(12 * time.Hour)}
	server := httptest.NewServer(ecrServer)
	defer server.Close()
	source, _ := newTestTokenSource(t, server)
	source.maxConfigs = 2

	for _, host := range []string{testECRHost, testECRHostEast, testECRHostFIPS} {
		_, err := source.fetch(host)
		require.NoError(t, err)
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	assert.Len(t, source.configs, 2)
}

func TestECRTokenSource_ConcurrentMissesShareOneConfigPerRegion(t *testing.T) {
	ecrServer := &fakeECR{expiresAt: time.Now().Add(12 * time.Hour)}
	server := httptest.NewServer(ecrServer)
	defer server.Close()
	source, loads := newTestTokenSource(t, server)
	release := make(chan struct{})
	load := source.load
	source.load = func(key ecrConfigKey) (aws.Config, error) {
		<-release
		return load(key)
	}

	hosts := []string{testECRHost, "210987654321.dkr.ecr.us-west-2.amazonaws.com"}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := source.fetch(hosts[i%len(hosts)])
			assert.NoError(t, err)
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	assert.Equal(t, int32(1), loads.Load(), "concurrent misses in one region load one config")
	source.mu.Lock()
	defer source.mu.Unlock()
	assert.Len(t, source.configs, 1)
	assert.Empty(t, source.pending)
}

func TestECRTokenSource_ErrorIsReturned(t *testing.T) {
	ecrServer := &fakeECR{}
	ecrServer.fail.Store(true)
	server := httptest.NewServer(ecrServer)
	defer server.Close()
	source, _ := newTestTokenSource(t, server)

	_, err := source.fetch(testECRHost)
	require.Error(t, err)
}

func TestECRTokenSource_FileCacheHitHasUnknownExpiry(t *testing.T) {
	t.Setenv("AWS_ECR_CACHE_DIR", t.TempDir())
	ecrServer := &fakeECR{expiresAt: time.Now().Add(12 * time.Hour)}
	server := httptest.NewServer(ecrServer)
	defer server.Close()
	source, _ := newTestTokenSourceWithFileCache(t, server)

	first, err := source.fetch(testECRHost)
	require.NoError(t, err)
	assert.False(t, first.expiresAt.IsZero())

	second, err := source.fetch(testECRHost)
	require.NoError(t, err)
	assert.Equal(t, int32(1), ecrServer.calls.Load(), "second token comes from ecr-login's file cache")
	assert.True(t, second.expiresAt.IsZero())
	assert.True(t, second.cacheable)
}

func TestECRTokenSource_StaleFallbackIsNotCacheable(t *testing.T) {
	t.Setenv("AWS_ECR_CACHE_DIR", t.TempDir())
	// An already expired token is stored in the file cache but is never valid there.
	ecrServer := &fakeECR{expiresAt: time.Now().Add(-time.Minute)}
	server := httptest.NewServer(ecrServer)
	defer server.Close()
	source, _ := newTestTokenSourceWithFileCache(t, server)

	_, err := source.fetch(testECRHost)
	require.NoError(t, err)

	ecrServer.fail.Store(true)
	token, err := source.fetch(testECRHost)
	require.NoError(t, err, "ecr-login falls back to the stale file-cache token")
	assert.Equal(t, int32(2), ecrServer.calls.Load())
	assert.Equal(t, "password", token.secret)
	assert.False(t, token.cacheable)
}

func TestECRTokenSource_NonECRHostFails(t *testing.T) {
	source := newECRTokenSource()
	source.load = func(ecrConfigKey) (aws.Config, error) {
		t.Fatal("no config should be loaded for a non-ECR host")
		return aws.Config{}, nil
	}
	_, err := source.fetch("ghcr.io")
	require.Error(t, err)
}

func TestKeychainsForProvidersSharesAmazonCache(t *testing.T) {
	first := KeychainsForProviders("amazon")
	second := KeychainsForProviders("amazon")
	require.Len(t, first, 1)
	require.Len(t, second, 1)
	assert.True(t, first[0] == amazonKeychain)
	assert.True(t, first[0] == second[0])
}
