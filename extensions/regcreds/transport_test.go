package regcreds

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultTransport_KeepsIdleConnectionsPerHost(t *testing.T) {
	assert.Equal(t, 50, DefaultTransport.MaxIdleConnsPerHost)
	assert.LessOrEqual(t, DefaultTransport.MaxIdleConnsPerHost, DefaultTransport.MaxIdleConns)
}

// The second burst of concurrent requests to one HTTP/1.1 host should reuse
// the connections opened by the first burst instead of dialing new ones.
func TestDefaultTransport_ReusesConnectionsAcrossBursts(t *testing.T) {
	const concurrency = 10

	stdlibDefault := DefaultTransport.Clone()
	stdlibDefault.MaxIdleConnsPerHost = 0
	assert.Equal(t, concurrency-http.DefaultMaxIdleConnsPerHost, newConnectionsInSecondBurst(t, stdlibDefault, concurrency))

	assert.Equal(t, 0, newConnectionsInSecondBurst(t, DefaultTransport.Clone(), concurrency))
}

// newConnectionsInSecondBurst sends two bursts of concurrent requests and
// returns how many connections the server accepted during the second one. The
// handler holds every request until the whole burst has arrived, so each burst
// needs exactly `concurrency` connections at once.
func newConnectionsInSecondBurst(t *testing.T, transport *http.Transport, concurrency int) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var newConns atomic.Int64
	var barrier atomic.Pointer[burstBarrier]
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		barrier.Load().arriveAndWait(r.Context())
		_, _ = io.WriteString(w, "ok")
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}

	burst := func() {
		barrier.Store(newBurstBarrier(concurrency))
		var wg sync.WaitGroup
		for range concurrency {
			wg.Go(func() {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
				if !assert.NoError(t, err) {
					return
				}
				resp, err := client.Do(req)
				if !assert.NoError(t, err) {
					return
				}
				// Reading to EOF returns only after the transport has decided
				// whether to keep the connection in its idle pool.
				_, err = io.ReadAll(resp.Body)
				assert.NoError(t, err)
				assert.NoError(t, resp.Body.Close())
			})
		}
		wg.Wait()
	}

	burst()
	require.EqualValues(t, concurrency, newConns.Load())
	burst()
	return int(newConns.Load()) - concurrency
}

type burstBarrier struct {
	remaining atomic.Int64
	released  chan struct{}
}

func newBurstBarrier(size int) *burstBarrier {
	b := &burstBarrier{released: make(chan struct{})}
	b.remaining.Store(int64(size))
	return b
}

func (b *burstBarrier) arriveAndWait(ctx context.Context) {
	if b.remaining.Add(-1) == 0 {
		close(b.released)
	}
	select {
	case <-b.released:
	case <-ctx.Done():
	}
}
