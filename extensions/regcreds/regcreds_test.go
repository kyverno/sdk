package regcreds

import (
	"testing"

	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	corev1listers "k8s.io/client-go/listers/core/v1"
)

// notFoundLister is a SecretLister whose Get always reports the secret as
// missing, which is the branch that emits the debug log we care about.
type notFoundLister struct{}

func (l notFoundLister) List(labels.Selector) ([]*corev1.Secret, error) { return nil, nil }

func (l notFoundLister) Secrets(namespace string) corev1listers.SecretNamespaceLister {
	return notFoundNamespaceLister{namespace: namespace}
}

type notFoundNamespaceLister struct{ namespace string }

func (l notFoundNamespaceLister) List(labels.Selector) ([]*corev1.Secret, error) { return nil, nil }

func (l notFoundNamespaceLister) Get(name string) (*corev1.Secret, error) {
	return nil, k8serrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, name)
}

type testResource string

func (r testResource) String() string      { return string(r) }
func (r testResource) RegistryStr() string { return string(r) }

// A missing pull secret is an error: it is returned to the caller rather
// than skipped, and nothing is logged.
func TestNewSecretsKeychain_MissingSecretReturnsNotFound(t *testing.T) {
	var logged []string
	logger := funcr.New(
		func(prefix, args string) { logged = append(logged, args) },
		funcr.Options{Verbosity: 4},
	)

	kc := NewSecretsKeychain(notFoundLister{}, "kyverno", logger, "missing-secret")

	auth, err := kc.Resolve(testResource("ghcr.io"))
	require.Error(t, err)
	assert.True(t, k8serrors.IsNotFound(err))
	assert.Contains(t, err.Error(), "missing-secret")
	assert.Nil(t, auth)
	assert.Empty(t, logged)
}
