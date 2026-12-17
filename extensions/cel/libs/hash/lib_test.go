package hash

import (
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/kyverno/sdk/extensions/cel/compiler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLib(t *testing.T) {
	base, err := compiler.NewBaseEnv()
	assert.NoError(t, err)
	assert.NotNil(t, base)
	options := []cel.EnvOption{
		Lib(Latest()),
	}
	env, err := base.Extend(options...)
	assert.NoError(t, err)
	assert.NotNil(t, env)
}

func Test_lib_LibraryName(t *testing.T) {
	var l lib
	assert.Equal(t, libraryName, l.LibraryName())
}

func TestLibDeprecatedFunctionDocs(t *testing.T) {
	base, err := compiler.NewBaseEnv()
	require.NoError(t, err)
	env, err := base.Extend(Lib(Latest()))
	require.NoError(t, err)

	funcs := env.Functions()

	deprecated := map[string]string{
		"sha1":      "hash.sha256()",
		"md5":       "hash.sha256()",
		"hash.sha1": "hash.sha256()",
		"hash.md5":  "hash.sha256()",
	}
	for name, replacement := range deprecated {
		require.Contains(t, funcs, name)
		assert.Contains(t, funcs[name].Description(), "Deprecated")
		assert.Contains(t, funcs[name].Description(), replacement)
	}

	for _, name := range []string{"sha256", "hash.sha256"} {
		require.Contains(t, funcs, name)
		assert.NotContains(t, funcs[name].Description(), "Deprecated")
	}
}
